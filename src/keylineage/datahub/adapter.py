"""Read-only adapter around the pinned DataHub Agent Context tool surface.

The optional DataHub packages are imported only when a live adapter is requested.
Tests and other callers can inject ``DataHubReadTools`` without installing DataHub.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from importlib import import_module as _import_module
from typing import Protocol, cast

from keylineage.datahub.models import (
    DataHubAssetSnapshot,
    DataHubConnectionSettings,
    DataHubLineageNode,
    DataHubLineageSlice,
    DataHubNamedReference,
    DataHubOwnerReference,
    DataHubQueryLimits,
)


class DataHubContextError(RuntimeError):
    """Base class for failures at the DataHub read boundary."""


class DataHubDependencyUnavailableError(DataHubContextError):
    """The optional, pinned DataHub dependency surface is unavailable."""


class DataHubEntityUnavailableError(DataHubContextError):
    """DataHub did not return the requested entity."""


class DataHubReadError(DataHubContextError):
    """A DataHub read operation failed without exposing transport secrets."""


class DataHubResponseError(DataHubContextError):
    """DataHub returned a response that cannot be normalized safely."""


EntityPayload = dict[str, object]
LineagePayload = dict[str, object]


class _ContextFactory(Protocol):
    def __call__(self, client: object) -> AbstractContextManager[object]: ...


class _GetEntities(Protocol):
    def __call__(self, urns: list[str]) -> list[EntityPayload]: ...


class _GetLineage(Protocol):
    def __call__(
        self,
        urn: str,
        column: str | None = None,
        query: str | None = None,
        filter: str | None = None,
        upstream: bool = True,
        max_hops: int = 1,
        max_results: int = 30,
        offset: int = 0,
    ) -> LineagePayload: ...


class DataHubReadTools(Protocol):
    """Minimal Agent Context surface used by ``DataHubContextAdapter``."""

    def context(self, client: object) -> AbstractContextManager[object]: ...

    def get_entities(self, urns: list[str]) -> list[EntityPayload]: ...

    def get_lineage(
        self,
        *,
        urn: str,
        upstream: bool,
        max_hops: int,
        max_results: int,
        offset: int,
    ) -> LineagePayload: ...


@dataclass(frozen=True)
class _AgentContextTools:
    context_factory: _ContextFactory
    get_entities_function: _GetEntities
    get_lineage_function: _GetLineage

    def context(self, client: object) -> AbstractContextManager[object]:
        return self.context_factory(client)

    def get_entities(self, urns: list[str]) -> list[EntityPayload]:
        return self.get_entities_function(urns)

    def get_lineage(
        self,
        *,
        urn: str,
        upstream: bool,
        max_hops: int,
        max_results: int,
        offset: int,
    ) -> LineagePayload:
        return self.get_lineage_function(
            urn=urn,
            upstream=upstream,
            max_hops=max_hops,
            max_results=max_results,
            offset=offset,
        )


@dataclass(frozen=True)
class _DataHubClientApi:
    config_factory: Callable[..., object]
    client_factory: Callable[..., object]
    tools: DataHubReadTools


def _dependency_error() -> DataHubDependencyUnavailableError:
    return DataHubDependencyUnavailableError(
        "DataHub support is not available. Install KeyLineage with the pinned "
        "optional dependency set: uv sync --extra datahub"
    )


def _load_datahub_api() -> _DataHubClientApi:
    try:
        context_module = _import_module("datahub_agent_context")
        tools_module = _import_module("datahub_agent_context.mcp_tools")
        client_module = _import_module("datahub.sdk.main_client")
        config_module = _import_module("datahub.ingestion.graph.config")
    except ImportError as error:
        raise _dependency_error() from error

    try:
        context_factory = cast(_ContextFactory, context_module.DataHubContext)
        get_entities = cast(_GetEntities, tools_module.get_entities)
        get_lineage = cast(_GetLineage, tools_module.get_lineage)
        client_factory = cast(Callable[..., object], client_module.DataHubClient)
        config_factory = cast(Callable[..., object], config_module.DatahubClientConfig)
    except AttributeError as error:
        raise DataHubDependencyUnavailableError(
            "Installed DataHub packages do not expose the pinned Agent Context API"
        ) from error

    return _DataHubClientApi(
        config_factory=config_factory,
        client_factory=client_factory,
        tools=_AgentContextTools(
            context_factory=context_factory,
            get_entities_function=get_entities,
            get_lineage_function=get_lineage,
        ),
    )


class DataHubContextAdapter:
    """Collect a bounded, read-only metadata snapshot for one DataHub asset."""

    def __init__(
        self,
        client: object,
        *,
        limits: DataHubQueryLimits | None = None,
        tools: DataHubReadTools | None = None,
    ) -> None:
        self._client = client
        self._limits = limits or DataHubQueryLimits()
        self._tools = tools or _load_datahub_api().tools

    @classmethod
    def from_connection(
        cls,
        connection: DataHubConnectionSettings,
        *,
        limits: DataHubQueryLimits | None = None,
    ) -> DataHubContextAdapter:
        """Build the pinned client with an explicit HTTP timeout and bounded retries."""

        api = _load_datahub_api()
        token = (
            connection.token.get_secret_value()
            if connection.token is not None
            else None
        )
        config = api.config_factory(
            server=connection.server,
            token=token,
            timeout_sec=connection.request_timeout_seconds,
            retry_max_times=connection.retry_max_times,
        )
        client = api.client_factory(config=config)
        return cls(client, limits=limits, tools=api.tools)

    @property
    def limits(self) -> DataHubQueryLimits:
        return self._limits

    def collect_asset(self, asset_urn: str) -> DataHubAssetSnapshot:
        """Read entity metadata plus capped upstream and downstream lineage."""

        requested_urn = _validate_urn(asset_urn)
        try:
            with self._tools.context(self._client):
                entities = self._tools.get_entities([requested_urn])
                entity = _validated_entity(requested_urn, entities)
                upstream = self._tools.get_lineage(
                    urn=requested_urn,
                    upstream=True,
                    max_hops=self._limits.max_hops,
                    max_results=self._limits.max_results_per_direction,
                    offset=0,
                )
                downstream = self._tools.get_lineage(
                    urn=requested_urn,
                    upstream=False,
                    max_hops=self._limits.max_hops,
                    max_results=self._limits.max_results_per_direction,
                    offset=0,
                )
            return _normalize_snapshot(
                entity=entity,
                upstream_payload=upstream,
                downstream_payload=downstream,
                limits=self._limits,
            )
        except DataHubContextError:
            raise
        except Exception:
            raise DataHubReadError(
                f"DataHub read failed for asset {requested_urn}; "
                "inspect secured service logs for transport details"
            ) from None


def _validate_urn(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("asset_urn must be a string")
    normalized = value.strip()
    if not normalized.startswith("urn:li:") or len(normalized) == len("urn:li:"):
        raise ValueError("asset_urn must be a non-empty DataHub URN")
    return normalized


def _normalize_snapshot(
    *,
    entity: Mapping[str, object],
    upstream_payload: LineagePayload,
    downstream_payload: LineagePayload,
    limits: DataHubQueryLimits,
) -> DataHubAssetSnapshot:
    returned_urn = _required_string(entity.get("urn"), "entity.urn")

    return DataHubAssetSnapshot(
        urn=returned_urn,
        entity_type=_optional_string(entity.get("type"), "entity.type"),
        name=_entity_name(entity, "entity"),
        platform=_named_reference(entity.get("platform"), "entity.platform"),
        owners=_owners(entity.get("ownership")),
        domain=_domain(entity.get("domain")),
        tags=_tags(entity.get("tags")),
        glossary_terms=_terms(entity.get("glossaryTerms")),
        upstream=_lineage_slice(
            payload=upstream_payload,
            response_key="upstreams",
            limits=limits,
        ),
        downstream=_lineage_slice(
            payload=downstream_payload,
            response_key="downstreams",
            limits=limits,
        ),
    )


def _validated_entity(
    requested_urn: str, entities: list[EntityPayload]
) -> Mapping[str, object]:
    if len(entities) != 1:
        raise DataHubResponseError(
            "get_entities must return exactly one result for a single requested asset"
        )
    entity = _mapping(entities[0], "entity")
    if "error" in entity:
        raise DataHubEntityUnavailableError(
            f"DataHub did not return the requested asset {requested_urn}"
        )

    returned_urn = _required_string(entity.get("urn"), "entity.urn")
    if returned_urn != requested_urn:
        raise DataHubResponseError("DataHub returned a different asset URN")
    return entity


def _lineage_slice(
    *,
    payload: LineagePayload,
    response_key: str,
    limits: DataHubQueryLimits,
) -> DataHubLineageSlice:
    root = _mapping(payload, "lineage")
    direction = _mapping(root.get(response_key), f"lineage.{response_key}")
    if "searchResults" not in direction:
        raise DataHubResponseError(f"lineage.{response_key}.searchResults is required")
    raw_results = _required_list(
        direction["searchResults"],
        f"lineage.{response_key}.searchResults",
    )
    if len(raw_results) > limits.max_results_per_direction:
        raise DataHubResponseError(
            f"lineage.{response_key}.searchResults exceeded the requested limit"
        )
    nodes_by_urn: dict[str, DataHubLineageNode] = {}
    for index, raw_result in enumerate(raw_results):
        path = f"lineage.{response_key}.searchResults[{index}]"
        result = _mapping(raw_result, path)
        entity = _mapping(result.get("entity"), f"{path}.entity")
        urn = _required_string(entity.get("urn"), f"{path}.entity.urn")
        if urn in nodes_by_urn:
            raise DataHubResponseError(
                f"lineage.{response_key}.searchResults contains duplicate URN"
            )
        degree = _required_positive_int(result.get("degree"), f"{path}.degree")
        if degree > limits.max_hops:
            raise DataHubResponseError(
                f"{path}.degree exceeded the requested lineage depth"
            )
        node = DataHubLineageNode(
            urn=urn,
            entity_type=_optional_string(entity.get("type"), f"{path}.entity.type"),
            name=_entity_name(entity, f"{path}.entity"),
            degree=degree,
        )
        nodes_by_urn[urn] = node

    reported_total = _optional_nonnegative_int(
        direction.get("total"), f"lineage.{response_key}.total"
    )
    source_count = len(raw_results)
    if reported_total is not None and reported_total < source_count:
        raise DataHubResponseError(
            f"lineage.{response_key}.total cannot be smaller than searchResults"
        )
    has_more = _optional_bool(
        direction.get("hasMore"), f"lineage.{response_key}.hasMore"
    )
    token_truncated = _optional_bool(
        direction.get("truncatedDueToTokenBudget"),
        f"lineage.{response_key}.truncatedDueToTokenBudget",
    )
    explicitly_complete = (
        token_truncated is not True
        and has_more is not True
        and (
            reported_total == source_count
            or (
                has_more is False
                and (reported_total is None or reported_total == source_count)
            )
        )
    )
    is_truncated = not explicitly_complete
    return DataHubLineageSlice(
        nodes=tuple(nodes_by_urn[urn] for urn in sorted(nodes_by_urn)),
        reported_total=reported_total,
        source_result_count=source_count,
        max_hops=limits.max_hops,
        requested_limit=limits.max_results_per_direction,
        is_truncated=is_truncated,
    )


def _owners(value: object) -> tuple[DataHubOwnerReference, ...]:
    if value is None:
        return ()
    ownership = _mapping(value, "entity.ownership")
    raw_owners = _list(ownership.get("owners"), "entity.ownership.owners")
    owners: list[DataHubOwnerReference] = []
    for index, raw_owner in enumerate(raw_owners):
        path = f"entity.ownership.owners[{index}]"
        entry = _mapping(raw_owner, path)
        owner = _mapping(entry.get("owner"), f"{path}.owner")
        ownership_type = entry.get("ownershipType")
        ownership_type_urn: str | None = None
        if ownership_type is not None:
            ownership_type_mapping = _mapping(ownership_type, f"{path}.ownershipType")
            ownership_type_urn = _optional_string(
                ownership_type_mapping.get("urn"), f"{path}.ownershipType.urn"
            )
        owners.append(
            DataHubOwnerReference(
                urn=_required_string(owner.get("urn"), f"{path}.owner.urn"),
                ownership_type=_optional_string(entry.get("type"), f"{path}.type"),
                ownership_type_urn=ownership_type_urn,
            )
        )
    return tuple(
        sorted(
            owners,
            key=lambda item: (
                item.urn,
                item.ownership_type or "",
                item.ownership_type_urn or "",
            ),
        )
    )


def _domain(value: object) -> DataHubNamedReference | None:
    if value is None:
        return None
    association = _mapping(value, "entity.domain")
    return _named_reference(association.get("domain"), "entity.domain.domain")


def _tags(value: object) -> tuple[DataHubNamedReference, ...]:
    if value is None:
        return ()
    tags = _mapping(value, "entity.tags")
    raw_tags = _list(tags.get("tags"), "entity.tags.tags")
    references: list[DataHubNamedReference] = []
    for index, raw_tag in enumerate(raw_tags):
        path = f"entity.tags.tags[{index}].tag"
        entry = _mapping(raw_tag, f"entity.tags.tags[{index}]")
        tag = _mapping(entry.get("tag"), path)
        references.append(_reference_from_mapping(tag, path))
    return _unique_sorted_references(references)


def _terms(value: object) -> tuple[DataHubNamedReference, ...]:
    if value is None:
        return ()
    terms = _mapping(value, "entity.glossaryTerms")
    raw_terms = _list(terms.get("terms"), "entity.glossaryTerms.terms")
    references: list[DataHubNamedReference] = []
    for index, raw_term in enumerate(raw_terms):
        path = f"entity.glossaryTerms.terms[{index}].term"
        entry = _mapping(raw_term, f"entity.glossaryTerms.terms[{index}]")
        term = _mapping(entry.get("term"), path)
        references.append(_reference_from_mapping(term, path))
    return _unique_sorted_references(references)


def _named_reference(value: object, path: str) -> DataHubNamedReference | None:
    if value is None:
        return None
    return _reference_from_mapping(_mapping(value, path), path)


def _reference_from_mapping(
    value: Mapping[str, object], path: str
) -> DataHubNamedReference:
    return DataHubNamedReference(
        urn=_required_string(value.get("urn"), f"{path}.urn"),
        name=_entity_name(value, path),
    )


def _unique_sorted_references(
    values: list[DataHubNamedReference],
) -> tuple[DataHubNamedReference, ...]:
    by_urn: dict[str, DataHubNamedReference] = {}
    for value in values:
        by_urn.setdefault(value.urn, value)
    return tuple(by_urn[urn] for urn in sorted(by_urn))


def _entity_name(value: Mapping[str, object], path: str) -> str | None:
    for container_key in ("editableProperties", "properties"):
        container_value = value.get(container_key)
        if container_value is None:
            continue
        container = _mapping(container_value, f"{path}.{container_key}")
        name = _optional_string(container.get("name"), f"{path}.{container_key}.name")
        if name is not None:
            return name
    return _optional_string(value.get("name"), f"{path}.name")


def _mapping(value: object, path: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise DataHubResponseError(f"{path} must be an object")
    if not all(isinstance(key, str) for key in value):
        raise DataHubResponseError(f"{path} must contain string keys")
    return cast(Mapping[str, object], value)


def _list(value: object, path: str) -> list[object]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise DataHubResponseError(f"{path} must be a list")
    return cast(list[object], value)


def _required_list(value: object, path: str) -> list[object]:
    if not isinstance(value, list):
        raise DataHubResponseError(f"{path} must be a list")
    return cast(list[object], value)


def _required_string(value: object, path: str) -> str:
    result = _optional_string(value, path)
    if result is None:
        raise DataHubResponseError(f"{path} must be a non-empty string")
    return result


def _optional_string(value: object, path: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise DataHubResponseError(f"{path} must be a string")
    result = value.strip()
    if not result:
        raise DataHubResponseError(f"{path} must be a non-empty string")
    return result


def _optional_nonnegative_int(value: object, path: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DataHubResponseError(f"{path} must be a non-negative integer")
    return value


def _required_positive_int(value: object, path: str) -> int:
    result = _optional_nonnegative_int(value, path)
    if result is None or result < 1:
        raise DataHubResponseError(f"{path} must be a positive integer")
    return result


def _optional_bool(value: object, path: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise DataHubResponseError(f"{path} must be a boolean")
    return value
