"""Live DataHub Agent Context acquisition and deterministic fixture loading."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path
from typing import Protocol, cast
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from rehearsal.domain import (
    AssertionSignal,
    DataHubChangeContext,
    LineageConsumer,
    Owner,
    QuerySignal,
    SchemaField,
)

_ASSERTION_PAGE_SIZE = 20
_DATASET_ASSERTIONS_QUERY = """
query RehearsalDatasetAssertions(
    $urn: String!
    $start: Int!
    $count: Int!
) {
    dataset(urn: $urn) {
        assertions(
            start: $start
            count: $count
            includeSoftDeleted: false
        ) {
            start
            count
            total
            assertions {
                urn
                info {
                    type
                    datasetAssertion { fields { path } }
                    fieldAssertion {
                        fieldValuesAssertion { field { path } }
                        fieldMetricAssertion { field { path } }
                    }
                    customAssertion { field { path } }
                }
                runEvents(status: COMPLETE, limit: 1) {
                    runEvents {
                        timestampMillis
                        result { type }
                    }
                }
            }
        }
    }
}
"""


class DataHubContextError(RuntimeError):
    """Live metadata could not be acquired completely and safely."""


class ConnectionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    server: str
    token: SecretStr | None = Field(default=None, repr=False)
    timeout_seconds: float = Field(default=10, ge=1, le=60)

    @field_validator("server")
    @classmethod
    def validate_server(cls, value: str) -> str:
        if not value or any(character.isspace() for character in value):
            raise ValueError("DataHub server must be a valid URL")
        try:
            parsed = urlsplit(value)
            hostname = parsed.hostname
            _ = parsed.port  # Validate the optional port while parsing the authority.
        except ValueError as exc:
            raise ValueError("DataHub server must be a valid URL") from exc
        if parsed.scheme not in {"http", "https"} or hostname is None:
            raise ValueError("DataHub server must be an HTTP(S) URL with a host")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("DataHub server URL must not contain user information")
        if "#" in value:
            raise ValueError("DataHub server URL must not contain a fragment")
        if parsed.scheme == "http" and hostname.lower() not in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            raise ValueError("DataHub must use HTTPS, except for a loopback server")
        return value.rstrip("/")


class ContextProvider(Protocol):
    def collect(self, asset_urn: str, source_column: str) -> DataHubChangeContext: ...


class ReadTools(Protocol):
    def context(self, client: object) -> AbstractContextManager[object]: ...

    def get_entities(self, urns: list[str]) -> list[dict[str, object]]: ...

    def list_schema_fields(
        self, urn: str, keywords: list[str] | None, limit: int, offset: int
    ) -> dict[str, object]: ...

    def get_lineage(
        self,
        urn: str,
        column: str | None = None,
        query: str | None = None,
        filter: str | None = None,
        upstream: bool = True,
        max_hops: int = 1,
        max_results: int = 30,
        offset: int = 0,
    ) -> dict[str, object]: ...

    def get_dataset_assertions(
        self,
        urn: str,
        start: int = 0,
        count: int = 5,
        column: str | None = None,
        assertion_type: str | None = None,
        status: str | None = None,
        run_events_count: int = 1,
    ) -> dict[str, object]: ...

    def get_dataset_queries(
        self,
        urn: str,
        column: str | None = None,
        source: str | None = None,
        start: int = 0,
        count: int = 10,
    ) -> dict[str, object]: ...


class GraphClient(Protocol):
    def execute_graphql(
        self,
        query: str,
        variables: dict[str, object] | None = None,
        operation_name: str | None = None,
    ) -> dict[str, object]: ...


@dataclass(frozen=True)
class _Tools:
    context: Callable[[object], AbstractContextManager[object]]
    get_entities: Callable[[list[str]], list[dict[str, object]]]
    list_schema_fields: Callable[..., dict[str, object]]
    get_lineage: Callable[..., dict[str, object]]
    get_dataset_assertions: Callable[..., dict[str, object]]
    get_dataset_queries: Callable[..., dict[str, object]]


class FixtureContextProvider:
    """Explicit demo/test provider. Live mode never falls back to this provider."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def collect(self, asset_urn: str, source_column: str) -> DataHubChangeContext:
        context = DataHubChangeContext.model_validate_json(
            self._path.read_text(encoding="utf-8")
        )
        if context.asset_urn != asset_urn:
            raise DataHubContextError("fixture asset does not match the request")
        if (
            context.source_field is None
            or context.source_field.field_path != source_column
        ):
            raise DataHubContextError(
                "fixture source column does not match the request"
            )
        return context


class DataHubContextProvider:
    """Read schema, governance, column lineage, assertions, and query usage."""

    def __init__(
        self,
        client: object,
        tools: ReadTools,
        *,
        graph_getter: Callable[[], object] | None = None,
    ) -> None:
        self._client = client
        self._tools = tools
        self._graph_getter = graph_getter

    @classmethod
    def from_connection(cls, settings: ConnectionSettings) -> DataHubContextProvider:
        try:
            context_module = import_module("datahub_agent_context")
            tools_module = import_module("datahub_agent_context.mcp_tools")
            client_module = import_module("datahub.sdk.main_client")
        except ImportError as exc:
            raise DataHubContextError(
                "Install the 'datahub' extra to use live mode"
            ) from exc
        token = (
            settings.token.get_secret_value() if settings.token is not None else None
        )
        client_factory = cast(Callable[..., object], client_module.DataHubClient)
        client = client_factory(server=settings.server, token=token)
        tools = _Tools(
            context=cast(
                Callable[..., AbstractContextManager[object]],
                context_module.DataHubContext,
            ),
            get_entities=cast(
                Callable[..., list[dict[str, object]]], tools_module.get_entities
            ),
            list_schema_fields=cast(
                Callable[..., dict[str, object]], tools_module.list_schema_fields
            ),
            get_lineage=cast(
                Callable[..., dict[str, object]], tools_module.get_lineage
            ),
            get_dataset_assertions=cast(
                Callable[..., dict[str, object]], tools_module.get_dataset_assertions
            ),
            get_dataset_queries=cast(
                Callable[..., dict[str, object]], tools_module.get_dataset_queries
            ),
        )
        return cls(
            client,
            tools,
            graph_getter=cast(Callable[[], object], context_module.get_graph),
        )

    def collect(self, asset_urn: str, source_column: str) -> DataHubChangeContext:
        try:
            with self._tools.context(self._client):
                entities = self._tools.get_entities([asset_urn])
                schema = self._tools.list_schema_fields(
                    asset_urn, keywords=None, limit=100, offset=0
                )
                lineage = self._tools.get_lineage(
                    asset_urn,
                    column=source_column,
                    upstream=False,
                    max_hops=2,
                    max_results=50,
                    offset=0,
                )
                assertions = self._collect_assertions(asset_urn)
                queries = self._tools.get_dataset_queries(
                    asset_urn, column=source_column, count=10
                )
        except Exception as exc:
            raise DataHubContextError(
                f"DataHub context read failed for {asset_urn}: {type(exc).__name__}"
            ) from exc
        if len(entities) != 1 or entities[0].get("urn") != asset_urn:
            raise DataHubContextError("DataHub did not return the requested dataset")
        entity = entities[0]
        fields = tuple(_schema_field(item) for item in _list(schema.get("fields")))
        source = next(
            (field for field in fields if field.field_path == source_column), None
        )
        remaining = _int(schema.get("remainingCount"), default=1)
        downstream, lineage_complete = _lineage(lineage)
        return DataHubChangeContext(
            asset_urn=asset_urn,
            asset_name=_entity_name(entity),
            platform=_reference_name(entity.get("platform")),
            owners=_owners(entity.get("ownership")),
            domain=_reference_name(entity.get("domain")),
            tags=_reference_names(entity.get("tags"), "tags", "tag"),
            glossary_terms=_reference_names(
                entity.get("glossaryTerms"), "terms", "term"
            ),
            schema_fields=fields,
            source_field=source,
            downstream=downstream,
            assertions=assertions,
            query_examples=_queries(queries),
            lineage_complete=remaining == 0 and lineage_complete,
            collected_at=datetime.now(UTC),
        )

    def _collect_assertions(self, asset_urn: str) -> tuple[AssertionSignal, ...]:
        tool_items = self._collect_tool_assertion_items(asset_urn)
        if tool_items is not None:
            return _assertions(tool_items)
        if self._graph_getter is None:
            raise DataHubContextError(
                "DataHub assertion search returned empty and GraphQL fallback "
                "is unavailable"
            )
        graph = cast(GraphClient, self._graph_getter())
        return _assertions(self._collect_graph_assertion_items(graph, asset_urn))

    def _collect_tool_assertion_items(
        self, asset_urn: str
    ) -> list[Mapping[str, object]] | None:
        start = 0
        total: int | None = None
        output: list[Mapping[str, object]] = []
        while total is None or start < total:
            payload = self._tools.get_dataset_assertions(
                asset_urn,
                start=start,
                count=_ASSERTION_PAGE_SIZE,
                run_events_count=1,
            )
            page_start, page_total, items = _tool_assertion_page(payload, start)
            if total is None:
                total = page_total
                if total == 0:
                    return None
            elif page_total != total:
                raise DataHubContextError(
                    "DataHub assertion total changed during pagination"
                )
            if page_start != start:
                raise DataHubContextError(
                    "DataHub assertion page did not match the requested offset"
                )
            if not items:
                raise DataHubContextError(
                    "DataHub assertion pagination made no progress"
                )
            output.extend(items)
            start += len(items)
            if start > total:
                raise DataHubContextError(
                    "DataHub assertion page exceeded the reported total"
                )
        _require_unique_assertions(output, total)
        return output

    @staticmethod
    def _collect_graph_assertion_items(
        graph: GraphClient, asset_urn: str
    ) -> list[Mapping[str, object]]:
        start = 0
        total: int | None = None
        output: list[Mapping[str, object]] = []
        while total is None or start < total:
            payload = graph.execute_graphql(
                _DATASET_ASSERTIONS_QUERY,
                variables={
                    "urn": asset_urn,
                    "start": start,
                    "count": _ASSERTION_PAGE_SIZE,
                },
                operation_name="RehearsalDatasetAssertions",
            )
            page_start, page_total, items = _graph_assertion_page(payload, start)
            if total is None:
                total = page_total
            elif page_total != total:
                raise DataHubContextError(
                    "DataHub assertion total changed during GraphQL pagination"
                )
            if page_start != start:
                raise DataHubContextError(
                    "DataHub GraphQL assertion page did not match the requested offset"
                )
            if not items:
                if total == 0:
                    break
                raise DataHubContextError(
                    "DataHub GraphQL assertion pagination made no progress"
                )
            output.extend(items)
            start += len(items)
            if start > total:
                raise DataHubContextError(
                    "DataHub GraphQL assertion page exceeded the reported total"
                )
        _require_unique_assertions(output, total)
        return output


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _text(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _int(value: object, *, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _required_nonnegative_int(value: object, *, description: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise DataHubContextError(f"DataHub returned malformed {description}")
    return value


def _required_list(value: object, *, description: str) -> list[object]:
    if not isinstance(value, list):
        raise DataHubContextError(f"DataHub returned malformed {description}")
    return value


def _required_mapping(value: object, *, description: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise DataHubContextError(f"DataHub returned malformed {description}")
    return value


def _reference_name(value: object) -> str | None:
    ref = _mapping(value)
    props = _mapping(ref.get("properties"))
    return _text(props.get("name")) or _text(ref.get("name")) or _text(ref.get("urn"))


def _reference_names(value: object, collection: str, item_key: str) -> tuple[str, ...]:
    root = _mapping(value)
    names: list[str] = []
    for raw in _list(root.get(collection)):
        ref = _mapping(_mapping(raw).get(item_key))
        name = _reference_name(ref)
        if name:
            names.append(name)
    return tuple(sorted(set(names)))


def _entity_name(entity: Mapping[str, object]) -> str:
    props = _mapping(entity.get("properties"))
    return (
        _text(props.get("name"))
        or _text(entity.get("name"))
        or _text(entity.get("urn"))
        or "unknown"
    )


def _owners(value: object) -> tuple[Owner, ...]:
    result: list[Owner] = []
    for raw in _list(_mapping(value).get("owners")):
        item = _mapping(raw)
        owner = _mapping(item.get("owner"))
        urn = _text(owner.get("urn"))
        if urn:
            result.append(
                Owner(
                    urn=urn,
                    owner_type=_text(_mapping(item.get("type")).get("name"))
                    or _text(item.get("ownershipType")),
                )
            )
    return tuple(result)


def _schema_field(value: object) -> SchemaField:
    item = _mapping(value)
    native_type = _text(item.get("nativeDataType"))
    type_root = _mapping(item.get("type"))
    native_type = native_type or _text(type_root.get("type")) or "unknown"
    tags = _reference_names(item.get("tags"), "tags", "tag")
    terms = _reference_names(item.get("glossaryTerms"), "terms", "term")
    key_value = item.get("isPartOfKey")
    raw_nullable = item.get("nullable")
    nullable = raw_nullable if isinstance(raw_nullable, bool) else None
    return SchemaField(
        field_path=_text(item.get("fieldPath")) or "unknown",
        native_type=native_type,
        nullable=nullable,
        description=_text(item.get("description")),
        is_key=key_value is True,
        tags=tags,
        glossary_terms=terms,
    )


def _lineage(payload: Mapping[str, object]) -> tuple[tuple[LineageConsumer, ...], bool]:
    root_value = payload.get("downstreams")
    if not isinstance(root_value, Mapping):
        return (), False
    root = root_value
    results_value = root.get("searchResults")
    if not isinstance(results_value, list):
        return (), False
    results = results_value
    consumers: list[LineageConsumer] = []
    result_complete = True
    for raw in results:
        if not isinstance(raw, Mapping):
            result_complete = False
            continue
        item = raw
        entity_value = item.get("entity")
        if not isinstance(entity_value, Mapping):
            result_complete = False
            continue
        entity = entity_value
        urn = _text(entity.get("urn"))
        if not urn:
            result_complete = False
            continue
        columns, columns_complete = _lineage_columns(item)
        result_complete = result_complete and columns_complete
        degree_value = item.get("degree")
        if (
            not isinstance(degree_value, int)
            or isinstance(degree_value, bool)
            or degree_value < 1
        ):
            result_complete = False
            degree_value = 1
        consumers.append(
            LineageConsumer(
                urn=urn,
                name=_entity_name(entity),
                entity_type=_text(entity.get("type")) or "dataset",
                platform=_reference_name(entity.get("platform")),
                degree=degree_value,
                impacted_columns=columns,
            )
        )
    pagination_complete = _lineage_page_complete(root, results)
    return tuple(consumers), pagination_complete and result_complete


def _lineage_columns(
    item: Mapping[str, object],
) -> tuple[tuple[str, ...], bool]:
    columns: list[str] = []
    complete = True
    shape_present = False
    if "lineageColumns" in item:
        shape_present = True
        raw_columns = item.get("lineageColumns")
        if not isinstance(raw_columns, list):
            complete = False
        else:
            for raw_column in raw_columns:
                if isinstance(raw_column, str):
                    column = _text(raw_column)
                elif isinstance(raw_column, Mapping):
                    column = _text(raw_column.get("fieldPath")) or _text(
                        raw_column.get("path")
                    )
                else:
                    column = None
                if column is None:
                    complete = False
                elif column not in columns:
                    columns.append(column)
    if "schemaField" in item:
        shape_present = True
        schema_field = item.get("schemaField")
        if not isinstance(schema_field, Mapping):
            complete = False
        else:
            column = _text(schema_field.get("fieldPath")) or _text(
                schema_field.get("path")
            )
            if column is None:
                complete = False
            elif column not in columns:
                columns.append(column)
    return tuple(columns), complete and shape_present and bool(columns)


def _lineage_page_complete(root: Mapping[str, object], results: list[object]) -> bool:
    pagination_names = ("total", "offset", "returned")
    pagination: dict[str, int] = {}
    for name in pagination_names:
        value = root.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return False
        pagination[name] = value

    # Agent Context Kit 1.6 may expose only its offset-based pagination contract,
    # while older responses also include GraphQL-style start/count aliases. When
    # either alias is present, require both and validate them; otherwise the
    # complete offset/returned/total contract remains sufficient.
    start_present = "start" in root
    count_present = "count" in root
    if start_present != count_present:
        return False
    if start_present:
        start = root.get("start")
        count = root.get("count")
        if (
            not isinstance(start, int)
            or isinstance(start, bool)
            or start < 0
            or not isinstance(count, int)
            or isinstance(count, bool)
            or count < 0
        ):
            return False
        if start != pagination["offset"] or count < pagination["returned"]:
            return False

    has_more = root.get("hasMore")
    if not isinstance(has_more, bool):
        return False
    truncated = root.get("truncatedDueToTokenBudget", False)
    if not isinstance(truncated, bool):
        return False
    returned = pagination["returned"]
    offset = pagination["offset"]
    total = pagination["total"]
    return (
        offset == 0
        and returned == len(results)
        and total == returned
        and not has_more
        and not truncated
    )


def _tool_assertion_page(
    payload: Mapping[str, object], requested_start: int
) -> tuple[int, int, list[Mapping[str, object]]]:
    if payload.get("success") is not True:
        raise DataHubContextError("DataHub assertion tool did not report success")
    data = _required_mapping(
        payload.get("data"), description="assertion pagination block"
    )
    start = _required_nonnegative_int(
        data.get("start"), description="assertion page start"
    )
    count = _required_nonnegative_int(
        data.get("count"), description="assertion page count"
    )
    total = _required_nonnegative_int(data.get("total"), description="assertion total")
    raw_items = _required_list(
        data.get("assertions"), description="assertion result list"
    )
    truncated = data.get("truncatedDueToTokenBudget", False)
    if not isinstance(truncated, bool):
        raise DataHubContextError(
            "DataHub returned malformed assertion truncation metadata"
        )
    items = _assertion_item_mappings(raw_items)
    if count != len(items):
        raise DataHubContextError("DataHub assertion page count did not match results")
    if start != requested_start or start + count > total:
        raise DataHubContextError("DataHub assertion pagination was inconsistent")
    if truncated and count == 0 and start < total:
        raise DataHubContextError(
            "DataHub assertion page was truncated before returning a result"
        )
    return start, total, items


def _graph_assertion_page(
    payload: Mapping[str, object], requested_start: int
) -> tuple[int, int, list[Mapping[str, object]]]:
    dataset = _required_mapping(
        payload.get("dataset"), description="GraphQL dataset assertion result"
    )
    page = _required_mapping(
        dataset.get("assertions"), description="GraphQL assertion pagination block"
    )
    start = _required_nonnegative_int(
        page.get("start"), description="GraphQL assertion page start"
    )
    count = _required_nonnegative_int(
        page.get("count"), description="GraphQL assertion page count"
    )
    total = _required_nonnegative_int(
        page.get("total"), description="GraphQL assertion total"
    )
    raw_items = _required_list(
        page.get("assertions"), description="GraphQL assertion result list"
    )
    items = _assertion_item_mappings(raw_items)
    if count != len(items):
        raise DataHubContextError(
            "DataHub GraphQL assertion page count did not match results"
        )
    if start != requested_start or start + count > total:
        raise DataHubContextError(
            "DataHub GraphQL assertion pagination was inconsistent"
        )
    return start, total, items


def _assertion_item_mappings(
    raw_items: list[object],
) -> list[Mapping[str, object]]:
    items: list[Mapping[str, object]] = []
    for raw in raw_items:
        if not isinstance(raw, Mapping):
            raise DataHubContextError("DataHub returned a malformed assertion")
        items.append(raw)
    return items


def _require_unique_assertions(
    items: list[Mapping[str, object]], total: int | None
) -> None:
    if total is None or len(items) != total:
        raise DataHubContextError("DataHub assertion collection was incomplete")
    urns = [_text(item.get("urn")) for item in items]
    if any(urn is None for urn in urns) or len(set(urns)) != len(urns):
        raise DataHubContextError(
            "DataHub assertion collection contained missing or duplicate URNs"
        )


def _assertions(
    items: list[Mapping[str, object]],
) -> tuple[AssertionSignal, ...]:
    output: list[AssertionSignal] = []
    for item in items:
        urn = _text(item.get("urn"))
        assertion_type = _text(item.get("type"))
        info = item.get("info")
        if assertion_type is None and isinstance(info, Mapping):
            assertion_type = _text(info.get("type"))
        if urn is None or assertion_type is None:
            raise DataHubContextError("DataHub returned an incomplete assertion")
        output.append(
            AssertionSignal(
                urn=urn,
                assertion_type=assertion_type,
                status=_assertion_status(item),
                column=_assertion_column(item),
            )
        )
    return tuple(output)


def _assertion_status(item: Mapping[str, object]) -> str | None:
    # Agent Context summaries always carry runSummary, but its response cleaner
    # removes latestResultType when an assertion has never run. Raw GraphQL
    # assertions instead carry runEvents. Preserve "not run" as unknown rather
    # than rejecting a truthful empty history.
    if "latestResultType" in item or "runSummary" in item:
        raw_status = item.get("latestResultType")
    else:
        run_events = _required_mapping(
            item.get("runEvents"), description="assertion run event block"
        )
        events = _required_list(
            run_events.get("runEvents"), description="assertion run event list"
        )
        if not events:
            return None
        event = _required_mapping(events[0], description="assertion run event")
        result = event.get("result")
        if result is None:
            return None
        raw_status = _required_mapping(result, description="assertion run result").get(
            "type"
        )
    if raw_status is None:
        return None
    status = _text(raw_status)
    if status is None:
        raise DataHubContextError("DataHub returned a malformed assertion result")
    normalized = {
        "SUCCESS": "PASSING",
        "PASSING": "PASSING",
        "FAILURE": "FAILING",
        "FAILING": "FAILING",
        "ERROR": "ERROR",
    }.get(status.upper())
    if normalized is None:
        raise DataHubContextError(
            f"DataHub returned unsupported assertion result type: {status}"
        )
    return normalized


def _assertion_column(item: Mapping[str, object]) -> str | None:
    direct = _text(item.get("column"))
    if direct is not None:
        return direct
    info = item.get("info")
    if not isinstance(info, Mapping):
        return None
    assertion_type = _text(info.get("type"))
    if assertion_type == "FIELD":
        field_assertion = _mapping(info.get("fieldAssertion"))
        for key in ("fieldMetricAssertion", "fieldValuesAssertion"):
            field = _mapping(_mapping(field_assertion.get(key)).get("field"))
            if path := _text(field.get("path")):
                return path
    elif assertion_type == "DATASET":
        fields = _list(_mapping(info.get("datasetAssertion")).get("fields"))
        if len(fields) == 1:
            return _text(_mapping(fields[0]).get("path"))
    elif assertion_type == "CUSTOM":
        field = _mapping(_mapping(info.get("customAssertion")).get("field"))
        return _text(field.get("path"))
    return None


def _queries(payload: Mapping[str, object]) -> tuple[QuerySignal, ...]:
    output: list[QuerySignal] = []
    for raw in _list(payload.get("queries")):
        props = _mapping(_mapping(raw).get("properties"))
        statement = _text(_mapping(props.get("statement")).get("value"))
        if statement:
            output.append(
                QuerySignal(
                    source=_text(props.get("source")) or "UNKNOWN",
                    statement=statement,
                )
            )
    return tuple(output)
