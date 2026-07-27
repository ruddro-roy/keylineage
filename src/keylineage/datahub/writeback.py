"""Replay-safe DataHub remediation writeback through Agent Context tools."""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import StrEnum
from importlib import import_module as _import_module
from typing import Annotated, Literal, Protocol, TypeAlias, cast

from pydantic import Field, StringConstraints, field_validator, model_validator

from keylineage.datahub.models import DataHubConnectionSettings
from keylineage.domain._base import NonEmptyString, StrictFrozenModel

DataHubDocumentType: TypeAlias = Literal[
    "Insight",
    "Decision",
    "FAQ",
    "Analysis",
    "Summary",
    "Recommendation",
    "Note",
    "Context",
]
StructuredPropertyValue: TypeAlias = str | float | int
ConciseDescription = Annotated[
    str,
    StringConstraints(
        strict=True,
        strip_whitespace=True,
        min_length=1,
        max_length=512,
    ),
]


class DataHubWritebackError(RuntimeError):
    """A failed or malformed DataHub remediation writeback."""


class DataHubWriteOperation(StrEnum):
    """Stable operation identifiers suitable for a UI timeline."""

    STATE_TAGS = "state_tags"
    STRUCTURED_PROPERTIES = "structured_properties"
    DESCRIPTION = "description"
    DOCUMENT = "document"


class DataHubWritebackRequest(StrictFrozenModel):
    """Complete, deterministic metadata update for one verified remediation."""

    asset_urn: NonEmptyString
    state_tag_urns: tuple[NonEmptyString, ...] = Field(min_length=1)
    structured_properties: dict[
        NonEmptyString,
        tuple[StructuredPropertyValue, ...],
    ] = Field(min_length=1)
    description: ConciseDescription
    document_urn: NonEmptyString
    document_type: DataHubDocumentType = "Decision"
    document_title: NonEmptyString
    document_content: NonEmptyString
    document_topics: tuple[NonEmptyString, ...] = ()

    @field_validator("asset_urn")
    @classmethod
    def asset_urn_is_datahub_urn(cls, value: str) -> str:
        if not value.startswith("urn:li:"):
            raise ValueError("asset_urn must be a DataHub URN")
        return value

    @field_validator("document_urn")
    @classmethod
    def document_urn_is_document(cls, value: str) -> str:
        if not value.startswith("urn:li:document:"):
            raise ValueError("document_urn must be a DataHub Document URN")
        return value

    @model_validator(mode="after")
    def collections_are_deterministic_and_nonempty(self) -> DataHubWritebackRequest:
        if len(set(self.state_tag_urns)) != len(self.state_tag_urns):
            raise ValueError("state_tag_urns must be unique")
        if len(set(self.document_topics)) != len(self.document_topics):
            raise ValueError("document_topics must be unique")
        for property_urn, values in self.structured_properties.items():
            if not property_urn.startswith("urn:li:structuredProperty:"):
                raise ValueError(
                    "structured property keys must be DataHub Structured Property URNs"
                )
            if not values:
                raise ValueError("structured property values cannot be empty")
            for value in values:
                if isinstance(value, bool):
                    raise ValueError("structured property values cannot be booleans")
                if isinstance(value, str) and not value.strip():
                    raise ValueError(
                        "structured property string values cannot be empty"
                    )
                if isinstance(value, float) and not math.isfinite(value):
                    raise ValueError("structured property numbers must be finite")
        return self


class DataHubWriteEvidence(StrictFrozenModel):
    """One validated Agent Context mutation result."""

    operation: DataHubWriteOperation
    resource_urn: NonEmptyString
    success: Literal[True]
    message: NonEmptyString


class DataHubWritebackResult(StrictFrozenModel):
    """Display-ready evidence that all requested metadata writes succeeded."""

    asset_urn: NonEmptyString
    document_urn: NonEmptyString
    state_tag_urns: tuple[NonEmptyString, ...]
    structured_property_urns: tuple[NonEmptyString, ...]
    evidence: tuple[DataHubWriteEvidence, ...] = Field(min_length=4, max_length=4)
    succeeded: Literal[True] = True

    @model_validator(mode="after")
    def contains_each_operation_once(self) -> DataHubWritebackResult:
        operations = tuple(item.operation for item in self.evidence)
        if set(operations) != set(DataHubWriteOperation):
            raise ValueError("writeback evidence must contain every operation once")
        if len(set(operations)) != len(operations):
            raise ValueError("writeback evidence operations must be unique")
        return self


class DataHubWriteTools(Protocol):
    """Agent Context mutation surface used by the writeback adapter."""

    def context(self, client: object) -> AbstractContextManager[object]: ...

    def add_tags(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str | None] | None = None,
    ) -> dict[str, object]: ...

    def add_structured_properties(
        self,
        property_values: dict[str, list[StructuredPropertyValue]],
        entity_urns: list[str],
    ) -> dict[str, object]: ...

    def update_description(
        self,
        entity_urn: str,
        operation: Literal["replace", "append", "remove"] = "replace",
        description: str | None = None,
        column_path: str | None = None,
    ) -> dict[str, object]: ...

    def save_document(
        self,
        document_type: DataHubDocumentType,
        title: str,
        content: str,
        urn: str | None = None,
        topics: list[str] | None = None,
        related_documents: list[str] | None = None,
        related_assets: list[str] | None = None,
    ) -> dict[str, object]: ...


class _ContextFactory(Protocol):
    def __call__(self, client: object) -> AbstractContextManager[object]: ...


class _AddTags(Protocol):
    def __call__(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str | None] | None = None,
    ) -> dict[str, object]: ...


class _AddStructuredProperties(Protocol):
    def __call__(
        self,
        property_values: dict[str, list[StructuredPropertyValue]],
        entity_urns: list[str],
    ) -> dict[str, object]: ...


class _UpdateDescription(Protocol):
    def __call__(
        self,
        entity_urn: str,
        operation: Literal["replace", "append", "remove"] = "replace",
        description: str | None = None,
        column_path: str | None = None,
    ) -> dict[str, object]: ...


class _SaveDocument(Protocol):
    def __call__(
        self,
        document_type: DataHubDocumentType,
        title: str,
        content: str,
        urn: str | None = None,
        topics: list[str] | None = None,
        related_documents: list[str] | None = None,
        related_assets: list[str] | None = None,
    ) -> dict[str, object]: ...


@dataclass(frozen=True)
class _AgentContextWriteTools:
    context_factory: _ContextFactory
    add_tags_function: _AddTags
    add_structured_properties_function: _AddStructuredProperties
    update_description_function: _UpdateDescription
    save_document_function: _SaveDocument

    def context(self, client: object) -> AbstractContextManager[object]:
        return self.context_factory(client)

    def add_tags(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str | None] | None = None,
    ) -> dict[str, object]:
        return self.add_tags_function(tag_urns, entity_urns, column_paths)

    def add_structured_properties(
        self,
        property_values: dict[str, list[StructuredPropertyValue]],
        entity_urns: list[str],
    ) -> dict[str, object]:
        return self.add_structured_properties_function(property_values, entity_urns)

    def update_description(
        self,
        entity_urn: str,
        operation: Literal["replace", "append", "remove"] = "replace",
        description: str | None = None,
        column_path: str | None = None,
    ) -> dict[str, object]:
        return self.update_description_function(
            entity_urn,
            operation,
            description,
            column_path,
        )

    def save_document(
        self,
        document_type: DataHubDocumentType,
        title: str,
        content: str,
        urn: str | None = None,
        topics: list[str] | None = None,
        related_documents: list[str] | None = None,
        related_assets: list[str] | None = None,
    ) -> dict[str, object]:
        return self.save_document_function(
            document_type,
            title,
            content,
            urn,
            topics,
            related_documents,
            related_assets,
        )


@dataclass(frozen=True)
class _DataHubWriteApi:
    config_factory: Callable[..., object]
    client_factory: Callable[..., object]
    tools: DataHubWriteTools


def _load_datahub_write_api() -> _DataHubWriteApi:
    try:
        context_module = _import_module("datahub_agent_context")
        tools_module = _import_module("datahub_agent_context.mcp_tools")
        client_module = _import_module("datahub.sdk.main_client")
        config_module = _import_module("datahub.ingestion.graph.config")
    except ImportError as error:
        raise DataHubWritebackError(
            "DataHub writeback support is unavailable; install the pinned "
            "KeyLineage DataHub dependency set"
        ) from error

    try:
        tools = _AgentContextWriteTools(
            context_factory=cast(_ContextFactory, context_module.DataHubContext),
            add_tags_function=cast(_AddTags, tools_module.add_tags),
            add_structured_properties_function=cast(
                _AddStructuredProperties,
                tools_module.add_structured_properties,
            ),
            update_description_function=cast(
                _UpdateDescription,
                tools_module.update_description,
            ),
            save_document_function=cast(_SaveDocument, tools_module.save_document),
        )
        client_factory = cast(Callable[..., object], client_module.DataHubClient)
        config_factory = cast(Callable[..., object], config_module.DatahubClientConfig)
    except AttributeError as error:
        raise DataHubWritebackError(
            "Installed DataHub packages do not expose the pinned writeback API"
        ) from error

    return _DataHubWriteApi(
        config_factory=config_factory,
        client_factory=client_factory,
        tools=tools,
    )


class DataHubWritebackAdapter:
    """Apply one complete remediation update through Agent Context mutations.

    Replays use additive tag assignment, structured-property upsert, description
    replacement, and a caller-supplied stable Document URN. Repeating the same
    request therefore converges on the same DataHub state.
    """

    def __init__(
        self, client: object, *, tools: DataHubWriteTools | None = None
    ) -> None:
        self._client = client
        self._tools = tools or _load_datahub_write_api().tools

    @classmethod
    def from_connection(
        cls,
        connection: DataHubConnectionSettings,
    ) -> DataHubWritebackAdapter:
        api = _load_datahub_write_api()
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
        return cls(client, tools=api.tools)

    def apply(self, request: DataHubWritebackRequest) -> DataHubWritebackResult:
        """Apply every mutation and return only validated success evidence."""

        state_tags = sorted(request.state_tag_urns)
        property_values = {
            urn: list(request.structured_properties[urn])
            for urn in sorted(request.structured_properties)
        }
        topics = sorted(request.document_topics)

        try:
            with self._tools.context(self._client):
                tags = _validate_response(
                    DataHubWriteOperation.STATE_TAGS,
                    request.asset_urn,
                    self._tools.add_tags(
                        tag_urns=state_tags,
                        entity_urns=[request.asset_urn],
                    ),
                )
                properties = _validate_response(
                    DataHubWriteOperation.STRUCTURED_PROPERTIES,
                    request.asset_urn,
                    self._tools.add_structured_properties(
                        property_values=property_values,
                        entity_urns=[request.asset_urn],
                    ),
                )
                description = _validate_response(
                    DataHubWriteOperation.DESCRIPTION,
                    request.asset_urn,
                    self._tools.update_description(
                        entity_urn=request.asset_urn,
                        operation="replace",
                        description=request.description,
                    ),
                    expected_response_urn=request.asset_urn,
                )
                document = _validate_response(
                    DataHubWriteOperation.DOCUMENT,
                    request.document_urn,
                    self._tools.save_document(
                        document_type=request.document_type,
                        title=request.document_title,
                        content=request.document_content,
                        urn=request.document_urn,
                        topics=topics or None,
                        related_assets=[request.asset_urn],
                    ),
                    expected_response_urn=request.document_urn,
                )
        except DataHubWritebackError:
            raise
        except Exception:
            raise DataHubWritebackError(
                "DataHub remediation writeback failed"
            ) from None

        return DataHubWritebackResult(
            asset_urn=request.asset_urn,
            document_urn=request.document_urn,
            state_tag_urns=tuple(state_tags),
            structured_property_urns=tuple(property_values),
            evidence=(tags, properties, description, document),
        )


def _validate_response(
    operation: DataHubWriteOperation,
    resource_urn: str,
    response: Mapping[str, object],
    *,
    expected_response_urn: str | None = None,
) -> DataHubWriteEvidence:
    if response.get("success") is not True:
        raise DataHubWritebackError(
            f"DataHub {operation.value} write was not confirmed"
        )

    message = response.get("message")
    if not isinstance(message, str) or not message.strip():
        raise DataHubWritebackError(
            f"DataHub {operation.value} response omitted a success message"
        )

    if expected_response_urn is not None:
        returned_urn = response.get("urn")
        if returned_urn != expected_response_urn:
            raise DataHubWritebackError(
                f"DataHub {operation.value} response referenced a different resource"
            )

    return DataHubWriteEvidence(
        operation=operation,
        resource_urn=resource_urn,
        success=True,
        message=message,
    )
