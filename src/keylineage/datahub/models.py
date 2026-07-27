"""Typed, read-only metadata returned by the DataHub context boundary."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlsplit

from pydantic import AwareDatetime, Field, SecretStr, field_validator, model_validator

from keylineage.domain._base import NonEmptyString, StrictFrozenModel


class DataHubConnectionSettings(StrictFrozenModel):
    """Connection inputs for a DataHub client with a bounded HTTP timeout."""

    server: NonEmptyString
    token: SecretStr | None = Field(default=None, repr=False)
    request_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    retry_max_times: int = Field(default=1, ge=0, le=3)

    @field_validator("server")
    @classmethod
    def server_is_a_safe_http_origin(cls, value: str) -> str:
        try:
            parsed = urlsplit(value)
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("DataHub server URL is invalid") from exc

        if parsed.username is not None or parsed.password is not None:
            raise ValueError("DataHub server URL cannot contain userinfo")
        if "#" in value:
            raise ValueError("DataHub server URL cannot contain a fragment")
        if hostname is None:
            raise ValueError("DataHub server URL requires a hostname")

        scheme = parsed.scheme.lower()
        loopback_http_hosts = {"localhost", "127.0.0.1", "::1"}
        if scheme == "http" and hostname.lower() in loopback_http_hosts:
            return value
        if scheme != "https":
            raise ValueError(
                "DataHub server URL requires HTTPS except for loopback HTTP"
            )
        return value


class DataHubQueryLimits(StrictFrozenModel):
    """Hard limits applied independently to both lineage directions."""

    max_hops: int = Field(default=2, ge=1, le=2)
    max_results_per_direction: int = Field(default=25, ge=1, le=100)


class DataHubNamedReference(StrictFrozenModel):
    """A DataHub entity identity with an optional catalog name."""

    urn: NonEmptyString
    name: NonEmptyString | None = None


class DataHubOwnerReference(StrictFrozenModel):
    """An owner identity without copying profile data or email addresses."""

    urn: NonEmptyString
    ownership_type: NonEmptyString | None = None
    ownership_type_urn: NonEmptyString | None = None


class DataHubLineageNode(StrictFrozenModel):
    """One upstream or downstream entity returned by DataHub."""

    urn: NonEmptyString
    entity_type: NonEmptyString | None = None
    name: NonEmptyString | None = None
    degree: int = Field(ge=1)


class DataHubLineageSlice(StrictFrozenModel):
    """One bounded direction of a lineage query."""

    nodes: tuple[DataHubLineageNode, ...]
    reported_total: int | None = Field(default=None, ge=0)
    source_result_count: int = Field(ge=0)
    max_hops: int = Field(ge=1, le=2)
    requested_limit: int = Field(ge=1, le=100)
    is_truncated: bool

    @model_validator(mode="after")
    def bounds_and_completeness_are_consistent(self) -> DataHubLineageSlice:
        if self.source_result_count > self.requested_limit:
            raise ValueError("source_result_count exceeded requested_limit")
        if len(self.nodes) != self.source_result_count:
            raise ValueError("normalized lineage nodes must match source results")
        if len({node.urn for node in self.nodes}) != len(self.nodes):
            raise ValueError("lineage nodes must have unique URNs")
        if (
            self.reported_total is not None
            and self.reported_total < self.source_result_count
        ):
            raise ValueError("reported_total cannot be smaller than source results")
        if (
            self.reported_total is not None
            and self.reported_total > self.source_result_count
            and not self.is_truncated
        ):
            raise ValueError("partial lineage cannot be marked complete")
        if any(node.degree > self.max_hops for node in self.nodes):
            raise ValueError("lineage node degree exceeded max_hops")
        return self


class DataHubAssetSnapshot(StrictFrozenModel):
    """Authoritative catalog metadata for one asset and its bounded lineage.

    This is intentionally not ``AssetContext``. It contains no inferred crypto state,
    legal-hold status, recovery route, incident state, or backend capability.
    """

    urn: NonEmptyString
    collected_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    entity_type: NonEmptyString | None = None
    name: NonEmptyString | None = None
    platform: DataHubNamedReference | None = None
    owners: tuple[DataHubOwnerReference, ...] = ()
    domain: DataHubNamedReference | None = None
    tags: tuple[DataHubNamedReference, ...] = ()
    glossary_terms: tuple[DataHubNamedReference, ...] = ()
    upstream: DataHubLineageSlice
    downstream: DataHubLineageSlice
