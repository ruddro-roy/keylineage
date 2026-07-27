"""Normalized DataHub context used by deterministic policy evaluation."""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum

from pydantic import AwareDatetime, Field, computed_field, model_validator

from keylineage.domain._base import NonEmptyString, Sha256Digest, StrictFrozenModel
from keylineage.domain.events import ExposurePossibility


class OwnerType(StrEnum):
    DATA_OWNER = "DATAOWNER"
    TECHNICAL_OWNER = "TECHNICAL_OWNER"
    PLATFORM_OWNER = "PLATFORM_OWNER"
    SECURITY_OWNER = "SECURITY_OWNER"


class LegalHoldStatus(StrEnum):
    NONE = "NONE"
    ACTIVE = "ACTIVE"
    UNKNOWN = "UNKNOWN"


class RetainedVersionsStatus(StrEnum):
    NONE = "NONE"
    PRESENT = "PRESENT"
    UNKNOWN = "UNKNOWN"


class CryptoState(StrEnum):
    COMPLIANT = "COMPLIANT"
    ROTATION_DUE = "ROTATION_DUE"
    REMEDIATION_REQUIRED = "REMEDIATION_REQUIRED"
    BLOCKED = "BLOCKED"
    UNKNOWN = "UNKNOWN"


class ContextSource(StrEnum):
    DATAHUB = "DATAHUB"
    OFFLINE_FIXTURE = "OFFLINE_FIXTURE"


class Owner(StrictFrozenModel):
    urn: NonEmptyString
    type: OwnerType


class UsageContext(StrictFrozenModel):
    query_count_30d: int = Field(ge=0)
    critical_consumers: int = Field(ge=0)


class CryptoContext(StrictFrozenModel):
    state: CryptoState
    backend: NonEmptyString
    target_id: NonEmptyString
    profile: NonEmptyString
    key_generation: int = Field(ge=0)
    policy_digest: NonEmptyString
    recipients: tuple[NonEmptyString, ...] = Field(min_length=1)
    last_rotated_at: AwareDatetime | None
    retained_versions: RetainedVersionsStatus
    recovery_route_present: bool

    @model_validator(mode="after")
    def recipients_are_unique(self) -> CryptoContext:
        if len(set(self.recipients)) != len(self.recipients):
            raise ValueError("crypto recipients must be unique")
        return self


class BackendTrustEvidence(StrictFrozenModel):
    """Runtime evidence produced from a pinned backend, never catalog input."""

    backend: NonEmptyString
    asset_urn: NonEmptyString
    target_id: NonEmptyString
    executable_sha256: Sha256Digest
    inspection_succeeded: bool
    verify_authorized_decrypt: bool
    verify_removed_recipient_failure: bool
    verify_payload_identity: bool

    @property
    def can_independently_verify(self) -> bool:
        return (
            self.inspection_succeeded
            and self.verify_authorized_decrypt
            and self.verify_removed_recipient_failure
            and self.verify_payload_identity
        )


class AssetContext(StrictFrozenModel):
    """A frozen context snapshot, including all safety-gating facts."""

    asset_urn: NonEmptyString
    name: NonEmptyString
    context_source: ContextSource = ContextSource.OFFLINE_FIXTURE
    catalog_collected_at: AwareDatetime | None = None
    owners: tuple[Owner, ...]
    domain: NonEmptyString | None = None
    tags: tuple[NonEmptyString, ...] = ()
    glossary_terms: tuple[NonEmptyString, ...] = ()
    upstream: tuple[NonEmptyString, ...] = ()
    downstream: tuple[NonEmptyString, ...] = ()
    open_incidents: tuple[NonEmptyString, ...] = ()
    usage: UsageContext
    crypto: CryptoContext
    lineage_is_complete: bool = False
    old_ciphertext_access_possible: ExposurePossibility = ExposurePossibility.UNKNOWN
    legal_hold_status: LegalHoldStatus = LegalHoldStatus.UNKNOWN
    context_conflicts: tuple[NonEmptyString, ...] = ()

    @model_validator(mode="after")
    def live_context_has_collection_time(self) -> AssetContext:
        if (
            self.context_source is ContextSource.DATAHUB
            and self.catalog_collected_at is None
        ):
            raise ValueError("DataHub context requires catalog_collected_at")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def context_snapshot_hash(self) -> str:
        """Return a canonical digest that callers cannot override."""

        payload = self.model_dump(mode="json", exclude_computed_fields=True)
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(canonical).hexdigest()}"
