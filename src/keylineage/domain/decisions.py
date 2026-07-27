"""Auditable policy-decision value objects."""

from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from keylineage.domain._base import NonEmptyString, Sha256Digest, StrictFrozenModel
from keylineage.domain.context import (
    ContextSource,
    CryptoState,
    LegalHoldStatus,
    RetainedVersionsStatus,
)
from keylineage.domain.events import EventKind, Evidence, ExposurePossibility


class RemediationMode(StrEnum):
    FAST_REWRAP = "FAST_REWRAP"
    DEEP_ROTATE = "DEEP_ROTATE"
    BLOCK = "BLOCK"


class BlockReason(StrEnum):
    EVENT_SCOPE_MISMATCH = "EVENT_SCOPE_MISMATCH"
    CATALOG_CONTEXT_NOT_LIVE = "CATALOG_CONTEXT_NOT_LIVE"
    MISSING_OWNER = "MISSING_OWNER"
    MISSING_RECOVERY_ROUTE = "MISSING_RECOVERY_ROUTE"
    INCOMPLETE_LINEAGE = "INCOMPLETE_LINEAGE"
    CRYPTO_STATE_NOT_ACTIONABLE = "CRYPTO_STATE_NOT_ACTIONABLE"
    BACKEND_VERIFICATION_UNAVAILABLE = "BACKEND_VERIFICATION_UNAVAILABLE"
    CONTEXT_CONFLICT = "CONTEXT_CONFLICT"
    LEGAL_HOLD_STATUS_UNKNOWN = "LEGAL_HOLD_STATUS_UNKNOWN"
    DATA_KEY_TRUST_UNKNOWN = "DATA_KEY_TRUST_UNKNOWN"
    RECIPIENT_PRIVATE_KEY_TRUST_UNKNOWN = "RECIPIENT_PRIVATE_KEY_TRUST_UNKNOWN"
    WRAPPING_KEY_TRUST_UNKNOWN = "WRAPPING_KEY_TRUST_UNKNOWN"
    NO_SAFE_DETERMINISTIC_POLICY = "NO_SAFE_DETERMINISTIC_POLICY"


class ResidualRisk(StrEnum):
    REMEDIATION_NOT_EXECUTED = "REMEDIATION_NOT_EXECUTED"
    HISTORIC_COPY_RISK = "HISTORIC_COPY_RISK"
    COPIED_PLAINTEXT_RISK = "COPIED_PLAINTEXT_RISK"
    CACHED_KEY_RISK = "CACHED_KEY_RISK"
    RETAINED_VERSION_RISK = "RETAINED_VERSION_RISK"
    RETAINED_VERSION_STATUS_UNKNOWN = "RETAINED_VERSION_STATUS_UNKNOWN"
    OLD_VERSION_EXPOSURE = "OLD_VERSION_EXPOSURE"
    RECOVERY_IDENTITY_VERIFICATION_REQUIRED = "RECOVERY_IDENTITY_VERIFICATION_REQUIRED"
    STORAGE_AND_ROLLBACK_PLAN_REQUIRED = "STORAGE_AND_ROLLBACK_PLAN_REQUIRED"
    COMPATIBILITY_VALIDATION_REQUIRED = "COMPATIBILITY_VALIDATION_REQUIRED"
    COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA = "COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA"
    REWRAPPING_ALONE_INSUFFICIENT = "REWRAPPING_ALONE_INSUFFICIENT"
    ACTIVE_LEGAL_HOLD_RETAINS_OLD_COPIES = "ACTIVE_LEGAL_HOLD_RETAINS_OLD_COPIES"


class PolicyRule(StrEnum):
    CONTEXT_SAFETY_GATE = "CONTEXT_SAFETY_GATE"
    CONTENT_MIGRATION = "CONTENT_MIGRATION"
    SCHEDULED_DEEP_ROTATION = "SCHEDULED_DEEP_ROTATION"
    DATA_KEY_COMPROMISE = "DATA_KEY_COMPROMISE"
    RECIPIENT_PRIVATE_KEY_COMPROMISE = "RECIPIENT_PRIVATE_KEY_COMPROMISE"
    WRAPPING_KEY_COMPROMISE = "WRAPPING_KEY_COMPROMISE"
    ROUTINE_TRUSTED_KEY_CHANGE = "ROUTINE_TRUSTED_KEY_CHANGE"
    NO_SAFE_POLICY_MATCH = "NO_SAFE_POLICY_MATCH"


class DecisionEvidence(StrictFrozenModel):
    """The normalized facts that materially influenced a decision."""

    event_kind: EventKind
    requires_content_migration: bool
    data_key_compromise: Evidence
    recipient_private_key_compromise: Evidence
    wrapping_key_compromise: Evidence
    effective_old_ciphertext_access: ExposurePossibility
    event_scope_matches_asset: bool
    context_source: ContextSource
    owner_count: int = Field(ge=0)
    upstream_asset_count: int = Field(ge=0)
    downstream_asset_count: int = Field(ge=0)
    lineage_is_complete: bool
    crypto_state: CryptoState
    recovery_route_present: bool
    expected_backend_target_id: NonEmptyString
    evidence_backend_target_id: NonEmptyString | None
    evidence_backend_asset_urn: NonEmptyString | None
    backend_can_independently_verify: bool
    legal_hold_status: LegalHoldStatus
    retained_versions: RetainedVersionsStatus
    context_conflicts: tuple[NonEmptyString, ...]

    @property
    def requires_deep_rotation(self) -> bool:
        compromise = {Evidence.SUSPECTED, Evidence.CONFIRMED}
        return (
            self.requires_content_migration
            or self.event_kind
            in {
                EventKind.CONTENT_CIPHER_MIGRATION,
                EventKind.FILE_FORMAT_MIGRATION,
                EventKind.SCHEDULED_DEEP_ROTATION,
            }
            or self.data_key_compromise in compromise
            or self.wrapping_key_compromise in compromise
            or (
                self.recipient_private_key_compromise in compromise
                and self.effective_old_ciphertext_access
                in {ExposurePossibility.UNKNOWN, ExposurePossibility.YES}
            )
        )


class Decision(StrictFrozenModel):
    event_id: NonEmptyString
    asset_urn: NonEmptyString
    context_snapshot_hash: Sha256Digest
    policy_version: NonEmptyString
    mode: RemediationMode
    matched_rule: PolicyRule
    reason: NonEmptyString
    block_reasons: tuple[BlockReason, ...] = ()
    residual_risks: tuple[ResidualRisk, ...]
    evidence: DecisionEvidence

    @model_validator(mode="after")
    def mode_is_consistent_with_safety_evidence(self) -> Self:
        if not self.residual_risks:
            raise ValueError("every decision must disclose at least one residual risk")
        if self.mode is RemediationMode.BLOCK and not self.block_reasons:
            raise ValueError("BLOCK decisions require at least one block reason")
        if self.mode is not RemediationMode.BLOCK and self.block_reasons:
            raise ValueError("executable decisions cannot contain block reasons")
        if self.mode is not RemediationMode.BLOCK:
            unsafe_evidence = (
                not self.evidence.event_scope_matches_asset
                or self.evidence.context_source is not ContextSource.DATAHUB
                or self.evidence.owner_count == 0
                or not self.evidence.recovery_route_present
                or not self.evidence.lineage_is_complete
                or self.evidence.crypto_state
                in {CryptoState.BLOCKED, CryptoState.UNKNOWN}
                or self.evidence.evidence_backend_target_id is None
                or self.evidence.evidence_backend_target_id
                != self.evidence.expected_backend_target_id
                or self.evidence.evidence_backend_asset_urn != self.asset_urn
                or not self.evidence.backend_can_independently_verify
                or self.evidence.legal_hold_status is LegalHoldStatus.UNKNOWN
                or bool(self.evidence.context_conflicts)
                or Evidence.UNKNOWN
                in {
                    self.evidence.data_key_compromise,
                    self.evidence.recipient_private_key_compromise,
                    self.evidence.wrapping_key_compromise,
                }
            )
            if unsafe_evidence:
                raise ValueError(
                    "executable decisions require complete trusted safety evidence"
                )
            if (
                self.mode is RemediationMode.FAST_REWRAP
                and self.evidence.requires_deep_rotation
            ):
                raise ValueError("deep-rotation evidence can never produce FAST_REWRAP")
            compromise = {Evidence.SUSPECTED, Evidence.CONFIRMED}
            if self.evidence.requires_content_migration or self.evidence.event_kind in {
                EventKind.CONTENT_CIPHER_MIGRATION,
                EventKind.FILE_FORMAT_MIGRATION,
            }:
                expected_mode = RemediationMode.DEEP_ROTATE
                expected_rule = PolicyRule.CONTENT_MIGRATION
            elif self.evidence.event_kind is EventKind.SCHEDULED_DEEP_ROTATION:
                expected_mode = RemediationMode.DEEP_ROTATE
                expected_rule = PolicyRule.SCHEDULED_DEEP_ROTATION
            elif self.evidence.data_key_compromise in compromise:
                expected_mode = RemediationMode.DEEP_ROTATE
                expected_rule = PolicyRule.DATA_KEY_COMPROMISE
            elif (
                self.evidence.recipient_private_key_compromise in compromise
                and self.evidence.effective_old_ciphertext_access
                in {ExposurePossibility.UNKNOWN, ExposurePossibility.YES}
            ):
                expected_mode = RemediationMode.DEEP_ROTATE
                expected_rule = PolicyRule.RECIPIENT_PRIVATE_KEY_COMPROMISE
            elif self.evidence.wrapping_key_compromise in compromise:
                expected_mode = RemediationMode.DEEP_ROTATE
                expected_rule = PolicyRule.WRAPPING_KEY_COMPROMISE
            elif self.evidence.event_kind in {
                EventKind.ROUTINE_OFFBOARDING,
                EventKind.RECIPIENT_CHANGE,
                EventKind.RECOVERY_ROUTE_CHANGE,
                EventKind.WRAPPER_ALGORITHM_UPGRADE,
                EventKind.KEM_ALGORITHM_UPGRADE,
            }:
                expected_mode = RemediationMode.FAST_REWRAP
                expected_rule = PolicyRule.ROUTINE_TRUSTED_KEY_CHANGE
            else:
                raise ValueError(
                    "executable decisions require a deterministic policy match"
                )
            if self.mode is not expected_mode or self.matched_rule is not expected_rule:
                raise ValueError(
                    "executable decision mode and rule must match its evidence"
                )
        return self
