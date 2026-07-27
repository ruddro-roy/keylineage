"""Conservative, deterministic remediation policy."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TypeVar

from keylineage.domain.context import (
    AssetContext,
    BackendTrustEvidence,
    ContextSource,
    CryptoState,
    LegalHoldStatus,
    RetainedVersionsStatus,
)
from keylineage.domain.decisions import (
    BlockReason,
    Decision,
    DecisionEvidence,
    PolicyRule,
    RemediationMode,
    ResidualRisk,
)
from keylineage.domain.events import (
    CryptoEvent,
    EventKind,
    Evidence,
    ExposurePossibility,
    SubjectType,
)
from keylineage.policy.invariants import assert_policy_invariants

POLICY_VERSION = "2026-07-26.2"

_T = TypeVar("_T")
_COMPROMISE = frozenset({Evidence.SUSPECTED, Evidence.CONFIRMED})
_FAST_EVENT_KINDS = frozenset(
    {
        EventKind.ROUTINE_OFFBOARDING,
        EventKind.RECIPIENT_CHANGE,
        EventKind.RECOVERY_ROUTE_CHANGE,
        EventKind.WRAPPER_ALGORITHM_UPGRADE,
        EventKind.KEM_ALGORITHM_UPGRADE,
    }
)
_CONTENT_MIGRATION_KINDS = frozenset(
    {EventKind.CONTENT_CIPHER_MIGRATION, EventKind.FILE_FORMAT_MIGRATION}
)


def _ordered_unique(values: Iterable[_T]) -> tuple[_T, ...]:
    return tuple(dict.fromkeys(values))


def _effective_old_ciphertext_access(
    event: CryptoEvent,
    context: AssetContext,
) -> ExposurePossibility:
    """Combine two sources without turning uncertainty into a safe assumption."""

    rank = {
        ExposurePossibility.NO: 0,
        ExposurePossibility.UNKNOWN: 1,
        ExposurePossibility.YES: 2,
    }
    values = (
        event.evidence.old_ciphertext_access_possible,
        context.old_ciphertext_access_possible,
    )
    return max(values, key=rank.__getitem__)


def _event_scope_matches_asset(
    event: CryptoEvent,
    context: AssetContext,
) -> bool:
    """Require every explicit scope constraint to match the context asset."""

    constraints: list[bool] = []
    if event.scope_hint.domain is not None:
        constraints.append(context.domain == event.scope_hint.domain)
    if event.scope_hint.dataset_urns:
        constraints.append(context.asset_urn in event.scope_hint.dataset_urns)
    if event.subject.type is SubjectType.ASSET:
        constraints.append(context.asset_urn == event.subject.asset_urn)
    return bool(constraints) and all(constraints)


def _decision_evidence(
    event: CryptoEvent,
    context: AssetContext,
    backend_evidence: BackendTrustEvidence | None,
) -> DecisionEvidence:
    backend_can_independently_verify = (
        backend_evidence is not None
        and backend_evidence.backend == context.crypto.backend
        and backend_evidence.asset_urn == context.asset_urn
        and backend_evidence.target_id == context.crypto.target_id
        and backend_evidence.can_independently_verify
    )
    return DecisionEvidence(
        event_kind=event.kind,
        requires_content_migration=event.requires_content_migration,
        data_key_compromise=event.evidence.data_key_compromise,
        recipient_private_key_compromise=(
            event.evidence.recipient_private_key_compromise
        ),
        wrapping_key_compromise=event.evidence.wrapping_key_compromise,
        effective_old_ciphertext_access=_effective_old_ciphertext_access(
            event, context
        ),
        event_scope_matches_asset=_event_scope_matches_asset(event, context),
        context_source=context.context_source,
        owner_count=len(context.owners),
        upstream_asset_count=len(context.upstream),
        downstream_asset_count=len(context.downstream),
        lineage_is_complete=context.lineage_is_complete,
        crypto_state=context.crypto.state,
        recovery_route_present=context.crypto.recovery_route_present,
        expected_backend_target_id=context.crypto.target_id,
        evidence_backend_target_id=(
            backend_evidence.target_id if backend_evidence is not None else None
        ),
        evidence_backend_asset_urn=(
            backend_evidence.asset_urn if backend_evidence is not None else None
        ),
        backend_can_independently_verify=backend_can_independently_verify,
        legal_hold_status=context.legal_hold_status,
        retained_versions=context.crypto.retained_versions,
        context_conflicts=context.context_conflicts,
    )


def _contextual_risks(context: AssetContext) -> tuple[ResidualRisk, ...]:
    risks: list[ResidualRisk] = []
    if context.crypto.retained_versions is RetainedVersionsStatus.PRESENT:
        risks.append(ResidualRisk.RETAINED_VERSION_RISK)
    elif context.crypto.retained_versions is RetainedVersionsStatus.UNKNOWN:
        risks.append(ResidualRisk.RETAINED_VERSION_STATUS_UNKNOWN)
    if context.legal_hold_status is LegalHoldStatus.ACTIVE:
        risks.append(ResidualRisk.ACTIVE_LEGAL_HOLD_RETAINS_OLD_COPIES)
    return tuple(risks)


def _incident_risks(
    event: CryptoEvent,
    evidence: DecisionEvidence,
) -> tuple[ResidualRisk, ...]:
    """Preserve incident severity even when a safety gate blocks execution."""

    risks: list[ResidualRisk] = []
    if event.requires_content_migration or event.kind in _CONTENT_MIGRATION_KINDS:
        risks.extend(
            (
                ResidualRisk.COMPATIBILITY_VALIDATION_REQUIRED,
                ResidualRisk.HISTORIC_COPY_RISK,
            )
        )
    if event.kind is EventKind.SCHEDULED_DEEP_ROTATION:
        risks.extend(
            (
                ResidualRisk.STORAGE_AND_ROLLBACK_PLAN_REQUIRED,
                ResidualRisk.HISTORIC_COPY_RISK,
            )
        )
    if event.evidence.data_key_compromise in _COMPROMISE:
        risks.extend(
            (
                ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
                ResidualRisk.HISTORIC_COPY_RISK,
                ResidualRisk.COPIED_PLAINTEXT_RISK,
            )
        )
    if (
        event.evidence.recipient_private_key_compromise in _COMPROMISE
        and evidence.effective_old_ciphertext_access
        in {ExposurePossibility.UNKNOWN, ExposurePossibility.YES}
    ):
        risks.extend(
            (
                ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
                ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
                ResidualRisk.HISTORIC_COPY_RISK,
            )
        )
    if event.evidence.wrapping_key_compromise in _COMPROMISE:
        risks.extend(
            (
                ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
                ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
                ResidualRisk.HISTORIC_COPY_RISK,
            )
        )
    return _ordered_unique(risks)


def _context_blockers(
    event: CryptoEvent,
    context: AssetContext,
    evidence: DecisionEvidence,
) -> tuple[BlockReason, ...]:
    blockers: list[BlockReason] = []
    if not _event_scope_matches_asset(event, context):
        blockers.append(BlockReason.EVENT_SCOPE_MISMATCH)
    if context.context_source is not ContextSource.DATAHUB:
        blockers.append(BlockReason.CATALOG_CONTEXT_NOT_LIVE)
    if not context.owners:
        blockers.append(BlockReason.MISSING_OWNER)
    if not context.crypto.recovery_route_present:
        blockers.append(BlockReason.MISSING_RECOVERY_ROUTE)
    if not context.lineage_is_complete:
        blockers.append(BlockReason.INCOMPLETE_LINEAGE)
    if context.crypto.state in {CryptoState.BLOCKED, CryptoState.UNKNOWN}:
        blockers.append(BlockReason.CRYPTO_STATE_NOT_ACTIONABLE)
    if not evidence.backend_can_independently_verify:
        blockers.append(BlockReason.BACKEND_VERIFICATION_UNAVAILABLE)
    if context.context_conflicts:
        blockers.append(BlockReason.CONTEXT_CONFLICT)
    if context.legal_hold_status is LegalHoldStatus.UNKNOWN:
        blockers.append(BlockReason.LEGAL_HOLD_STATUS_UNKNOWN)
    return tuple(blockers)


def _unknown_evidence_blockers(event: CryptoEvent) -> tuple[BlockReason, ...]:
    blockers: list[BlockReason] = []
    if event.evidence.data_key_compromise is Evidence.UNKNOWN:
        blockers.append(BlockReason.DATA_KEY_TRUST_UNKNOWN)
    if event.evidence.recipient_private_key_compromise is Evidence.UNKNOWN:
        blockers.append(BlockReason.RECIPIENT_PRIVATE_KEY_TRUST_UNKNOWN)
    if event.evidence.wrapping_key_compromise is Evidence.UNKNOWN:
        blockers.append(BlockReason.WRAPPING_KEY_TRUST_UNKNOWN)
    return tuple(blockers)


@dataclass(frozen=True, slots=True)
class DeterministicPolicy:
    """Evaluate one event and one immutable asset-context snapshot."""

    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        if not self.policy_version.strip():
            raise ValueError("policy_version cannot be empty")

    def evaluate(
        self,
        event: CryptoEvent,
        context: AssetContext,
        *,
        backend_evidence: BackendTrustEvidence | None = None,
    ) -> Decision:
        evidence = _decision_evidence(event, context, backend_evidence)
        context_blockers = _context_blockers(event, context, evidence)
        if context_blockers:
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.BLOCK,
                matched_rule=PolicyRule.CONTEXT_SAFETY_GATE,
                reason="Context is incomplete or unsafe for verified remediation",
                block_reasons=context_blockers,
                residual_risks=(
                    ResidualRisk.REMEDIATION_NOT_EXECUTED,
                    *_incident_risks(event, evidence),
                    *_contextual_risks(context),
                ),
            )

        unknown_evidence = _unknown_evidence_blockers(event)
        if unknown_evidence:
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.BLOCK,
                matched_rule=PolicyRule.CONTEXT_SAFETY_GATE,
                reason="Cryptographic trust evidence is incomplete",
                block_reasons=unknown_evidence,
                residual_risks=(
                    ResidualRisk.REMEDIATION_NOT_EXECUTED,
                    *_incident_risks(event, evidence),
                    *_contextual_risks(context),
                ),
            )

        if event.requires_content_migration or event.kind in _CONTENT_MIGRATION_KINDS:
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.DEEP_ROTATE,
                matched_rule=PolicyRule.CONTENT_MIGRATION,
                reason="Content representation must change",
                residual_risks=(
                    ResidualRisk.COMPATIBILITY_VALIDATION_REQUIRED,
                    ResidualRisk.HISTORIC_COPY_RISK,
                    *_contextual_risks(context),
                ),
            )

        if event.kind is EventKind.SCHEDULED_DEEP_ROTATION:
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.DEEP_ROTATE,
                matched_rule=PolicyRule.SCHEDULED_DEEP_ROTATION,
                reason="Scheduled policy requires a new data key and ciphertext",
                residual_risks=(
                    ResidualRisk.STORAGE_AND_ROLLBACK_PLAN_REQUIRED,
                    ResidualRisk.HISTORIC_COPY_RISK,
                    *_contextual_risks(context),
                ),
            )

        if event.evidence.data_key_compromise in _COMPROMISE:
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.DEEP_ROTATE,
                matched_rule=PolicyRule.DATA_KEY_COMPROMISE,
                reason="The current data key is not trusted",
                residual_risks=(
                    ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
                    ResidualRisk.HISTORIC_COPY_RISK,
                    ResidualRisk.COPIED_PLAINTEXT_RISK,
                    *_contextual_risks(context),
                ),
            )

        if (
            event.evidence.recipient_private_key_compromise in _COMPROMISE
            and evidence.effective_old_ciphertext_access
            in {ExposurePossibility.UNKNOWN, ExposurePossibility.YES}
        ):
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.DEEP_ROTATE,
                matched_rule=PolicyRule.RECIPIENT_PRIVATE_KEY_COMPROMISE,
                reason=("Compromised recipient capability may expose the old data key"),
                residual_risks=(
                    ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
                    ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
                    ResidualRisk.HISTORIC_COPY_RISK,
                    *_contextual_risks(context),
                ),
            )

        if event.evidence.wrapping_key_compromise in _COMPROMISE:
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.DEEP_ROTATE,
                matched_rule=PolicyRule.WRAPPING_KEY_COMPROMISE,
                reason="Compromised unwrap capability may expose the data key",
                residual_risks=(
                    ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
                    ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
                    ResidualRisk.HISTORIC_COPY_RISK,
                    *_contextual_risks(context),
                ),
            )

        if event.kind in _FAST_EVENT_KINDS:
            event_specific: tuple[ResidualRisk, ...] = ()
            if event.kind in {
                EventKind.RECIPIENT_CHANGE,
                EventKind.RECOVERY_ROUTE_CHANGE,
            }:
                event_specific = (ResidualRisk.RECOVERY_IDENTITY_VERIFICATION_REQUIRED,)
            elif event.kind in {
                EventKind.WRAPPER_ALGORITHM_UPGRADE,
                EventKind.KEM_ALGORITHM_UPGRADE,
            }:
                event_specific = (ResidualRisk.OLD_VERSION_EXPOSURE,)
            return self._build(
                event,
                context,
                evidence,
                mode=RemediationMode.FAST_REWRAP,
                matched_rule=PolicyRule.ROUTINE_TRUSTED_KEY_CHANGE,
                reason="The current data key remains trusted",
                residual_risks=(
                    ResidualRisk.HISTORIC_COPY_RISK,
                    ResidualRisk.COPIED_PLAINTEXT_RISK,
                    ResidualRisk.CACHED_KEY_RISK,
                    *event_specific,
                    *_contextual_risks(context),
                ),
            )

        return self._build(
            event,
            context,
            evidence,
            mode=RemediationMode.BLOCK,
            matched_rule=PolicyRule.NO_SAFE_POLICY_MATCH,
            reason="No safe deterministic policy matched the event",
            block_reasons=(BlockReason.NO_SAFE_DETERMINISTIC_POLICY,),
            residual_risks=(
                ResidualRisk.REMEDIATION_NOT_EXECUTED,
                *_contextual_risks(context),
            ),
        )

    def _build(
        self,
        event: CryptoEvent,
        context: AssetContext,
        evidence: DecisionEvidence,
        *,
        mode: RemediationMode,
        matched_rule: PolicyRule,
        reason: str,
        residual_risks: Iterable[ResidualRisk],
        block_reasons: Iterable[BlockReason] = (),
    ) -> Decision:
        decision = Decision(
            event_id=event.event_id,
            asset_urn=context.asset_urn,
            context_snapshot_hash=context.context_snapshot_hash,
            policy_version=self.policy_version,
            mode=mode,
            matched_rule=matched_rule,
            reason=reason,
            block_reasons=_ordered_unique(block_reasons),
            residual_risks=_ordered_unique(residual_risks),
            evidence=evidence,
        )
        assert_policy_invariants(event, context, decision)
        return decision


def choose_mode(
    event: CryptoEvent,
    context: AssetContext,
    *,
    backend_evidence: BackendTrustEvidence | None = None,
) -> Decision:
    """Evaluate using the pinned default policy version."""

    return DeterministicPolicy().evaluate(
        event,
        context,
        backend_evidence=backend_evidence,
    )
