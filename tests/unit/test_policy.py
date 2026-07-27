"""Decision-table tests for the deterministic remediation policy."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from keylineage.domain.context import (
    AssetContext,
    BackendTrustEvidence,
    ContextSource,
    CryptoContext,
    CryptoState,
    LegalHoldStatus,
    Owner,
    OwnerType,
    RetainedVersionsStatus,
    UsageContext,
)
from keylineage.domain.decisions import (
    BlockReason,
    Decision,
    PolicyRule,
    RemediationMode,
    ResidualRisk,
)
from keylineage.domain.events import (
    CryptoEvent,
    CryptoEvidence,
    EventKind,
    EventSubject,
    Evidence,
    ExposurePossibility,
    ScopeHint,
    SubjectType,
)
from keylineage.policy import DeterministicPolicy, choose_mode


def _event(
    kind: EventKind = EventKind.ROUTINE_OFFBOARDING,
    *,
    data_key: Evidence = Evidence.NONE,
    recipient_key: Evidence = Evidence.NONE,
    wrapping_key: Evidence = Evidence.NONE,
    old_access: ExposurePossibility = ExposurePossibility.NO,
    requires_content_migration: bool = False,
) -> CryptoEvent:
    return CryptoEvent(
        event_id="evt-001",
        kind=kind,
        reported_at=datetime(2026, 7, 31, 10, 15, tzinfo=UTC),
        subject=EventSubject(
            type=SubjectType.RECIPIENT,
            recipient_id="alice-growth-v1",
        ),
        evidence=CryptoEvidence(
            data_key_compromise=data_key,
            recipient_private_key_compromise=recipient_key,
            wrapping_key_compromise=wrapping_key,
            old_ciphertext_access_possible=old_access,
        ),
        scope_hint=ScopeHint(domain="Growth", dataset_urns=()),
        requested_by="security@example.test",
        source="unit-test",
        free_text="Policy test event.",
        requires_content_migration=requires_content_migration,
    )


def _context(
    *,
    owners: tuple[Owner, ...] | None = None,
    recovery_route_present: bool = True,
    legal_hold: LegalHoldStatus = LegalHoldStatus.NONE,
    context_conflicts: tuple[str, ...] = (),
    old_access: ExposurePossibility = ExposurePossibility.NO,
    retained_versions: RetainedVersionsStatus = RetainedVersionsStatus.UNKNOWN,
) -> AssetContext:
    if owners is None:
        owners = (
            Owner(
                urn="urn:li:corpuser:growth-data-owner",
                type=OwnerType.DATA_OWNER,
            ),
        )
    return AssetContext(
        asset_urn="urn:li:dataset:keylineage.customer_360_export",
        name="customer_360_export.enc",
        context_source=ContextSource.DATAHUB,
        catalog_collected_at=datetime(2026, 7, 26, tzinfo=UTC),
        owners=owners,
        domain="Growth",
        tags=("PII",),
        glossary_terms=(),
        upstream=(),
        downstream=("urn:li:dashboard:growth",),
        open_incidents=(),
        lineage_is_complete=True,
        usage=UsageContext(query_count_30d=0, critical_consumers=2),
        crypto=CryptoContext(
            state=CryptoState.COMPLIANT,
            backend="sindook",
            target_id="customer-orders",
            profile="hybrid-envelope-v1",
            key_generation=7,
            policy_digest="sha256:policy",
            recipients=("growth-team-v3", "offline-recovery-v1"),
            last_rotated_at=datetime(2026, 5, 1, tzinfo=UTC),
            retained_versions=retained_versions,
            recovery_route_present=recovery_route_present,
        ),
        old_ciphertext_access_possible=old_access,
        legal_hold_status=legal_hold,
        context_conflicts=context_conflicts,
    )


def _backend_evidence(
    *,
    backend: str = "sindook",
    asset_urn: str = "urn:li:dataset:keylineage.customer_360_export",
    target_id: str = "customer-orders",
    verify_payload_identity: bool = True,
) -> BackendTrustEvidence:
    return BackendTrustEvidence(
        backend=backend,
        asset_urn=asset_urn,
        target_id=target_id,
        executable_sha256=f"sha256:{'a' * 64}",
        inspection_succeeded=True,
        verify_authorized_decrypt=True,
        verify_removed_recipient_failure=True,
        verify_payload_identity=verify_payload_identity,
    )


def _choose(event: CryptoEvent, context: AssetContext) -> Decision:
    return choose_mode(
        event,
        context,
        backend_evidence=_backend_evidence(),
    )


@pytest.mark.parametrize(
    ("kind", "expected_rule"),
    [
        (EventKind.ROUTINE_OFFBOARDING, PolicyRule.ROUTINE_TRUSTED_KEY_CHANGE),
        (EventKind.RECIPIENT_CHANGE, PolicyRule.ROUTINE_TRUSTED_KEY_CHANGE),
        (EventKind.RECOVERY_ROUTE_CHANGE, PolicyRule.ROUTINE_TRUSTED_KEY_CHANGE),
        (
            EventKind.WRAPPER_ALGORITHM_UPGRADE,
            PolicyRule.ROUTINE_TRUSTED_KEY_CHANGE,
        ),
        (
            EventKind.KEM_ALGORITHM_UPGRADE,
            PolicyRule.ROUTINE_TRUSTED_KEY_CHANGE,
        ),
    ],
)
def test_trusted_key_changes_select_fast_rewrap(
    kind: EventKind,
    expected_rule: PolicyRule,
) -> None:
    decision = _choose(_event(kind), _context())

    assert decision.mode is RemediationMode.FAST_REWRAP
    assert decision.matched_rule is expected_rule
    assert ResidualRisk.HISTORIC_COPY_RISK in decision.residual_risks
    assert ResidualRisk.COPIED_PLAINTEXT_RISK in decision.residual_risks


@pytest.mark.parametrize(
    ("event", "expected_rule", "required_risk"),
    [
        (
            _event(EventKind.SCHEDULED_DEEP_ROTATION),
            PolicyRule.SCHEDULED_DEEP_ROTATION,
            ResidualRisk.STORAGE_AND_ROLLBACK_PLAN_REQUIRED,
        ),
        (
            _event(data_key=Evidence.SUSPECTED),
            PolicyRule.DATA_KEY_COMPROMISE,
            ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
        ),
        (
            _event(data_key=Evidence.CONFIRMED),
            PolicyRule.DATA_KEY_COMPROMISE,
            ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA,
        ),
        (
            _event(
                recipient_key=Evidence.SUSPECTED,
                old_access=ExposurePossibility.YES,
            ),
            PolicyRule.RECIPIENT_PRIVATE_KEY_COMPROMISE,
            ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
        ),
        (
            _event(
                recipient_key=Evidence.CONFIRMED,
                old_access=ExposurePossibility.UNKNOWN,
            ),
            PolicyRule.RECIPIENT_PRIVATE_KEY_COMPROMISE,
            ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
        ),
        (
            _event(wrapping_key=Evidence.SUSPECTED),
            PolicyRule.WRAPPING_KEY_COMPROMISE,
            ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
        ),
        (
            _event(wrapping_key=Evidence.CONFIRMED),
            PolicyRule.WRAPPING_KEY_COMPROMISE,
            ResidualRisk.REWRAPPING_ALONE_INSUFFICIENT,
        ),
        (
            _event(EventKind.CONTENT_CIPHER_MIGRATION),
            PolicyRule.CONTENT_MIGRATION,
            ResidualRisk.COMPATIBILITY_VALIDATION_REQUIRED,
        ),
        (
            _event(EventKind.FILE_FORMAT_MIGRATION),
            PolicyRule.CONTENT_MIGRATION,
            ResidualRisk.COMPATIBILITY_VALIDATION_REQUIRED,
        ),
        (
            _event(requires_content_migration=True),
            PolicyRule.CONTENT_MIGRATION,
            ResidualRisk.COMPATIBILITY_VALIDATION_REQUIRED,
        ),
    ],
)
def test_deep_rotation_rows_never_select_fast(
    event: CryptoEvent,
    expected_rule: PolicyRule,
    required_risk: ResidualRisk,
) -> None:
    decision = _choose(event, _context())

    assert decision.mode is RemediationMode.DEEP_ROTATE
    assert decision.matched_rule is expected_rule
    assert required_risk in decision.residual_risks


@pytest.mark.parametrize(
    ("context", "reason"),
    [
        (_context(owners=()), BlockReason.MISSING_OWNER),
        (
            _context().model_copy(
                update={
                    "context_source": ContextSource.OFFLINE_FIXTURE,
                    "catalog_collected_at": None,
                }
            ),
            BlockReason.CATALOG_CONTEXT_NOT_LIVE,
        ),
        (
            _context().model_copy(update={"lineage_is_complete": False}),
            BlockReason.INCOMPLETE_LINEAGE,
        ),
        (
            _context().model_copy(
                update={
                    "crypto": _context().crypto.model_copy(
                        update={"state": CryptoState.UNKNOWN}
                    )
                }
            ),
            BlockReason.CRYPTO_STATE_NOT_ACTIONABLE,
        ),
        (
            _context().model_copy(
                update={
                    "crypto": _context().crypto.model_copy(
                        update={"state": CryptoState.BLOCKED}
                    )
                }
            ),
            BlockReason.CRYPTO_STATE_NOT_ACTIONABLE,
        ),
        (
            _context(recovery_route_present=False),
            BlockReason.MISSING_RECOVERY_ROUTE,
        ),
        (
            _context(context_conflicts=("owners disagree",)),
            BlockReason.CONTEXT_CONFLICT,
        ),
        (
            _context(legal_hold=LegalHoldStatus.UNKNOWN),
            BlockReason.LEGAL_HOLD_STATUS_UNKNOWN,
        ),
    ],
)
def test_context_safety_gate_blocks_even_deep_events(
    context: AssetContext,
    reason: BlockReason,
) -> None:
    decision = _choose(_event(data_key=Evidence.CONFIRMED), context)

    assert decision.mode is RemediationMode.BLOCK
    assert reason in decision.block_reasons
    assert ResidualRisk.REMEDIATION_NOT_EXECUTED in decision.residual_risks


@pytest.mark.parametrize(
    "backend_evidence",
    [
        None,
        _backend_evidence(backend="different-backend"),
        _backend_evidence(target_id="different-target"),
        _backend_evidence(verify_payload_identity=False),
    ],
)
def test_backend_capability_must_come_from_matching_runtime_evidence(
    backend_evidence: BackendTrustEvidence | None,
) -> None:
    decision = choose_mode(
        _event(),
        _context(),
        backend_evidence=backend_evidence,
    )

    assert decision.mode is RemediationMode.BLOCK
    assert BlockReason.BACKEND_VERIFICATION_UNAVAILABLE in decision.block_reasons


def test_decision_evidence_serializes_backend_target_binding() -> None:
    decision = _choose(_event(), _context())

    assert decision.mode is RemediationMode.FAST_REWRAP
    assert decision.evidence.expected_backend_target_id == "customer-orders"
    assert decision.evidence.evidence_backend_target_id == "customer-orders"


@pytest.mark.parametrize(
    ("field", "reason"),
    [
        ("data_key_compromise", BlockReason.DATA_KEY_TRUST_UNKNOWN),
        (
            "recipient_private_key_compromise",
            BlockReason.RECIPIENT_PRIVATE_KEY_TRUST_UNKNOWN,
        ),
        ("wrapping_key_compromise", BlockReason.WRAPPING_KEY_TRUST_UNKNOWN),
    ],
)
def test_unknown_trust_evidence_cannot_reach_fast_path(
    field: str,
    reason: BlockReason,
) -> None:
    decision = _choose(
        _event(
            data_key=(
                Evidence.UNKNOWN if field == "data_key_compromise" else Evidence.NONE
            ),
            recipient_key=(
                Evidence.UNKNOWN
                if field == "recipient_private_key_compromise"
                else Evidence.NONE
            ),
            wrapping_key=(
                Evidence.UNKNOWN
                if field == "wrapping_key_compromise"
                else Evidence.NONE
            ),
        ),
        _context(),
    )

    assert decision.mode is RemediationMode.BLOCK
    assert reason in decision.block_reasons


def test_unknown_evidence_blocks_deep_and_preserves_incident_risks() -> None:
    decision = _choose(
        _event(
            data_key=Evidence.CONFIRMED,
            wrapping_key=Evidence.UNKNOWN,
        ),
        _context(),
    )

    assert decision.mode is RemediationMode.BLOCK
    assert BlockReason.WRAPPING_KEY_TRUST_UNKNOWN in decision.block_reasons
    assert ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA in decision.residual_risks
    assert ResidualRisk.COPIED_PLAINTEXT_RISK in decision.residual_risks


def test_unclassified_event_blocks() -> None:
    decision = _choose(_event(EventKind.UNCLASSIFIED), _context())

    assert decision.mode is RemediationMode.BLOCK
    assert decision.block_reasons == (BlockReason.NO_SAFE_DETERMINISTIC_POLICY,)


def test_decision_is_deterministic_and_carries_input_identity() -> None:
    event = _event(EventKind.WRAPPER_ALGORITHM_UPGRADE)
    context = _context()
    policy = DeterministicPolicy(policy_version="test-policy-v1")

    first = policy.evaluate(
        event,
        context,
        backend_evidence=_backend_evidence(),
    )
    second = policy.evaluate(
        event,
        context,
        backend_evidence=_backend_evidence(),
    )

    assert first == second
    assert first.event_id == event.event_id
    assert first.asset_urn == context.asset_urn
    assert first.context_snapshot_hash == context.context_snapshot_hash
    assert first.policy_version == "test-policy-v1"


def test_event_scope_mismatch_blocks_unrelated_asset() -> None:
    event = _event()
    unrelated = _context().model_copy(
        update={
            "asset_urn": "urn:li:dataset:(urn:li:dataPlatform:snowflake,payroll,PROD)",
            "domain": "Finance",
        }
    )

    decision = _choose(event, unrelated)

    assert decision.mode is RemediationMode.BLOCK
    assert BlockReason.EVENT_SCOPE_MISMATCH in decision.block_reasons
    assert decision.evidence.event_scope_matches_asset is False


def test_context_snapshot_hash_is_computed_from_context() -> None:
    context = _context()
    changed = context.model_copy(update={"name": "changed-name"})

    assert context.context_snapshot_hash.startswith("sha256:")
    assert len(context.context_snapshot_hash) == 71
    assert changed.context_snapshot_hash != context.context_snapshot_hash


def test_omitted_safety_facts_fail_closed() -> None:
    source = _context()
    payload = source.model_dump(
        exclude={
            "context_snapshot_hash",
            "legal_hold_status",
            "lineage_is_complete",
        }
    )
    context = AssetContext.model_validate(payload)

    decision = _choose(_event(), context)

    assert decision.mode is RemediationMode.BLOCK
    assert BlockReason.LEGAL_HOLD_STATUS_UNKNOWN in decision.block_reasons
    assert BlockReason.INCOMPLETE_LINEAGE in decision.block_reasons


def test_blocked_compromise_keeps_incident_residual_risks() -> None:
    event = _event(
        data_key=Evidence.CONFIRMED,
        old_access=ExposurePossibility.YES,
    )
    context = _context(recovery_route_present=False)

    decision = _choose(event, context)

    assert decision.mode is RemediationMode.BLOCK
    assert BlockReason.MISSING_RECOVERY_ROUTE in decision.block_reasons
    assert ResidualRisk.COMPROMISED_KEY_MAY_HAVE_EXPOSED_DATA in decision.residual_risks
    assert ResidualRisk.HISTORIC_COPY_RISK in decision.residual_risks
    assert ResidualRisk.COPIED_PLAINTEXT_RISK in decision.residual_risks


def test_decision_model_rejects_fast_mode_for_deep_evidence() -> None:
    deep = _choose(_event(data_key=Evidence.CONFIRMED), _context())
    payload = deep.model_dump()
    payload["mode"] = RemediationMode.FAST_REWRAP
    payload["block_reasons"] = ()

    with pytest.raises(ValidationError, match="deep-rotation evidence"):
        Decision.model_validate(payload)


def test_decision_model_rejects_executable_mode_with_unsafe_evidence() -> None:
    fast = _choose(_event(), _context())
    payload = fast.model_dump()
    payload["evidence"]["owner_count"] = 0
    payload["evidence"]["lineage_is_complete"] = False
    payload["evidence"]["backend_can_independently_verify"] = False

    with pytest.raises(ValidationError, match="complete trusted safety evidence"):
        Decision.model_validate(payload)


def test_decision_rejects_executable_with_mismatched_backend_target() -> None:
    fast = _choose(_event(), _context())
    payload = fast.model_dump()
    payload["evidence"]["evidence_backend_target_id"] = "different-target"

    with pytest.raises(ValidationError, match="complete trusted safety evidence"):
        Decision.model_validate(payload)


def test_backend_evidence_for_another_asset_blocks_execution() -> None:
    decision = choose_mode(
        _event(),
        _context(),
        backend_evidence=_backend_evidence(
            asset_urn="urn:li:dataset:keylineage.another_asset"
        ),
    )

    assert decision.mode is RemediationMode.BLOCK
    assert BlockReason.BACKEND_VERIFICATION_UNAVAILABLE in decision.block_reasons
    assert (
        decision.evidence.evidence_backend_asset_urn
        == "urn:li:dataset:keylineage.another_asset"
    )


def test_decision_rejects_executable_with_mismatched_backend_asset() -> None:
    fast = _choose(_event(), _context())
    payload = fast.model_dump()
    payload["evidence"]["evidence_backend_asset_urn"] = (
        "urn:li:dataset:keylineage.another_asset"
    )

    with pytest.raises(ValidationError, match="complete trusted safety evidence"):
        Decision.model_validate(payload)


def test_decision_rejects_unclassified_executable_and_mismatched_rule() -> None:
    fast = _choose(_event(), _context())
    unclassified = fast.model_dump()
    unclassified["evidence"]["event_kind"] = EventKind.UNCLASSIFIED
    with pytest.raises(ValidationError, match="deterministic policy match"):
        Decision.model_validate(unclassified)

    wrong_rule = fast.model_dump()
    wrong_rule["matched_rule"] = PolicyRule.DATA_KEY_COMPROMISE
    with pytest.raises(ValidationError, match="mode and rule"):
        Decision.model_validate(wrong_rule)


def test_decision_requires_a_canonical_context_digest() -> None:
    fast = _choose(_event(), _context())
    payload = fast.model_dump()
    payload["context_snapshot_hash"] = "not-a-digest"

    with pytest.raises(ValidationError, match="string_pattern_mismatch"):
        Decision.model_validate(payload)


@pytest.mark.parametrize(
    "field",
    [
        "data_key_compromise",
        "recipient_private_key_compromise",
        "wrapping_key_compromise",
    ],
)
def test_decision_model_rejects_executable_mode_with_unknown_trust_evidence(
    field: str,
) -> None:
    fast = _choose(_event(), _context())
    payload = fast.model_dump()
    payload["evidence"][field] = Evidence.UNKNOWN

    with pytest.raises(ValidationError, match="complete trusted safety evidence"):
        Decision.model_validate(payload)
