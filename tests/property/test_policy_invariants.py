"""Generative checks for policy properties that must hold for every event."""

from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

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
from keylineage.domain.decisions import RemediationMode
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
from keylineage.policy import choose_mode


def _event(
    *,
    kind: EventKind,
    data_key: Evidence = Evidence.NONE,
    recipient_key: Evidence = Evidence.NONE,
    wrapping_key: Evidence = Evidence.NONE,
    old_access: ExposurePossibility = ExposurePossibility.NO,
    requires_content_migration: bool = False,
) -> CryptoEvent:
    return CryptoEvent(
        event_id="evt-property",
        kind=kind,
        reported_at=datetime(2026, 7, 31, 10, 15, tzinfo=UTC),
        subject=EventSubject(
            type=SubjectType.RECIPIENT,
            recipient_id="recipient-v1",
        ),
        evidence=CryptoEvidence(
            data_key_compromise=data_key,
            recipient_private_key_compromise=recipient_key,
            wrapping_key_compromise=wrapping_key,
            old_ciphertext_access_possible=old_access,
        ),
        scope_hint=ScopeHint(domain="Growth", dataset_urns=()),
        requested_by="security@example.test",
        source="property-test",
        free_text="Generated policy input.",
        requires_content_migration=requires_content_migration,
    )


def _context(
    *,
    owners_present: bool = True,
    recovery_route_present: bool = True,
    old_access: ExposurePossibility = ExposurePossibility.NO,
    retained_versions: RetainedVersionsStatus = RetainedVersionsStatus.UNKNOWN,
) -> AssetContext:
    owners = (
        (
            Owner(
                urn="urn:li:corpuser:data-owner",
                type=OwnerType.DATA_OWNER,
            ),
        )
        if owners_present
        else ()
    )
    return AssetContext(
        asset_urn="urn:li:dataset:keylineage.asset",
        name="asset.enc",
        context_source=ContextSource.DATAHUB,
        catalog_collected_at=datetime(2026, 7, 26, tzinfo=UTC),
        owners=owners,
        domain="Growth",
        tags=(),
        glossary_terms=(),
        upstream=(),
        downstream=(),
        open_incidents=(),
        lineage_is_complete=True,
        usage=UsageContext(query_count_30d=0, critical_consumers=0),
        crypto=CryptoContext(
            state=CryptoState.COMPLIANT,
            backend="sindook",
            target_id="asset",
            profile="hybrid-envelope-v1",
            key_generation=1,
            policy_digest="sha256:policy",
            recipients=("team-v1", "offline-recovery-v1"),
            last_rotated_at=datetime(2026, 5, 1, tzinfo=UTC),
            retained_versions=retained_versions,
            recovery_route_present=recovery_route_present,
        ),
        old_ciphertext_access_possible=old_access,
        legal_hold_status=LegalHoldStatus.NONE,
        context_conflicts=(),
    )


def _backend_evidence() -> BackendTrustEvidence:
    return BackendTrustEvidence(
        backend="sindook",
        asset_urn="urn:li:dataset:keylineage.asset",
        target_id="asset",
        executable_sha256=f"sha256:{'b' * 64}",
        inspection_succeeded=True,
        verify_authorized_decrypt=True,
        verify_removed_recipient_failure=True,
        verify_payload_identity=True,
    )


event_kinds = st.sampled_from(tuple(EventKind))
evidence_levels = st.sampled_from(tuple(Evidence))
exposure_possibilities = st.sampled_from(tuple(ExposurePossibility))
retained_version_states = st.sampled_from(tuple(RetainedVersionsStatus))


@given(
    kind=event_kinds,
    data_key=evidence_levels,
    recipient_key=evidence_levels,
    wrapping_key=evidence_levels,
    event_access=exposure_possibilities,
    context_access=exposure_possibilities,
    retained_versions=retained_version_states,
    requires_content_migration=st.booleans(),
)
def test_policy_is_deterministic_and_fast_never_contains_deep_evidence(
    kind: EventKind,
    data_key: Evidence,
    recipient_key: Evidence,
    wrapping_key: Evidence,
    event_access: ExposurePossibility,
    context_access: ExposurePossibility,
    retained_versions: RetainedVersionsStatus,
    requires_content_migration: bool,
) -> None:
    event = _event(
        kind=kind,
        data_key=data_key,
        recipient_key=recipient_key,
        wrapping_key=wrapping_key,
        old_access=event_access,
        requires_content_migration=requires_content_migration,
    )
    context = _context(
        old_access=context_access,
        retained_versions=retained_versions,
    )

    first = choose_mode(event, context, backend_evidence=_backend_evidence())
    second = choose_mode(event, context, backend_evidence=_backend_evidence())

    assert first == second
    assert first.residual_risks
    if first.mode is RemediationMode.FAST_REWRAP:
        assert not first.evidence.requires_deep_rotation
        assert data_key is Evidence.NONE
        assert recipient_key is not Evidence.UNKNOWN
        assert wrapping_key is Evidence.NONE


@given(
    missing=st.sampled_from(("owner", "recovery", "both")),
    kind=event_kinds,
    data_key=evidence_levels,
    recipient_key=evidence_levels,
    wrapping_key=evidence_levels,
    old_access=exposure_possibilities,
)
def test_missing_owner_or_recovery_always_blocks(
    missing: str,
    kind: EventKind,
    data_key: Evidence,
    recipient_key: Evidence,
    wrapping_key: Evidence,
    old_access: ExposurePossibility,
) -> None:
    event = _event(
        kind=kind,
        data_key=data_key,
        recipient_key=recipient_key,
        wrapping_key=wrapping_key,
        old_access=old_access,
    )
    context = _context(
        owners_present=missing == "recovery",
        recovery_route_present=missing == "owner",
    )

    assert (
        choose_mode(event, context, backend_evidence=_backend_evidence()).mode
        is RemediationMode.BLOCK
    )


@given(
    deep_case=st.sampled_from(
        (
            "data-key",
            "recipient-key",
            "wrapping-key",
            "scheduled",
            "content-kind",
            "content-flag",
        )
    ),
    evidence=st.sampled_from((Evidence.SUSPECTED, Evidence.CONFIRMED)),
)
def test_each_deep_condition_selects_deep_rotation(
    deep_case: str,
    evidence: Evidence,
) -> None:
    inputs: dict[str, object] = {"kind": EventKind.ROUTINE_OFFBOARDING}
    if deep_case == "data-key":
        inputs["data_key"] = evidence
    elif deep_case == "recipient-key":
        inputs["recipient_key"] = evidence
        inputs["old_access"] = ExposurePossibility.YES
    elif deep_case == "wrapping-key":
        inputs["wrapping_key"] = evidence
    elif deep_case == "scheduled":
        inputs["kind"] = EventKind.SCHEDULED_DEEP_ROTATION
    elif deep_case == "content-kind":
        inputs["kind"] = EventKind.CONTENT_CIPHER_MIGRATION
    else:
        inputs["requires_content_migration"] = True

    event = _event(**inputs)  # type: ignore[arg-type]

    assert (
        choose_mode(
            event,
            _context(),
            backend_evidence=_backend_evidence(),
        ).mode
        is RemediationMode.DEEP_ROTATE
    )
