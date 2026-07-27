"""Unit tests for strict, immutable domain inputs."""

import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from keylineage.domain.context import (
    AssetContext,
    CryptoContext,
    CryptoState,
    LegalHoldStatus,
    Owner,
    OwnerType,
    RetainedVersionsStatus,
    UsageContext,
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


def _event(*, reported_at: datetime | None = None) -> CryptoEvent:
    return CryptoEvent(
        event_id="evt-001",
        kind=EventKind.ROUTINE_OFFBOARDING,
        reported_at=reported_at or datetime(2026, 7, 31, 10, 15, tzinfo=UTC),
        subject=EventSubject(
            type=SubjectType.RECIPIENT,
            recipient_id="alice-growth-v1",
        ),
        evidence=CryptoEvidence(
            data_key_compromise=Evidence.NONE,
            recipient_private_key_compromise=Evidence.NONE,
            wrapping_key_compromise=Evidence.NONE,
            old_ciphertext_access_possible=ExposurePossibility.UNKNOWN,
        ),
        scope_hint=ScopeHint(domain="Growth", dataset_urns=()),
        requested_by="security@example.test",
        source="unit-test",
        free_text="Remove future access to controlled exports.",
    )


def _context(*, last_rotated_at: datetime | None) -> AssetContext:
    return AssetContext(
        asset_urn="urn:li:dataset:keylineage.customer_360_export",
        name="customer_360_export.enc",
        owners=(
            Owner(
                urn="urn:li:corpuser:growth-data-owner",
                type=OwnerType.DATA_OWNER,
            ),
        ),
        domain="Growth",
        tags=("PII", "crypto-managed"),
        glossary_terms=("Customer Identifier",),
        upstream=(),
        downstream=("urn:li:dashboard:growth",),
        open_incidents=(),
        usage=UsageContext(query_count_30d=0, critical_consumers=2),
        crypto=CryptoContext(
            state=CryptoState.COMPLIANT,
            backend="sindook",
            target_id="customer-orders",
            profile="hybrid-envelope-v1",
            key_generation=7,
            policy_digest="sha256:policy",
            recipients=("growth-team-v3", "offline-recovery-v1"),
            last_rotated_at=last_rotated_at,
            retained_versions=RetainedVersionsStatus.UNKNOWN,
            recovery_route_present=True,
        ),
        legal_hold_status=LegalHoldStatus.NONE,
    )


def test_event_is_frozen_and_forbids_extra_fields() -> None:
    event = _event()

    with pytest.raises(ValidationError, match="frozen"):
        event.kind = EventKind.RECIPIENT_CHANGE

    payload = event.model_dump()
    payload["unexpected"] = True
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CryptoEvent.model_validate(payload)


def test_python_inputs_are_strict() -> None:
    payload = _event().model_dump()
    payload["kind"] = "ROUTINE_OFFBOARDING"

    with pytest.raises(ValidationError, match="Input should be an instance"):
        CryptoEvent.model_validate(payload)


@pytest.mark.parametrize(
    "timestamp",
    [
        datetime(2026, 7, 31, 10, 15),
        datetime(2026, 7, 31, 10, 15, tzinfo=None),
    ],
)
def test_event_rejects_naive_timestamps(timestamp: datetime) -> None:
    with pytest.raises(ValidationError, match="timezone"):
        _event(reported_at=timestamp)


def test_context_rejects_naive_timestamps() -> None:
    with pytest.raises(ValidationError, match="timezone"):
        _context(last_rotated_at=datetime(2026, 5, 1))


@pytest.mark.parametrize(
    "recipients",
    [
        (),
        ("duplicate", "duplicate"),
    ],
)
def test_crypto_context_requires_nonempty_unique_recipients(
    recipients: tuple[str, ...],
) -> None:
    payload = _context(last_rotated_at=datetime(2026, 5, 1, tzinfo=UTC)).model_dump(
        exclude={"context_snapshot_hash"}
    )
    payload["crypto"]["recipients"] = recipients

    with pytest.raises(ValidationError):
        AssetContext.model_validate(payload)


def test_roadmap_json_shape_validates_without_python_coercion() -> None:
    payload = {
        "event_id": "evt_offboard_2026_07_31_alice",
        "kind": "ROUTINE_OFFBOARDING",
        "reported_at": "2026-07-31T10:15:00Z",
        "subject": {
            "type": "recipient",
            "recipient_id": "alice-growth-v1",
        },
        "evidence": {
            "data_key_compromise": "NONE",
            "recipient_private_key_compromise": "NONE",
            "wrapping_key_compromise": "NONE",
            "old_ciphertext_access_possible": "UNKNOWN",
        },
        "scope_hint": {"domain": "Growth", "dataset_urns": []},
        "requested_by": "security@example.test",
        "source": "demo",
        "free_text": "Remove future access to controlled customer exports.",
    }

    event = CryptoEvent.model_validate_json(json.dumps(payload))

    assert event.kind is EventKind.ROUTINE_OFFBOARDING
    assert event.reported_at.utcoffset() is not None
    assert event.scope_hint.dataset_urns == ()


@pytest.mark.parametrize(
    ("subject_type", "identifier_field"),
    [
        (SubjectType.RECIPIENT, "group_id"),
        (SubjectType.GROUP, "key_id"),
        (SubjectType.KEY, "asset_urn"),
        (SubjectType.ASSET, "policy_id"),
        (SubjectType.POLICY, "recipient_id"),
    ],
)
def test_subject_identifier_must_match_type(
    subject_type: SubjectType,
    identifier_field: str,
) -> None:
    with pytest.raises(ValidationError, match="type-specific identifier"):
        EventSubject.model_validate(
            {"type": subject_type, identifier_field: "wrong-identifier"}
        )
