"""Unit coverage for the offboarding application orchestration loop."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from keylineage.application import (
    ExecutionApproval,
    OffboardingRunRequest,
    RecipientTransition,
    RemediationApplicationError,
    RemediationRunStatus,
    RemediationService,
    RunTimelineStage,
    RunTimelineStatus,
)
from keylineage.backends.base import (
    BackendCapabilities,
    BackendChange,
    BackendPlan,
    BackendResult,
    BackendTarget,
    Inspection,
    KeySlotInspection,
    PayloadRegionEvidence,
    RecipientKeyPin,
    RotationMode,
    VerificationAssertion,
    VerificationResult,
)
from keylineage.datahub import (
    DataHubWritebackRequest,
    DataHubWritebackResult,
    DataHubWriteEvidence,
    DataHubWriteOperation,
)
from keylineage.domain import (
    AssetContext,
    BackendTrustEvidence,
    ContextSource,
    CryptoContext,
    CryptoEvent,
    CryptoEvidence,
    CryptoState,
    EventKind,
    EventSubject,
    Evidence,
    ExposurePossibility,
    LegalHoldStatus,
    Owner,
    OwnerType,
    RetainedVersionsStatus,
    ScopeHint,
    SubjectType,
    UsageContext,
)

ASSET_URN = "urn:li:dataset:(urn:li:dataPlatform:keylineage,orders,PROD)"
TARGET_ID = "demo-orders-v1"
DEPARTING = "departing-operator-v1"
ACTIVE = "active-operator-v2"
RECOVERY = "offline-recovery-v1"
BACKEND_DIGEST = "sha256:" + "a" * 64
SOURCE_DIGEST = "sha256:" + "b" * 64
RESULT_DIGEST = "sha256:" + "c" * 64
PAYLOAD_DIGEST = "sha256:" + "d" * 64
PLAN_DIGEST = "sha256:" + "e" * 64
COMMIT = "f" * 40


def _context() -> AssetContext:
    return AssetContext(
        asset_urn=ASSET_URN,
        name="orders",
        context_source=ContextSource.DATAHUB,
        catalog_collected_at=datetime(2026, 7, 27, 8, tzinfo=UTC),
        owners=(
            Owner(
                urn="urn:li:corpuser:data-owner",
                type=OwnerType.DATA_OWNER,
            ),
        ),
        domain="Customer Operations",
        tags=("pii", "encrypted"),
        glossary_terms=(),
        upstream=("urn:li:dataset:checkout-events",),
        downstream=("urn:li:dataset:customer-value",),
        open_incidents=("offboarding-001",),
        usage=UsageContext(query_count_30d=1200, critical_consumers=2),
        crypto=CryptoContext(
            state=CryptoState.REMEDIATION_REQUIRED,
            backend="sindook",
            target_id=TARGET_ID,
            profile="age-envelope-v1",
            key_generation=7,
            policy_digest="sha256:" + "9" * 64,
            recipients=(ACTIVE, RECOVERY),
            last_rotated_at=datetime(2026, 6, 27, 8, tzinfo=UTC),
            retained_versions=RetainedVersionsStatus.PRESENT,
            recovery_route_present=True,
        ),
        lineage_is_complete=True,
        old_ciphertext_access_possible=ExposurePossibility.NO,
        legal_hold_status=LegalHoldStatus.NONE,
        context_conflicts=(),
    )


def _event(
    *,
    kind: EventKind = EventKind.ROUTINE_OFFBOARDING,
    recipient_evidence: Evidence = Evidence.NONE,
    old_access: ExposurePossibility = ExposurePossibility.NO,
) -> CryptoEvent:
    return CryptoEvent(
        event_id="offboarding-001",
        kind=kind,
        reported_at=datetime(2026, 7, 27, 7, tzinfo=UTC),
        subject=EventSubject(
            type=SubjectType.RECIPIENT,
            recipient_id=DEPARTING,
        ),
        evidence=CryptoEvidence(
            data_key_compromise=Evidence.NONE,
            recipient_private_key_compromise=recipient_evidence,
            wrapping_key_compromise=Evidence.NONE,
            old_ciphertext_access_possible=old_access,
        ),
        scope_hint=ScopeHint(
            domain="Customer Operations",
            dataset_urns=(ASSET_URN,),
        ),
        requested_by="urn:li:corpuser:operations",
        source="unit-test",
        free_text="Remove a departing operator.",
    )


def _evidence() -> BackendTrustEvidence:
    return BackendTrustEvidence(
        backend="sindook",
        asset_urn=ASSET_URN,
        target_id=TARGET_ID,
        executable_sha256=BACKEND_DIGEST,
        inspection_succeeded=True,
        verify_authorized_decrypt=True,
        verify_removed_recipient_failure=True,
        verify_payload_identity=True,
    )


def _approval() -> ExecutionApproval:
    return ExecutionApproval(
        approved_by="urn:li:corpuser:operations-lead",
        approved_at=datetime(2026, 7, 27, 9, tzinfo=UTC),
    )


def _request(
    *,
    event: CryptoEvent | None = None,
    evidence: BackendTrustEvidence | None = None,
    approval: ExecutionApproval | None = None,
    transition: RecipientTransition | None = None,
) -> OffboardingRunRequest:
    return OffboardingRunRequest(
        event=event or _event(),
        context=_context(),
        backend_evidence=evidence or _evidence(),
        transition=transition
        or RecipientTransition(
            desired_recipients=(RECOVERY, ACTIVE),
            removed_recipients=(DEPARTING,),
        ),
        approval=approval,
    )


class FakeBackend:
    name = "sindook"

    def __init__(
        self,
        *,
        verification_passes: bool = True,
        binary_digest: str = BACKEND_DIGEST,
    ) -> None:
        self.verification_passes = verification_passes
        self.binary_digest = binary_digest
        self.calls: list[str] = []
        self.requested_change: BackendChange | None = None
        self.confirmation_token: str | None = None
        self.assertions: list[VerificationAssertion] | None = None

    async def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            inspect=True,
            recipient_update_without_data_key_rotation=True,
            data_key_rotation=True,
            deterministic_json_output=True,
            verify_authorized_decrypt=True,
            verify_removed_recipient_failure=True,
            verify_payload_identity=True,
            atomic_replace=True,
            checkpoint_resume=False,
        )

    async def inspect(self, target: BackendTarget) -> Inspection:
        self.calls.append("inspect")
        return Inspection(
            backend=self.name,
            target_id=target.target_id,
            format_version=2,
            armored=False,
            header_size=20,
            file_size=128,
            plaintext_size=108,
            slots=(KeySlotInspection(slot_type=1, body_size=32),),
            ciphertext_sha256=SOURCE_DIGEST,
        )

    async def plan(
        self,
        target: BackendTarget,
        requested: BackendChange,
        *,
        plan_digest: str | None = None,
    ) -> BackendPlan:
        self.calls.append("plan")
        self.requested_change = requested
        assert plan_digest is None
        transition_ids = tuple(
            sorted({*requested.desired_recipients, *requested.removed_recipients})
        )
        pins = tuple(
            RecipientKeyPin(
                recipient_id=recipient_id,
                public_key_sha256="sha256:" + str(index + 1) * 64,
                identity_binding_verified=True,
            )
            for index, recipient_id in enumerate(transition_ids)
        )
        return BackendPlan(
            backend=self.name,
            target=target,
            mode=requested.mode,
            desired_recipients=requested.desired_recipients,
            removed_recipients=requested.removed_recipients,
            current_generation=requested.current_generation,
            target_generation=requested.target_generation,
            policy_digest=requested.policy_digest,
            plan_digest=PLAN_DIGEST,
            source_sha256=SOURCE_DIGEST,
            backend_version="0.4.0",
            backend_commit=COMMIT,
            backend_binary_sha256=self.binary_digest,
            current_unlock_recipient=DEPARTING,
            verification_recipient=requested.desired_recipients[0],
            recipient_key_pins=pins,
            payload_evidence=PayloadRegionEvidence(
                format_version=2,
                header_size=20,
                plaintext_size=108,
                payload_sha256=PAYLOAD_DIGEST,
            ),
        )

    async def execute(
        self,
        plan: BackendPlan,
        confirmation_token: str,
    ) -> BackendResult:
        self.calls.append("execute")
        self.confirmation_token = confirmation_token
        return BackendResult(
            backend=plan.backend,
            backend_version=plan.backend_version,
            backend_commit=plan.backend_commit,
            target_id=plan.target.target_id,
            mode=plan.mode,
            previous_generation=plan.current_generation,
            new_generation=plan.target_generation,
            plan_digest=plan.plan_digest,
            source_sha256=plan.source_sha256,
            result_sha256=RESULT_DIGEST,
            bytes_written=128,
            plaintext_size=plan.payload_evidence.plaintext_size,
            source_payload_sha256=plan.payload_evidence.payload_sha256,
            result_payload_sha256=plan.payload_evidence.payload_sha256,
            desired_recipients=plan.desired_recipients,
            removed_recipients=plan.removed_recipients,
            recipient_key_pins=plan.recipient_key_pins,
        )

    async def verify(
        self,
        before: Inspection,
        approved_plan: BackendPlan,
        result: BackendResult,
        assertions: list[VerificationAssertion],
    ) -> VerificationResult:
        self.calls.append("verify")
        self.assertions = assertions
        assert before.ciphertext_sha256 == approved_plan.source_sha256
        assert result.plan_digest == approved_plan.plan_digest
        outcomes = {assertion: True for assertion in assertions}
        failures: tuple[str, ...] = ()
        if not self.verification_passes:
            outcomes[VerificationAssertion.PAYLOAD_IDENTITY_PRESERVED] = False
            failures = ("payload identity did not match",)
        return VerificationResult(
            backend=self.name,
            target_id=approved_plan.target.target_id,
            passed=self.verification_passes,
            assertions=outcomes,
            failures=failures,
        )


class FakeWriteback:
    def __init__(self, *, mismatched_document: bool = False) -> None:
        self.requests: list[DataHubWritebackRequest] = []
        self.mismatched_document = mismatched_document

    def apply(self, request: DataHubWritebackRequest) -> DataHubWritebackResult:
        self.requests.append(request)
        document_urn = (
            "urn:li:document:keylineage-mismatch"
            if self.mismatched_document
            else request.document_urn
        )
        evidence = (
            DataHubWriteEvidence(
                operation=DataHubWriteOperation.STATE_TAGS,
                resource_urn=request.asset_urn,
                success=True,
                message="tags saved",
            ),
            DataHubWriteEvidence(
                operation=DataHubWriteOperation.STRUCTURED_PROPERTIES,
                resource_urn=request.asset_urn,
                success=True,
                message="properties saved",
            ),
            DataHubWriteEvidence(
                operation=DataHubWriteOperation.DESCRIPTION,
                resource_urn=request.asset_urn,
                success=True,
                message="description saved",
            ),
            DataHubWriteEvidence(
                operation=DataHubWriteOperation.DOCUMENT,
                resource_urn=document_urn,
                success=True,
                message="document saved",
            ),
        )
        return DataHubWritebackResult(
            asset_urn=request.asset_urn,
            document_urn=document_urn,
            state_tag_urns=request.state_tag_urns,
            structured_property_urns=tuple(sorted(request.structured_properties)),
            evidence=evidence,
        )


def test_approved_offboarding_executes_verifies_and_writes_result() -> None:
    backend = FakeBackend()
    writeback = FakeWriteback()

    result = asyncio.run(
        RemediationService(backend, writeback).run_offboarding(
            _request(approval=_approval())
        )
    )

    assert result.status is RemediationRunStatus.COMPLETED
    assert result.run_id.startswith("keylineage-run-")
    assert result.document_urn == f"urn:li:document:{result.run_id}"
    assert result.verification is not None and result.verification.passed
    assert result.writeback is not None and result.writeback.succeeded
    assert backend.calls == ["inspect", "plan", "execute", "verify"]
    assert backend.confirmation_token == PLAN_DIGEST
    assert backend.assertions == [
        VerificationAssertion.AUTHORIZED_IDENTITY_CAN_DECRYPT,
        VerificationAssertion.REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY,
        VerificationAssertion.OUTPUT_VALIDATES,
        VerificationAssertion.PAYLOAD_IDENTITY_PRESERVED,
    ]
    assert backend.requested_change is not None
    assert backend.requested_change.mode is RotationMode.FAST_REWRAP
    assert backend.requested_change.desired_recipients == (ACTIVE, RECOVERY)
    assert backend.requested_change.removed_recipients == (DEPARTING,)
    assert backend.requested_change.expected_source_sha256 == SOURCE_DIGEST
    assert backend.requested_change.current_generation == 7
    assert backend.requested_change.target_generation == 8
    assert [entry.stage for entry in result.timeline] == list(RunTimelineStage)
    assert all(entry.status is RunTimelineStatus.COMPLETED for entry in result.timeline)

    assert len(writeback.requests) == 1
    written = writeback.requests[0]
    assert written.asset_urn == ASSET_URN
    assert written.document_urn == result.document_urn
    assert written.structured_properties[
        "urn:li:structuredProperty:keylineage.status"
    ] == ("VERIFIED",)
    assert written.structured_properties[
        "urn:li:structuredProperty:keylineage.keyGeneration"
    ] == (8,)
    assert "1 upstream, 1 downstream, 1 owners" in written.document_content
    assert "4/4 passed" in written.document_content


def test_plan_without_approval_never_executes_or_writes() -> None:
    backend = FakeBackend()
    writeback = FakeWriteback()

    result = asyncio.run(
        RemediationService(backend, writeback).run_offboarding(_request())
    )

    assert result.status is RemediationRunStatus.AWAITING_APPROVAL
    assert result.backend_plan is not None
    assert result.backend_result is None
    assert result.verification is None
    assert result.writeback is None
    assert backend.calls == ["inspect", "plan"]
    assert writeback.requests == []
    assert result.timeline[-1].stage is RunTimelineStage.APPROVAL
    assert result.timeline[-1].status is RunTimelineStatus.WAITING


def test_run_and_document_ids_are_stable_across_plan_and_execution() -> None:
    planned = asyncio.run(
        RemediationService(FakeBackend(), FakeWriteback()).run_offboarding(_request())
    )
    executed = asyncio.run(
        RemediationService(FakeBackend(), FakeWriteback()).run_offboarding(
            _request(approval=_approval())
        )
    )

    assert planned.run_id == executed.run_id
    assert planned.document_urn == executed.document_urn


def test_policy_block_stops_before_backend_planning() -> None:
    backend = FakeBackend()
    writeback = FakeWriteback()
    incomplete = _evidence().model_copy(update={"verify_payload_identity": False})

    result = asyncio.run(
        RemediationService(backend, writeback).run_offboarding(
            _request(evidence=incomplete, approval=_approval())
        )
    )

    assert result.status is RemediationRunStatus.BLOCKED
    assert backend.calls == []
    assert writeback.requests == []
    assert result.timeline[-1].stage is RunTimelineStage.DECISION
    assert result.timeline[-1].status is RunTimelineStatus.BLOCKED


def test_deep_decision_is_not_executed_by_narrow_offboarding_flow() -> None:
    backend = FakeBackend()
    writeback = FakeWriteback()
    event = _event(
        recipient_evidence=Evidence.CONFIRMED,
        old_access=ExposurePossibility.YES,
    )

    with pytest.raises(RemediationApplicationError, match="FAST_REWRAP"):
        asyncio.run(
            RemediationService(backend, writeback).run_offboarding(
                _request(event=event, approval=_approval())
            )
        )

    assert backend.calls == []
    assert writeback.requests == []


def test_failed_verification_is_visible_and_never_written_back() -> None:
    backend = FakeBackend(verification_passes=False)
    writeback = FakeWriteback()

    result = asyncio.run(
        RemediationService(backend, writeback).run_offboarding(
            _request(approval=_approval())
        )
    )

    assert result.status is RemediationRunStatus.VERIFICATION_FAILED
    assert result.verification is not None and not result.verification.passed
    assert result.writeback is None
    assert backend.calls == ["inspect", "plan", "execute", "verify"]
    assert writeback.requests == []
    assert result.timeline[-1].stage is RunTimelineStage.VERIFICATION
    assert result.timeline[-1].status is RunTimelineStatus.FAILED


def test_plan_must_match_target_specific_backend_evidence() -> None:
    backend = FakeBackend(binary_digest="sha256:" + "0" * 64)
    writeback = FakeWriteback()

    with pytest.raises(RemediationApplicationError, match="backend plan"):
        asyncio.run(
            RemediationService(backend, writeback).run_offboarding(
                _request(approval=_approval())
            )
        )

    assert backend.calls == ["inspect", "plan"]
    assert writeback.requests == []


def test_mismatched_writeback_result_is_rejected() -> None:
    backend = FakeBackend()
    writeback = FakeWriteback(mismatched_document=True)

    with pytest.raises(RemediationApplicationError, match="writeback result"):
        asyncio.run(
            RemediationService(backend, writeback).run_offboarding(
                _request(approval=_approval())
            )
        )

    assert backend.calls == ["inspect", "plan", "execute", "verify"]
    assert len(writeback.requests) == 1


def test_request_rejects_non_offboarding_and_ambiguous_transition() -> None:
    with pytest.raises(ValidationError, match="routine offboarding only"):
        _request(event=_event(kind=EventKind.RECIPIENT_CHANGE))

    with pytest.raises(ValidationError, match="one removed recipient"):
        _request(
            transition=RecipientTransition(
                desired_recipients=(ACTIVE, RECOVERY),
                removed_recipients=("another-recipient",),
            )
        )

    with pytest.raises(ValidationError, match="catalog recipient state"):
        _request(
            transition=RecipientTransition(
                desired_recipients=(ACTIVE,),
                removed_recipients=(DEPARTING,),
            )
        )
