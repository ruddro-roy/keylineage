"""Typed inputs and display-ready results for one remediation run."""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import AwareDatetime, Field, model_validator

from keylineage.backends.base import (
    BackendPlan,
    BackendResult,
    Inspection,
    OpaqueId,
    VerificationResult,
)
from keylineage.datahub.writeback import DataHubWritebackResult
from keylineage.domain._base import NonEmptyString, StrictFrozenModel
from keylineage.domain.context import AssetContext, BackendTrustEvidence
from keylineage.domain.decisions import Decision, RemediationMode
from keylineage.domain.events import CryptoEvent, EventKind, SubjectType


class RecipientTransition(StrictFrozenModel):
    """The exact recipient state requested for a routine offboarding."""

    desired_recipients: tuple[OpaqueId, ...] = Field(min_length=1)
    removed_recipients: tuple[OpaqueId, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def recipient_sets_are_disjoint_and_unique(self) -> RecipientTransition:
        if len(set(self.desired_recipients)) != len(self.desired_recipients):
            raise ValueError("desired recipients must be unique")
        if len(set(self.removed_recipients)) != len(self.removed_recipients):
            raise ValueError("removed recipients must be unique")
        if set(self.desired_recipients) & set(self.removed_recipients):
            raise ValueError("a recipient cannot be both desired and removed")
        return self


class ExecutionApproval(StrictFrozenModel):
    """A deliberate operator approval supplied before execution."""

    approved_by: NonEmptyString
    approved_at: AwareDatetime


class OffboardingRunRequest(StrictFrozenModel):
    """All pre-collected inputs required for the narrow offboarding loop."""

    event: CryptoEvent
    context: AssetContext
    backend_evidence: BackendTrustEvidence
    transition: RecipientTransition
    approval: ExecutionApproval | None = None

    @model_validator(mode="after")
    def request_is_one_recipient_offboarding(self) -> OffboardingRunRequest:
        if self.event.kind is not EventKind.ROUTINE_OFFBOARDING:
            raise ValueError("this application flow accepts routine offboarding only")
        if self.event.subject.type is not SubjectType.RECIPIENT:
            raise ValueError("routine offboarding requires a recipient subject")

        recipient_id = self.event.subject.recipient_id
        if recipient_id is None:  # pragma: no cover - EventSubject enforces this
            raise ValueError("routine offboarding requires a recipient identifier")
        if self.transition.removed_recipients != (recipient_id,):
            raise ValueError("the event subject must be the one removed recipient")
        if set(self.transition.desired_recipients) != set(
            self.context.crypto.recipients
        ):
            raise ValueError(
                "desired recipients must match the catalog recipient state"
            )
        return self


class RemediationRunStatus(StrEnum):
    BLOCKED = "BLOCKED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    COMPLETED = "COMPLETED"


class RunTimelineStage(StrEnum):
    DATAHUB_CONTEXT = "DATAHUB_CONTEXT"
    DECISION = "DECISION"
    BACKEND_PLAN = "BACKEND_PLAN"
    APPROVAL = "APPROVAL"
    EXECUTION = "EXECUTION"
    VERIFICATION = "VERIFICATION"
    DATAHUB_WRITEBACK = "DATAHUB_WRITEBACK"


class RunTimelineStatus(StrEnum):
    COMPLETED = "COMPLETED"
    WAITING = "WAITING"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


class RunTimelineEntry(StrictFrozenModel):
    stage: RunTimelineStage
    status: RunTimelineStatus
    headline: NonEmptyString
    detail: NonEmptyString


class RemediationRunResult(StrictFrozenModel):
    """A complete run record suitable for CLI and demo presentation."""

    run_id: NonEmptyString
    document_urn: NonEmptyString
    status: RemediationRunStatus
    decision: Decision
    timeline: tuple[RunTimelineEntry, ...] = Field(min_length=2)
    source_inspection: Inspection | None = None
    backend_plan: BackendPlan | None = None
    approval: ExecutionApproval | None = None
    backend_result: BackendResult | None = None
    verification: VerificationResult | None = None
    writeback: DataHubWritebackResult | None = None

    @model_validator(mode="after")
    def fields_match_run_status(self) -> Self:
        stages = tuple(item.stage for item in self.timeline)
        if len(set(stages)) != len(stages):
            raise ValueError("timeline stages must be unique")

        planned = self.source_inspection is not None and self.backend_plan is not None
        executed = self.backend_result is not None and self.approval is not None
        if self.status is RemediationRunStatus.BLOCKED:
            if self.decision.mode is not RemediationMode.BLOCK:
                raise ValueError("a blocked run requires a BLOCK decision")
            if any(
                value is not None
                for value in (
                    self.source_inspection,
                    self.backend_plan,
                    self.approval,
                    self.backend_result,
                    self.verification,
                    self.writeback,
                )
            ):
                raise ValueError("a blocked run cannot contain execution evidence")
        elif self.decision.mode is not RemediationMode.FAST_REWRAP:
            raise ValueError("an offboarding run requires a FAST_REWRAP decision")
        elif self.status is RemediationRunStatus.AWAITING_APPROVAL:
            if not planned or any(
                value is not None
                for value in (
                    self.approval,
                    self.backend_result,
                    self.verification,
                    self.writeback,
                )
            ):
                raise ValueError("an awaiting run must contain only a completed plan")
        elif self.status is RemediationRunStatus.VERIFICATION_FAILED:
            if (
                not planned
                or not executed
                or self.verification is None
                or self.verification.passed
                or self.writeback is not None
            ):
                raise ValueError(
                    "a failed run requires failed verification and no writeback"
                )
        elif (
            not planned
            or not executed
            or self.verification is None
            or not self.verification.passed
            or self.writeback is None
            or not self.writeback.succeeded
        ):
            raise ValueError(
                "a completed run requires plan, approval, execution, verification, "
                "and writeback evidence"
            )
        return self
