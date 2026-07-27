"""One narrow read-plan-approve-act-verify-write application loop."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Protocol, runtime_checkable

from keylineage.application.models import (
    OffboardingRunRequest,
    RemediationRunResult,
    RemediationRunStatus,
    RunTimelineEntry,
    RunTimelineStage,
    RunTimelineStatus,
)
from keylineage.backends.base import (
    BackendChange,
    BackendPlan,
    BackendResult,
    BackendTarget,
    Inspection,
    RotationBackend,
    RotationMode,
    VerificationAssertion,
    VerificationResult,
)
from keylineage.datahub.writeback import (
    DataHubWritebackRequest,
    DataHubWritebackResult,
)
from keylineage.domain.decisions import Decision, RemediationMode
from keylineage.policy import DeterministicPolicy

_VERIFICATION_ASSERTIONS = [
    VerificationAssertion.AUTHORIZED_IDENTITY_CAN_DECRYPT,
    VerificationAssertion.REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY,
    VerificationAssertion.OUTPUT_VALIDATES,
    VerificationAssertion.PAYLOAD_IDENTITY_PRESERVED,
]

_VERIFIED_TAG = "urn:li:tag:keylineage-verified"
_REMEDIATED_TAG = "urn:li:tag:keylineage-remediated"
_RUN_ID_PROPERTY = "urn:li:structuredProperty:keylineage.runId"
_STATUS_PROPERTY = "urn:li:structuredProperty:keylineage.status"
_MODE_PROPERTY = "urn:li:structuredProperty:keylineage.mode"
_GENERATION_PROPERTY = "urn:li:structuredProperty:keylineage.keyGeneration"
_PLAN_DIGEST_PROPERTY = "urn:li:structuredProperty:keylineage.planDigest"


class RemediationApplicationError(RuntimeError):
    """The application could not preserve its cross-boundary invariants."""


@runtime_checkable
class RemediationWritebackPort(Protocol):
    """Synchronous write port used after successful backend verification."""

    def apply(self, request: DataHubWritebackRequest) -> DataHubWritebackResult: ...


class RemediationService:
    """Coordinate the single hackathon-critical offboarding remediation path."""

    def __init__(
        self,
        backend: RotationBackend,
        writeback: RemediationWritebackPort,
        *,
        policy: DeterministicPolicy | None = None,
    ) -> None:
        self._backend = backend
        self._writeback = writeback
        self._policy = policy or DeterministicPolicy()

    async def run_offboarding(
        self,
        request: OffboardingRunRequest,
    ) -> RemediationRunResult:
        """Plan or execute one routine offboarding from pre-collected context."""

        run_id, document_urn = _stable_run_identifiers(request)
        timeline = [
            RunTimelineEntry(
                stage=RunTimelineStage.DATAHUB_CONTEXT,
                status=RunTimelineStatus.COMPLETED,
                headline="DataHub context ready",
                detail=(
                    f"Read {len(request.context.upstream)} upstream and "
                    f"{len(request.context.downstream)} downstream assets with "
                    f"{len(request.context.owners)} owners."
                ),
            )
        ]
        decision = self._policy.evaluate(
            request.event,
            request.context,
            backend_evidence=request.backend_evidence,
        )
        if decision.mode is RemediationMode.BLOCK:
            timeline.append(
                RunTimelineEntry(
                    stage=RunTimelineStage.DECISION,
                    status=RunTimelineStatus.BLOCKED,
                    headline="Remediation blocked",
                    detail=decision.reason,
                )
            )
            return RemediationRunResult(
                run_id=run_id,
                document_urn=document_urn,
                status=RemediationRunStatus.BLOCKED,
                decision=decision,
                timeline=tuple(timeline),
            )

        if decision.mode is not RemediationMode.FAST_REWRAP:
            raise RemediationApplicationError(
                "the offboarding application flow executes FAST_REWRAP decisions only"
            )
        self._validate_executable_boundary(request)
        timeline.append(
            RunTimelineEntry(
                stage=RunTimelineStage.DECISION,
                status=RunTimelineStatus.COMPLETED,
                headline="Lineage-aware decision complete",
                detail=(
                    f"Selected {decision.mode.value} using "
                    f"{decision.matched_rule.value}."
                ),
            )
        )

        target = BackendTarget(
            target_id=request.context.crypto.target_id,
            expected_generation=request.context.crypto.key_generation,
        )
        before = await self._backend.inspect(target)
        self._validate_inspection(before, target)
        desired_recipients = tuple(sorted(request.transition.desired_recipients))
        removed_recipients = tuple(sorted(request.transition.removed_recipients))
        change = BackendChange(
            mode=RotationMode.FAST_REWRAP,
            desired_recipients=desired_recipients,
            removed_recipients=removed_recipients,
            policy_digest=_decision_digest(decision),
            current_generation=request.context.crypto.key_generation,
            target_generation=request.context.crypto.key_generation + 1,
            expected_source_sha256=before.ciphertext_sha256,
        )
        plan = await self._backend.plan(target, change)
        self._validate_plan(request, before, change, plan)
        timeline.append(
            RunTimelineEntry(
                stage=RunTimelineStage.BACKEND_PLAN,
                status=RunTimelineStatus.COMPLETED,
                headline="Backend change planned",
                detail=(
                    f"Prepared generation {plan.current_generation} to "
                    f"{plan.target_generation} for {plan.target.target_id}."
                ),
            )
        )

        if request.approval is None:
            timeline.append(
                RunTimelineEntry(
                    stage=RunTimelineStage.APPROVAL,
                    status=RunTimelineStatus.WAITING,
                    headline="Approval required",
                    detail="The plan is ready; no backend change has been executed.",
                )
            )
            return RemediationRunResult(
                run_id=run_id,
                document_urn=document_urn,
                status=RemediationRunStatus.AWAITING_APPROVAL,
                decision=decision,
                timeline=tuple(timeline),
                source_inspection=before,
                backend_plan=plan,
            )

        timeline.append(
            RunTimelineEntry(
                stage=RunTimelineStage.APPROVAL,
                status=RunTimelineStatus.COMPLETED,
                headline="Execution approved",
                detail=f"Approved by {request.approval.approved_by}.",
            )
        )
        result = await self._backend.execute(plan, plan.plan_digest)
        self._validate_backend_result(plan, result)
        timeline.append(
            RunTimelineEntry(
                stage=RunTimelineStage.EXECUTION,
                status=RunTimelineStatus.COMPLETED,
                headline="Recipient access updated",
                detail=(
                    f"Advanced generation {result.previous_generation} to "
                    f"{result.new_generation}."
                ),
            )
        )
        verification = await self._backend.verify(
            before,
            plan,
            result,
            list(_VERIFICATION_ASSERTIONS),
        )
        self._validate_verification(plan, verification)
        if not verification.passed:
            timeline.append(
                RunTimelineEntry(
                    stage=RunTimelineStage.VERIFICATION,
                    status=RunTimelineStatus.FAILED,
                    headline="Verification failed",
                    detail="The backend result was not written to DataHub.",
                )
            )
            return RemediationRunResult(
                run_id=run_id,
                document_urn=document_urn,
                status=RemediationRunStatus.VERIFICATION_FAILED,
                decision=decision,
                timeline=tuple(timeline),
                source_inspection=before,
                backend_plan=plan,
                approval=request.approval,
                backend_result=result,
                verification=verification,
            )

        timeline.append(
            RunTimelineEntry(
                stage=RunTimelineStage.VERIFICATION,
                status=RunTimelineStatus.COMPLETED,
                headline="Result verified",
                detail=(
                    f"All {len(_VERIFICATION_ASSERTIONS)} requested checks passed."
                ),
            )
        )
        write_request = _build_writeback_request(
            request=request,
            decision=decision,
            plan=plan,
            result=result,
            run_id=run_id,
            document_urn=document_urn,
        )
        writeback = await asyncio.to_thread(self._writeback.apply, write_request)
        self._validate_writeback(write_request, writeback)
        timeline.append(
            RunTimelineEntry(
                stage=RunTimelineStage.DATAHUB_WRITEBACK,
                status=RunTimelineStatus.COMPLETED,
                headline="Result written to DataHub",
                detail=(
                    "Saved state tags, properties, description, and the run document."
                ),
            )
        )
        return RemediationRunResult(
            run_id=run_id,
            document_urn=document_urn,
            status=RemediationRunStatus.COMPLETED,
            decision=decision,
            timeline=tuple(timeline),
            source_inspection=before,
            backend_plan=plan,
            approval=request.approval,
            backend_result=result,
            verification=verification,
            writeback=writeback,
        )

    def _validate_executable_boundary(self, request: OffboardingRunRequest) -> None:
        evidence = request.backend_evidence
        context = request.context
        if self._backend.name != context.crypto.backend:
            raise RemediationApplicationError(
                "configured backend does not match the DataHub context"
            )
        if (
            evidence.backend != self._backend.name
            or evidence.asset_urn != context.asset_urn
            or evidence.target_id != context.crypto.target_id
            or not evidence.can_independently_verify
        ):
            raise RemediationApplicationError(
                "backend evidence does not match this executable target"
            )

    def _validate_inspection(
        self,
        inspection: Inspection,
        target: BackendTarget,
    ) -> None:
        if (
            inspection.backend != self._backend.name
            or inspection.target_id != target.target_id
        ):
            raise RemediationApplicationError(
                "backend inspection does not match the planned target"
            )

    def _validate_plan(
        self,
        request: OffboardingRunRequest,
        before: Inspection,
        change: BackendChange,
        plan: BackendPlan,
    ) -> None:
        if (
            plan.backend != self._backend.name
            or plan.target.target_id != request.context.crypto.target_id
            or plan.mode is not RotationMode.FAST_REWRAP
            or plan.source_sha256 != before.ciphertext_sha256
            or plan.policy_digest != change.policy_digest
            or plan.current_generation != change.current_generation
            or plan.target_generation != change.target_generation
            or plan.desired_recipients != change.desired_recipients
            or plan.removed_recipients != change.removed_recipients
            or plan.backend_binary_sha256 != request.backend_evidence.executable_sha256
        ):
            raise RemediationApplicationError(
                "backend plan does not match the approved application change"
            )

    def _validate_backend_result(
        self,
        plan: BackendPlan,
        result: BackendResult,
    ) -> None:
        if (
            result.backend != plan.backend
            or result.target_id != plan.target.target_id
            or result.mode is not plan.mode
            or result.plan_digest != plan.plan_digest
            or result.previous_generation != plan.current_generation
            or result.new_generation != plan.target_generation
            or result.source_sha256 != plan.source_sha256
            or result.desired_recipients != plan.desired_recipients
            or result.removed_recipients != plan.removed_recipients
        ):
            raise RemediationApplicationError(
                "backend result does not match the approved plan"
            )

    def _validate_verification(
        self,
        plan: BackendPlan,
        verification: VerificationResult,
    ) -> None:
        if not isinstance(verification, VerificationResult):
            raise RemediationApplicationError(
                "backend returned an invalid verification result"
            )
        if (
            verification.backend != plan.backend
            or verification.target_id != plan.target.target_id
            or set(verification.assertions) != set(_VERIFICATION_ASSERTIONS)
        ):
            raise RemediationApplicationError(
                "backend verification does not cover the approved plan"
            )

    def _validate_writeback(
        self,
        request: DataHubWritebackRequest,
        result: DataHubWritebackResult,
    ) -> None:
        if (
            result.asset_urn != request.asset_urn
            or result.document_urn != request.document_urn
            or not result.succeeded
        ):
            raise RemediationApplicationError(
                "DataHub writeback result does not match the remediation run"
            )


def _stable_run_identifiers(request: OffboardingRunRequest) -> tuple[str, str]:
    payload = {
        "asset_urn": request.context.asset_urn,
        "event_id": request.event.event_id,
        "target_id": request.context.crypto.target_id,
        "desired_recipients": sorted(request.transition.desired_recipients),
        "removed_recipients": sorted(request.transition.removed_recipients),
    }
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    suffix = hashlib.sha256(canonical).hexdigest()[:24]
    run_id = f"keylineage-run-{suffix}"
    return run_id, f"urn:li:document:{run_id}"


def _decision_digest(decision: Decision) -> str:
    canonical = json.dumps(
        decision.model_dump(mode="json"),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


def _build_writeback_request(
    *,
    request: OffboardingRunRequest,
    decision: Decision,
    plan: BackendPlan,
    result: BackendResult,
    run_id: str,
    document_urn: str,
) -> DataHubWritebackRequest:
    context = request.context
    approval = request.approval
    if approval is None:  # pragma: no cover - caller guards execution
        raise RemediationApplicationError("writeback requires explicit approval")
    description = (
        f"KeyLineage verified {decision.mode.value} run {run_id}; "
        f"generation {result.previous_generation} -> {result.new_generation}."
    )
    document_content = "\n".join(
        (
            f"# KeyLineage remediation {run_id}",
            "",
            f"- Asset: `{context.asset_urn}`",
            (
                f"- DataHub context: {len(context.upstream)} upstream, "
                f"{len(context.downstream)} downstream, {len(context.owners)} owners"
            ),
            f"- Decision: `{decision.mode.value}` ({decision.matched_rule.value})",
            f"- Approval: `{approval.approved_by}`",
            (
                f"- Generation: `{result.previous_generation}` -> "
                f"`{result.new_generation}`"
            ),
            f"- Verification: `{len(_VERIFICATION_ASSERTIONS)}/"
            f"{len(_VERIFICATION_ASSERTIONS)} passed`",
            f"- Plan: `{plan.plan_digest}`",
            "- DataHub state: verified result written back",
        )
    )
    return DataHubWritebackRequest(
        asset_urn=context.asset_urn,
        state_tag_urns=(_REMEDIATED_TAG, _VERIFIED_TAG),
        structured_properties={
            _RUN_ID_PROPERTY: (run_id,),
            _STATUS_PROPERTY: ("VERIFIED",),
            _MODE_PROPERTY: (decision.mode.value,),
            _GENERATION_PROPERTY: (result.new_generation,),
            _PLAN_DIGEST_PROPERTY: (plan.plan_digest,),
        },
        description=description,
        document_urn=document_urn,
        document_type="Decision",
        document_title=f"KeyLineage offboarding {run_id}",
        document_content=document_content,
        document_topics=("keylineage", "lineage-aware-remediation"),
    )
