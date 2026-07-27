"""One bounded context-plan-approve-verify-write-proof application loop."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path

from rehearsal.compiler import build_proof, compile_rename, packet_digest
from rehearsal.context import ContextProvider
from rehearsal.domain import (
    ApprovalEvidence,
    ArtifactEvidence,
    BlockReason,
    ChangeDecision,
    ChangeMode,
    ChangeRequest,
    CompilationResult,
    DataHubChangeContext,
    RiskLevel,
)
from rehearsal.policy import decide
from rehearsal.verifier import verify_packet
from rehearsal.writeback import ProofWriter

EventSink = Callable[
    [str, str, str, Mapping[str, object] | None],
    None,
]


class RehearsalService:
    def __init__(
        self,
        context_provider: ContextProvider,
        *,
        proof_writer: ProofWriter | None = None,
    ) -> None:
        self._context_provider = context_provider
        self._proof_writer = proof_writer

    def execute(
        self,
        request: ChangeRequest,
        output_directory: Path,
        *,
        approved_by: str | None = None,
        expected_context_digest: str | None = None,
        expected_packet_digest: str | None = None,
        event_sink: EventSink | None = None,
    ) -> CompilationResult:
        _emit(
            event_sink,
            "CONTEXT",
            "read_datahub_context",
            "Reading schema, ownership, governance, lineage, assertions, and queries",
        )
        context = self._context_provider.collect(
            request.asset_urn, request.source_column
        )
        _emit(
            event_sink,
            "CONTEXT",
            "freeze_context",
            "Complete DataHub context frozen",
            {
                "context_digest": context.snapshot_digest,
                "downstream_consumers": len(context.downstream),
                "query_examples": len(context.query_examples),
            },
        )
        decision = decide(request, context)
        _emit(
            event_sink,
            "PLAN",
            "evaluate_policy",
            f"Deterministic risk: {decision.risk.value} {decision.score}/100",
            {"risk": decision.risk.value, "score": decision.score},
        )
        if decision.mode is ChangeMode.BLOCK:
            return self._persist_blocked(
                request,
                context,
                decision,
                output_directory,
                event_sink=event_sink,
            )

        packet = compile_rename(request, context, decision)
        artifacts = packet.write_to(output_directory)
        frozen_packet_digest = packet_digest(request, context, decision, artifacts)
        _emit(
            event_sink,
            "PLAN",
            "compile_compatibility_packet",
            "Compiled seven additive migration review artifacts",
            {
                "artifact_count": len(artifacts),
                "packet_digest": frozen_packet_digest,
            },
        )

        if expected_context_digest is not None and (
            expected_context_digest != context.snapshot_digest
        ):
            stale = _blocked_decision(
                decision,
                BlockReason.STALE_CONTEXT,
                "DataHub context changed after the packet was frozen",
            )
            return self._persist_blocked(
                request,
                context,
                stale,
                output_directory,
                artifacts=artifacts,
                event_sink=event_sink,
            )
        if expected_packet_digest is not None and (
            expected_packet_digest != frozen_packet_digest
        ):
            stale_packet = _blocked_decision(
                decision,
                BlockReason.STALE_PACKET,
                "Request, policy result, or artifact hashes changed after planning",
            )
            return self._persist_blocked(
                request,
                context,
                stale_packet,
                output_directory,
                artifacts=artifacts,
                event_sink=event_sink,
            )

        if decision.approval_required and not approved_by:
            proof = build_proof(
                request=request,
                context=context,
                decision=decision,
                artifacts=artifacts,
                verification=None,
                approval=None,
                status="PLANNED",
                retry_count=0,
            )
            _write_proof(output_directory, proof)
            _emit(
                event_sink,
                "APPROVAL",
                "await_owner_approval",
                "Packet frozen; verification and write-back remain locked",
                {"packet_digest": frozen_packet_digest},
            )
            return CompilationResult(
                change_id=request.change_id,
                status="PLANNED",
                context_digest=context.snapshot_digest,
                packet_digest=frozen_packet_digest,
                decision=decision,
                artifacts=artifacts,
            )

        approval: ApprovalEvidence | None = None
        if approved_by is not None:
            owner_urns = {owner.urn for owner in context.owners}
            if approved_by not in owner_urns:
                unauthorized = _blocked_decision(
                    decision,
                    BlockReason.UNAUTHORIZED_APPROVER,
                    (
                        "Approver is not an accountable owner in the frozen "
                        "DataHub context"
                    ),
                )
                return self._persist_blocked(
                    request,
                    context,
                    unauthorized,
                    output_directory,
                    artifacts=artifacts,
                    event_sink=event_sink,
                )
            approval = ApprovalEvidence(
                approved_by=approved_by,
                approved_context_digest=context.snapshot_digest,
                approved_packet_digest=frozen_packet_digest,
                approved_at=datetime.now(UTC),
            )
            _emit(
                event_sink,
                "APPROVAL",
                "authorize_datahub_owner",
                "Approver matches the frozen DataHub owner set",
                {"approved_by": approved_by},
            )

        _emit(
            event_sink,
            "VERIFY",
            "refresh_datahub_context",
            "Refreshing context after approval",
        )
        fresh_context = self._context_provider.collect(
            request.asset_urn, request.source_column
        )
        if fresh_context.snapshot_digest != context.snapshot_digest:
            stale = _blocked_decision(
                decision,
                BlockReason.STALE_CONTEXT,
                "DataHub context changed after approval",
            )
            return self._persist_blocked(
                request,
                fresh_context,
                stale,
                output_directory,
                artifacts=artifacts,
                approval=approval,
                event_sink=event_sink,
            )
        _emit(
            event_sink,
            "VERIFY",
            "verify_compatibility_view",
            "Replaying query evidence, ongoing writes, and rollback",
        )
        verification = verify_packet(packet, request, context)
        _emit(
            event_sink,
            "VERIFY",
            "complete_sandbox_rehearsal",
            "Compatibility view and rollback passed",
            {
                "datahub_queries_replayed": (
                    verification.actual_datahub_queries_replayed
                ),
                "new_write_visible": verification.new_write_visible,
                "contract_executed": verification.contract_executed,
            },
        )

        operations: tuple[str, ...] = ()
        document_urn: str | None = None
        fresh_read_verified = False
        final_proof: str
        if self._proof_writer is not None:
            expected = self._proof_writer.expected_result(request)
            final_proof = build_proof(
                request=request,
                context=context,
                decision=decision,
                artifacts=artifacts,
                verification=verification,
                approval=approval,
                status="COMPLETED",
                retry_count=0,
                write_operations=expected.operations,
                document_urn=expected.document_urn,
                fresh_read_verified=expected.fresh_read_verified,
            )
            _emit(
                event_sink,
                "PROOF",
                "write_datahub_proof",
                "Saving exact proof before applying verified tag",
            )
            actual = self._proof_writer.write(request, context, final_proof)
            if actual != expected:
                raise RuntimeError("DataHub writer returned an unexpected proof result")
            operations = actual.operations
            document_urn = actual.document_urn
            fresh_read_verified = actual.fresh_read_verified
        else:
            final_proof = build_proof(
                request=request,
                context=context,
                decision=decision,
                artifacts=artifacts,
                verification=verification,
                approval=approval,
                status="COMPLETED",
                retry_count=0,
            )

        _write_proof(output_directory, final_proof)
        _emit(
            event_sink,
            "PROOF",
            "finalize_proof",
            (
                "Proof confirmed through fresh DataHub reads"
                if fresh_read_verified
                else "Fixture proof completed without catalog mutation"
            ),
            {"fresh_datahub_read": fresh_read_verified},
        )
        return CompilationResult(
            change_id=request.change_id,
            status="COMPLETED",
            context_digest=context.snapshot_digest,
            packet_digest=frozen_packet_digest,
            decision=decision,
            artifacts=artifacts,
            verification=verification,
            approval=approval,
            write_operations=operations,
            datahub_document_urn=document_urn,
            datahub_re_read_verified=fresh_read_verified,
        )

    def _persist_blocked(
        self,
        request: ChangeRequest,
        context: DataHubChangeContext,
        decision: ChangeDecision,
        output_directory: Path,
        *,
        artifacts: tuple[ArtifactEvidence, ...] = (),
        approval: ApprovalEvidence | None = None,
        event_sink: EventSink | None = None,
    ) -> CompilationResult:
        blocked_packet_digest = packet_digest(request, context, decision, artifacts)
        proof = build_proof(
            request=request,
            context=context,
            decision=decision,
            artifacts=artifacts,
            verification=None,
            approval=approval,
            status="BLOCKED",
            retry_count=0,
        )
        _write_proof(output_directory, proof)
        _emit(
            event_sink,
            "PROOF",
            "block_run",
            decision.reasons[-1],
            {"blockers": [blocker.value for blocker in decision.blockers]},
        )
        return CompilationResult(
            change_id=request.change_id,
            status="BLOCKED",
            context_digest=context.snapshot_digest,
            packet_digest=blocked_packet_digest,
            decision=decision,
            artifacts=artifacts,
            approval=approval,
        )


def load_request(path: Path) -> ChangeRequest:
    import yaml

    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    return ChangeRequest.model_validate_json(json.dumps(payload))


def _blocked_decision(
    original: ChangeDecision,
    blocker: BlockReason,
    reason: str,
) -> ChangeDecision:
    return ChangeDecision(
        mode=ChangeMode.BLOCK,
        risk=RiskLevel.CRITICAL,
        score=100,
        approval_required=original.approval_required,
        reasons=(*original.reasons, reason),
        blockers=(blocker,),
    )


def _emit(
    sink: EventSink | None,
    stage: str,
    operation: str,
    detail: str,
    data: Mapping[str, object] | None = None,
) -> None:
    if sink is None:
        return
    try:
        sink(stage, operation, detail, data)
    except Exception:
        # Observability cannot change the safety decision or execution result.
        return


def _write_proof(directory: Path, content: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    json.loads(content)
    (directory / "proof.json").write_text(content, encoding="utf-8")
