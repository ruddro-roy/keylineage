"""Deterministic change-control policy driven only by DataHub evidence."""

from __future__ import annotations

from rehearsal.domain import (
    BlockReason,
    ChangeDecision,
    ChangeKind,
    ChangeMode,
    ChangeRequest,
    DataHubChangeContext,
    RiskLevel,
)

_SENSITIVE_MARKERS = ("pii", "sensitive", "confidential", "restricted")
_CRITICAL_MARKERS = ("critical", "tier-0", "tier0")


def decide(
    request: ChangeRequest,
    context: DataHubChangeContext,
) -> ChangeDecision:
    """Return a reviewable decision without model confidence or guesswork."""

    blockers: list[BlockReason] = []
    reasons: list[str] = []
    field_names = {field.field_path for field in context.schema_fields}

    if request.kind is not ChangeKind.RENAME_COLUMN:
        blockers.append(BlockReason.UNSUPPORTED_CHANGE)
    if request.source_column not in field_names or context.source_field is None:
        blockers.append(BlockReason.SOURCE_FIELD_MISSING)
    if request.target_column in field_names:
        blockers.append(BlockReason.TARGET_FIELD_COLLISION)
    if not context.owners:
        blockers.append(BlockReason.MISSING_OWNER)
    if not context.lineage_complete:
        blockers.append(BlockReason.INCOMPLETE_LINEAGE)
    if any(assertion.is_failing for assertion in context.assertions):
        blockers.append(BlockReason.FAILING_BASELINE)

    if blockers:
        reasons.extend(_block_reason(reason) for reason in blockers)
        return ChangeDecision(
            mode=ChangeMode.BLOCK,
            risk=RiskLevel.CRITICAL,
            score=100,
            approval_required=False,
            reasons=tuple(reasons),
            blockers=tuple(dict.fromkeys(blockers)),
        )

    score = 15
    source_field = context.source_field
    assert source_field is not None
    governance = " ".join(
        (
            *context.tags,
            *context.glossary_terms,
            *source_field.tags,
            *source_field.glossary_terms,
            context.domain or "",
        )
    ).lower()

    if source_field.is_key:
        score += 35
        reasons.append("Source column is marked as a key")
    if any(marker in governance for marker in _SENSITIVE_MARKERS):
        score += 30
        reasons.append("DataHub governance marks the change as sensitive")
    if any(marker in governance for marker in _CRITICAL_MARKERS):
        score += 25
        reasons.append("DataHub domain or governance marks the asset as critical")
    if len(context.downstream) >= 2:
        score += 20
        reasons.append(
            f"Column lineage identifies {len(context.downstream)} downstream consumers"
        )
    elif context.downstream:
        score += 10
        reasons.append("Column lineage identifies one downstream consumer")
    if context.query_examples:
        score += 5
        reasons.append("Known queries reference the source column")

    score = min(score, 99)
    risk = (
        RiskLevel.HIGH
        if score >= 60
        else RiskLevel.MEDIUM
        if score >= 30
        else RiskLevel.LOW
    )
    if not reasons:
        reasons.append("Complete DataHub context shows no elevated risk signals")
    return ChangeDecision(
        mode=ChangeMode.EXPAND_CONTRACT,
        risk=risk,
        score=score,
        approval_required=risk in {RiskLevel.HIGH, RiskLevel.CRITICAL},
        reasons=tuple(reasons),
    )


def _block_reason(reason: BlockReason) -> str:
    messages = {
        BlockReason.UNSUPPORTED_CHANGE: "Only rename-column changes are supported",
        BlockReason.SOURCE_FIELD_MISSING: "Source column is absent from DataHub schema",
        BlockReason.TARGET_FIELD_COLLISION: "Target column already exists",
        BlockReason.MISSING_OWNER: "DataHub has no accountable owner",
        BlockReason.INCOMPLETE_LINEAGE: (
            "DataHub lineage or schema result is incomplete"
        ),
        BlockReason.FAILING_BASELINE: "A baseline DataHub assertion is failing",
        BlockReason.STALE_CONTEXT: "DataHub context changed after approval",
        BlockReason.APPROVAL_REQUIRED: "The accountable owner has not approved",
        BlockReason.UNAUTHORIZED_APPROVER: (
            "Approver is not an accountable DataHub owner"
        ),
        BlockReason.STALE_PACKET: "The frozen request or packet changed",
    }
    return messages[reason]
