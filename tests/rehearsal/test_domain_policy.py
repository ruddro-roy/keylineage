from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from rehearsal.domain import (
    AssertionSignal,
    BlockReason,
    ChangeMode,
    ChangeRequest,
    DataHubChangeContext,
    RiskLevel,
)
from rehearsal.policy import decide


def test_fixture_is_high_risk_and_requires_approval(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    decision = decide(change_request, context)
    assert decision.mode is ChangeMode.EXPAND_CONTRACT
    assert decision.risk is RiskLevel.HIGH
    assert decision.approval_required
    assert decision.score == 99


@pytest.mark.parametrize(
    ("update", "blocker"),
    [
        ({"owners": ()}, BlockReason.MISSING_OWNER),
        ({"lineage_complete": False}, BlockReason.INCOMPLETE_LINEAGE),
        ({"source_field": None}, BlockReason.SOURCE_FIELD_MISSING),
    ],
)
def test_incomplete_context_blocks(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
    update: dict[str, object],
    blocker: BlockReason,
) -> None:
    decision = decide(change_request, context.model_copy(update=update))
    assert decision.mode is ChangeMode.BLOCK
    assert blocker in decision.blockers


def test_target_collision_and_failing_assertion_block(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    target = context.schema_fields[0].model_copy(
        update={"field_path": change_request.target_column}
    )
    failing = AssertionSignal(
        urn="urn:li:assertion:failing",
        assertion_type="FIELD",
        status="FAILING",
    )
    changed = context.model_copy(
        update={
            "schema_fields": (*context.schema_fields, target),
            "assertions": (failing,),
        }
    )
    decision = decide(change_request, changed)
    assert set(decision.blockers) >= {
        BlockReason.TARGET_FIELD_COLLISION,
        BlockReason.FAILING_BASELINE,
    }


def test_unsupported_change_blocks(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    changed = change_request.model_copy(
        update={
            "kind": "DROP_COLUMN",
            "target_column": None,
        }
    )
    decision = decide(changed, context)
    assert BlockReason.UNSUPPORTED_CHANGE in decision.blockers


def test_context_digest_excludes_collection_time(
    context: DataHubChangeContext,
) -> None:
    later = context.model_copy(
        update={"collected_at": datetime.now(UTC) + timedelta(days=2)}
    )
    assert later.snapshot_digest == context.snapshot_digest


def test_request_rejects_unsafe_identifiers(change_request: ChangeRequest) -> None:
    payload = change_request.model_dump(mode="json")
    payload["source_column"] = "customer_id; DROP TABLE users"
    with pytest.raises(ValidationError):
        ChangeRequest.model_validate_json(__import__("json").dumps(payload))
