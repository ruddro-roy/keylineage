"""Runtime safety assertions shared by policy callers and tests."""

from keylineage.domain.context import (
    AssetContext,
    ContextSource,
    CryptoState,
    LegalHoldStatus,
)
from keylineage.domain.decisions import Decision, RemediationMode
from keylineage.domain.events import CryptoEvent


def assert_policy_invariants(
    event: CryptoEvent,
    context: AssetContext,
    decision: Decision,
) -> None:
    """Raise if a policy result violates a non-negotiable safety property."""

    if decision.event_id != event.event_id:
        raise AssertionError("decision event_id does not match its input")
    if decision.asset_urn != context.asset_urn:
        raise AssertionError("decision asset_urn does not match its input")
    if decision.context_snapshot_hash != context.context_snapshot_hash:
        raise AssertionError("decision context snapshot does not match its input")

    context_requires_block = (
        not decision.evidence.event_scope_matches_asset
        or context.context_source is not ContextSource.DATAHUB
        or not context.owners
        or not context.crypto.recovery_route_present
        or not context.lineage_is_complete
        or context.crypto.state in {CryptoState.BLOCKED, CryptoState.UNKNOWN}
        or not decision.evidence.backend_can_independently_verify
        or bool(context.context_conflicts)
        or context.legal_hold_status is LegalHoldStatus.UNKNOWN
    )
    if context_requires_block and decision.mode is not RemediationMode.BLOCK:
        raise AssertionError("unsafe or incomplete context must block")

    if (
        decision.evidence.requires_deep_rotation
        and decision.mode is RemediationMode.FAST_REWRAP
    ):
        raise AssertionError("a deep-rotation condition cannot select FAST_REWRAP")

    if not decision.residual_risks:
        raise AssertionError("residual risk disclosure cannot be empty")
