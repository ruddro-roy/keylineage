from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable

import pytest

import rehearsal.verifier as verifier_module
from rehearsal.compiler import (
    CompilationError,
    MigrationPacket,
    build_proof,
    compile_rename,
    resolve_relations,
)
from rehearsal.domain import (
    ChangeRequest,
    DataHubChangeContext,
    QuerySignal,
    SchemaField,
)
from rehearsal.policy import decide
from rehearsal.verifier import VerificationError, verify_packet


def test_compiler_produces_required_mergeable_artifacts(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    decision = decide(change_request, context)
    packet = compile_rename(change_request, context, decision)
    assert set(packet.files) == {
        "01-expand.sql",
        "02-consumer-migration.md",
        "03-contract-gate.md",
        "rollback.sql",
        "model.sql",
        "schema.yml",
        "pull-request.md",
    }
    source_relation, compatibility_relation = resolve_relations(change_request, context)
    expand = packet.files["01-expand.sql"]
    assert "CREATE OR REPLACE VIEW" in expand
    assert source_relation.sql() in expand
    assert compatibility_relation.sql() in expand
    assert "ALTER TABLE" not in expand
    assert "UPDATE " not in expand
    assert '"customer_id" AS "account_id"' in packet.files["model.sql"]
    gate = packet.files["03-contract-gate.md"]
    assert "Contract gate: BLOCKED" in gate
    assert "DROP COLUMN" not in gate
    checklist = packet.files["02-consumer-migration.md"]
    assert "impacted columns `customer_id`" in checklist
    assert "impacted columns `entity_id`" in checklist
    assert context.snapshot_digest in packet.files["pull-request.md"]
    assert len(packet.evidence()) == 7


def test_packet_executes_old_new_and_rollback(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    packet = compile_rename(change_request, context, decide(change_request, context))
    evidence = verify_packet(packet, change_request, context)
    assert evidence.passed
    assert evidence.old_consumer_passed
    assert evidence.new_consumer_passed
    assert evidence.actual_datahub_queries_replayed == 1
    assert not evidence.structural_probe_used
    assert not evidence.structural_probe_passed
    assert evidence.new_write_visible
    assert evidence.rollback_restored
    assert evidence.contract_gate_present
    assert not evidence.contract_executed


def test_packet_replays_live_datahub_literal_interval_query(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    live_query = """SELECT
  customer_id AS entity_id,
  SUM(
    CASE
      WHEN created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
      THEN order_total
      ELSE 0
    END
  ) AS order_total_30d
FROM analytics.customer_orders
GROUP BY customer_id"""
    live_context = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement=live_query),)}
    )
    packet = compile_rename(
        change_request,
        live_context,
        decide(change_request, live_context),
    )

    evidence = verify_packet(packet, change_request, live_context)

    assert evidence.passed
    assert evidence.actual_datahub_queries_replayed == 1


def test_query_replay_normalizes_added_literal_interval(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    interval_context = context.model_copy(
        update={
            "query_examples": (
                QuerySignal(
                    source="SYSTEM",
                    statement=(
                        "SELECT customer_id FROM analytics.customer_orders "
                        "WHERE created_at <= CURRENT_TIMESTAMP + INTERVAL '1 day'"
                    ),
                ),
            )
        }
    )
    packet = compile_rename(
        change_request,
        interval_context,
        decide(change_request, interval_context),
    )

    evidence = verify_packet(packet, change_request, interval_context)

    assert evidence.passed
    assert evidence.actual_datahub_queries_replayed == 1


def test_destructive_expand_is_rejected(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    good = compile_rename(change_request, context, decide(change_request, context))
    files = dict(good.files)
    files["01-expand.sql"] += "\nDROP TABLE customer_orders;\n"
    with pytest.raises(VerificationError):
        verify_packet(MigrationPacket(files), change_request, context)


def test_catalog_identifier_injection_is_rejected_before_codegen(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    malicious = SchemaField(
        field_path="pg_sleep(60) AS injected",
        native_type="text",
        nullable=True,
    )
    poisoned = context.model_copy(
        update={"schema_fields": (*context.schema_fields, malicious)}
    )

    with pytest.raises(CompilationError, match="unsafe schema field identifier"):
        compile_rename(change_request, poisoned, decide(change_request, poisoned))


def test_repository_model_must_match_datahub_dataset_leaf(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    mismatched = change_request.model_copy(update={"repository_model": "other_orders"})

    with pytest.raises(CompilationError, match="repository_model"):
        compile_rename(mismatched, context, decide(mismatched, context))


def test_no_query_evidence_uses_named_structural_probe_without_consumer_claims(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    no_queries = context.model_copy(update={"query_examples": ()})
    packet = compile_rename(
        change_request, no_queries, decide(change_request, no_queries)
    )

    evidence = verify_packet(packet, change_request, no_queries)

    assert evidence.passed
    assert evidence.actual_datahub_queries_replayed == 0
    assert evidence.structural_probe_used
    assert evidence.structural_probe_passed
    assert not evidence.old_consumer_passed
    assert not evidence.new_consumer_passed


def test_non_read_only_datahub_query_is_rejected(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    poisoned = context.model_copy(
        update={
            "query_examples": (
                QuerySignal(
                    source="SYSTEM",
                    statement="DELETE FROM analytics.customer_orders",
                ),
            )
        }
    )
    packet = compile_rename(change_request, poisoned, decide(change_request, poisoned))

    with pytest.raises(VerificationError, match="read-only"):
        verify_packet(packet, change_request, poisoned)


def test_rollback_cannot_target_the_governed_source(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    good = compile_rename(change_request, context, decide(change_request, context))
    files = dict(good.files)
    files["rollback.sql"] = (
        f"-- Rehearsal context: {context.snapshot_digest}\n"
        'DROP VIEW IF EXISTS "analytics"."customer_orders";\n'
    )

    with pytest.raises(VerificationError, match="unexpected relation"):
        verify_packet(MigrationPacket(files), change_request, context)


def test_packet_requires_exact_review_artifacts(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    good = compile_rename(change_request, context, decide(change_request, context))
    files = dict(good.files)
    files.pop("03-contract-gate.md")

    with pytest.raises(VerificationError, match="exactly seven"):
        verify_packet(MigrationPacket(files), change_request, context)


def test_expand_must_use_replaceable_view_semantics(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    good = compile_rename(change_request, context, decide(change_request, context))
    files = dict(good.files)
    files["01-expand.sql"] = files["01-expand.sql"].replace(
        "CREATE OR REPLACE VIEW", "CREATE VIEW"
    )

    with pytest.raises(VerificationError, match="safely replaceable"):
        verify_packet(MigrationPacket(files), change_request, context)


def test_contract_gate_cannot_omit_writer_prerequisite(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    good = compile_rename(change_request, context, decide(change_request, context))
    files = dict(good.files)
    files["03-contract-gate.md"] = files["03-contract-gate.md"].replace(
        "every writer", "application code"
    )

    with pytest.raises(VerificationError, match="required prerequisite"):
        verify_packet(MigrationPacket(files), change_request, context)


@pytest.mark.parametrize(
    ("statement", "message"),
    [
        (
            "SELECT customer_id FROM analytics.other_orders",
            "does not reference the governed source",
        ),
        (
            "SELECT order_total FROM analytics.customer_orders",
            "does not reference the source column",
        ),
    ],
)
def test_query_evidence_must_bind_source_relation_and_column(
    statement: str,
    message: str,
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    unrelated = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement=statement),)}
    )
    packet = compile_rename(
        change_request, unrelated, decide(change_request, unrelated)
    )

    with pytest.raises(VerificationError, match=message):
        verify_packet(packet, change_request, unrelated)


def test_query_evidence_cannot_join_an_auxiliary_relation(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    statement = (
        "SELECT orders.customer_id "
        "FROM analytics.customer_orders AS orders "
        "JOIN analytics.customer_lookup AS lookup ON 1 = 1"
    )
    poisoned = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement=statement),)}
    )
    packet = compile_rename(change_request, poisoned, decide(change_request, poisoned))

    with pytest.raises(VerificationError, match="auxiliary relation"):
        verify_packet(packet, change_request, poisoned)


def test_query_replay_rejects_more_than_ten_queries(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    statement = "SELECT customer_id FROM analytics.customer_orders"
    signals = tuple(
        QuerySignal(source=f"SYSTEM-{index}", statement=statement)
        for index in range(11)
    )
    oversized = context.model_copy(update={"query_examples": signals})
    packet = compile_rename(
        change_request, oversized, decide(change_request, oversized)
    )

    with pytest.raises(VerificationError, match="limited to 10 queries"):
        verify_packet(packet, change_request, oversized)


def test_query_replay_rejects_statement_larger_than_64_kib(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    statement = "SELECT customer_id FROM analytics.customer_orders -- " + "x" * (
        64 * 1024
    )
    oversized = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement=statement),)}
    )
    packet = compile_rename(
        change_request, oversized, decide(change_request, oversized)
    )

    with pytest.raises(VerificationError, match="64 KiB statement limit"):
        verify_packet(packet, change_request, oversized)


def test_query_replay_rejects_more_than_one_thousand_result_rows(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    values = ", ".join("(1)" for _ in range(32))
    statement = (
        "SELECT customer_id FROM analytics.customer_orders "
        f"CROSS JOIN (VALUES {values}) AS batch_a "
        f"CROSS JOIN (VALUES {values}) AS batch_b"
    )
    oversized = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement=statement),)}
    )
    packet = compile_rename(
        change_request, oversized, decide(change_request, oversized)
    )

    with pytest.raises(VerificationError, match="1,000-row limit"):
        verify_packet(packet, change_request, oversized)


def test_query_replay_rejects_oversized_text_result_cell(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    statement = "SELECT printf('%70000s', customer_id) FROM analytics.customer_orders"
    oversized = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement=statement),)}
    )
    packet = compile_rename(
        change_request, oversized, decide(change_request, oversized)
    )

    with pytest.raises(VerificationError, match="64 KiB text/blob cell limit"):
        verify_packet(packet, change_request, oversized)


def test_query_replay_allows_bounded_null_result_cells(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    statement = (
        "SELECT NULL AS optional_value, customer_id FROM analytics.customer_orders"
    )
    nullable = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement=statement),)}
    )
    packet = compile_rename(change_request, nullable, decide(change_request, nullable))

    evidence = verify_packet(packet, change_request, nullable)

    assert evidence.passed
    assert evidence.actual_datahub_queries_replayed == 1


def test_dataset_urn_identifier_injection_is_rejected(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    injected_urn = (
        "urn:li:dataset:(urn:li:dataPlatform:postgres,"
        "analytics.customer_orders;DROP_TABLE,PROD)"
    )
    injected_request = change_request.model_copy(update={"asset_urn": injected_urn})
    injected_context = context.model_copy(update={"asset_urn": injected_urn})

    with pytest.raises(CompilationError, match="unsafe dataset relation identifier"):
        compile_rename(
            injected_request,
            injected_context,
            decide(injected_request, injected_context),
        )


def test_non_postgres_dialect_is_rejected(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    unsupported = change_request.model_copy(update={"sql_dialect": "snowflake"})

    with pytest.raises(CompilationError, match="supports postgres only"):
        compile_rename(unsupported, context, decide(unsupported, context))


def test_proof_is_valid_and_contains_hashes(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    decision = decide(change_request, context)
    packet = compile_rename(change_request, context, decision)
    verification = verify_packet(packet, change_request, context)
    proof = build_proof(
        request=change_request,
        context=context,
        decision=decision,
        artifacts=packet.evidence(),
        verification=verification,
        approval=None,
        status="COMPLETED",
        retry_count=0,
    )
    payload = json.loads(proof)
    assert payload["context_digest"] == context.snapshot_digest
    assert len(payload["artifacts"]) == 7
    assert payload["verification"]["rollback_restored"] is True
    assert payload["verification"]["source_row_count_after_rollback"] == 2


def test_replay_budget_enforces_wall_clock_and_vm_step_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(verifier_module.time, "monotonic", lambda: 10.0)

    expired = verifier_module._ReplayBudget(deadline=10.0)
    with pytest.raises(VerificationError, match="2-second aggregate deadline"):
        expired.require_time()

    step_limited = verifier_module._ReplayBudget(
        deadline=11.0,
        vm_steps=(
            verifier_module._MAX_QUERY_VM_STEPS
            - verifier_module._QUERY_PROGRESS_INTERVAL
        ),
    )
    assert step_limited.progress() == 1
    assert step_limited.failure is not None
    assert "500,000-step" in step_limited.failure

    time_limited = verifier_module._ReplayBudget(deadline=9.0)
    assert time_limited.progress() == 1
    assert time_limited.failure is not None
    assert "2-second aggregate deadline" in time_limited.failure


@pytest.mark.parametrize(
    "cell",
    [
        memoryview(b"x" * (64 * 1024 + 1)),
        bytearray(64 * 1024 + 1),
    ],
)
def test_query_replay_rejects_oversized_binary_result_cells(cell: object) -> None:
    with pytest.raises(VerificationError, match="64 KiB text/blob cell limit"):
        verifier_module._require_bounded_cells([(cell,)])


class _RecordingConnection:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self.progress_handlers: list[Callable[[], int] | None] = []

    def set_progress_handler(
        self,
        callback: Callable[[], int] | None,
        steps: int,
    ) -> None:
        self.progress_handlers.append(callback)
        self.connection.set_progress_handler(callback, steps)

    def getlimit(self, category: int) -> int:
        return self.connection.getlimit(category)

    def setlimit(self, category: int, limit: int) -> int:
        return self.connection.setlimit(category, limit)

    def execute(
        self,
        statement: str,
        parameters: tuple[object, ...] = (),
    ) -> sqlite3.Cursor:
        return self.connection.execute(statement, parameters)


def test_query_replay_restores_progress_handler_and_sqlite_limits_on_parse_error(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    source_relation, compatibility_relation = resolve_relations(change_request, context)
    invalid_query_context = context.model_copy(
        update={"query_examples": (QuerySignal(source="SYSTEM", statement="SELECT ("),)}
    )
    connection = sqlite3.connect(":memory:")
    recording = _RecordingConnection(connection)
    categories = [
        category
        for name in (
            "SQLITE_LIMIT_SQL_LENGTH",
            "SQLITE_LIMIT_LENGTH",
            "SQLITE_LIMIT_VDBE_OP",
        )
        if isinstance((category := getattr(sqlite3, name, None)), int)
    ]
    original_limits = {
        category: connection.getlimit(category) for category in categories
    }

    try:
        with pytest.raises(VerificationError, match="DataHub query did not parse"):
            verifier_module._replay_datahub_queries(
                recording,  # type: ignore[arg-type]
                invalid_query_context,
                change_request,
                source_relation,
                compatibility_relation,
            )
        assert callable(recording.progress_handlers[0])
        assert recording.progress_handlers[-1] is None
        assert {
            category: connection.getlimit(category) for category in categories
        } == original_limits
    finally:
        connection.close()


class _LimitInstallFailure:
    def __init__(self) -> None:
        self.set_calls: list[tuple[int, int]] = []

    def getlimit(self, category: int) -> int:
        return 1_000_000 + category

    def setlimit(self, category: int, limit: int) -> int:
        self.set_calls.append((category, limit))
        if len(self.set_calls) == 2:
            raise sqlite3.OperationalError("limit install failed")
        return limit


def test_sqlite_limit_install_failure_restores_limits_already_changed() -> None:
    connection = _LimitInstallFailure()

    with pytest.raises(VerificationError, match="could not install bounded"):
        verifier_module._install_sqlite_replay_limits(  # type: ignore[arg-type]
            connection
        )

    first_category = connection.set_calls[0][0]
    assert connection.set_calls[-1] == (
        first_category,
        1_000_000 + first_category,
    )


class _ClosableCursor:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _InterruptedSecondQuery:
    def __init__(self) -> None:
        self.first_cursor = _ClosableCursor()
        self.calls = 0

    def execute(self, statement: str) -> _ClosableCursor:
        self.calls += 1
        if self.calls == 2:
            raise sqlite3.DatabaseError("interrupted")
        return self.first_cursor


def test_query_replay_closes_first_cursor_when_second_query_is_interrupted() -> None:
    connection = _InterruptedSecondQuery()
    budget = verifier_module._ReplayBudget(deadline=float("inf"))

    with pytest.raises(VerificationError, match="aggregate execution budget"):
        verifier_module._compare_bounded_query_results(  # type: ignore[arg-type]
            connection,
            "SELECT 1",
            "SELECT 1",
            budget,
        )

    assert connection.first_cursor.closed
