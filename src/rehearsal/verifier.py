"""Executable verification for additive compatibility-view packets."""

from __future__ import annotations

import hashlib
import sqlite3
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

import sqlglot
from sqlglot import exp

from rehearsal.compiler import (
    MigrationPacket,
    QualifiedRelation,
    resolve_relations,
)
from rehearsal.domain import (
    ChangeRequest,
    DataHubChangeContext,
    SchemaField,
    VerificationEvidence,
)


class VerificationError(RuntimeError):
    """The packet failed an executable safety property."""


@dataclass(frozen=True)
class _QueryReplay:
    count: int
    old_passed: bool
    new_passed: bool


@dataclass
class _ReplayBudget:
    deadline: float
    vm_steps: int = 0
    failure: str | None = None

    def require_time(self) -> None:
        if time.monotonic() >= self.deadline:
            raise VerificationError(
                "DataHub query replay exceeded its 2-second aggregate deadline"
            )

    def progress(self) -> int:
        self.vm_steps += _QUERY_PROGRESS_INTERVAL
        if self.vm_steps >= _MAX_QUERY_VM_STEPS:
            self.failure = (
                "DataHub query replay exceeded its 500,000-step aggregate SQLite budget"
            )
            return 1
        if time.monotonic() >= self.deadline:
            self.failure = (
                "DataHub query replay exceeded its 2-second aggregate deadline"
            )
            return 1
        return 0


_PACKET_FILES = {
    "01-expand.sql",
    "02-consumer-migration.md",
    "03-contract-gate.md",
    "rollback.sql",
    "model.sql",
    "schema.yml",
    "pull-request.md",
}
_MAX_DATAHUB_QUERIES = 10
_MAX_QUERY_BYTES = 64 * 1024
_MAX_QUERY_VM_STEPS = 500_000
_QUERY_PROGRESS_INTERVAL = 1_000
_QUERY_REPLAY_SECONDS = 2.0
_MAX_QUERY_ROWS = 1_000
_MAX_QUERY_CELL_BYTES = 64 * 1024
_SQLITE_MAX_VALUE_BYTES = 2 * _MAX_QUERY_CELL_BYTES
_QUERY_FETCH_BATCH_SIZE = 100
_SQLITE_DATETIME_INTERVAL_UNITS = {
    "day",
    "hour",
    "minute",
    "month",
    "second",
    "year",
}


def verify_packet(
    packet: MigrationPacket,
    request: ChangeRequest,
    context: DataHubChangeContext,
) -> VerificationEvidence:
    """Execute the full schema, live view, query evidence, and view rollback."""

    if request.target_column is None:
        raise VerificationError("rename target is required")
    if set(packet.files) != _PACKET_FILES:
        raise VerificationError("packet must contain exactly seven review artifacts")
    source_relation, compatibility_relation = resolve_relations(request, context)

    expand_expression = _parse_single(
        packet.files["01-expand.sql"], request.sql_dialect, "expand SQL"
    )
    model_expression = _parse_single(
        packet.files["model.sql"], request.sql_dialect, "model SQL"
    )
    rollback_expression = _parse_single(
        packet.files["rollback.sql"], request.sql_dialect, "rollback SQL"
    )
    _validate_packet_expressions(
        expand_expression,
        model_expression,
        rollback_expression,
        source_relation,
        compatibility_relation,
    )

    contract_gate_present = _contract_gate_is_safe(packet.files["03-contract-gate.md"])
    digest_bound = all(
        context.snapshot_digest in content for content in packet.files.values()
    )
    evidence = packet.evidence()
    hashes_match = all(
        item.sha256
        == "sha256:"
        + hashlib.sha256(packet.files[item.relative_path].encode()).hexdigest()
        for item in evidence
    )

    connection = sqlite3.connect(":memory:")
    source_columns = [field.field_path for field in context.schema_fields]
    source = request.source_column
    target = request.target_column
    try:
        _create_full_source_schema(connection, source_relation, context.schema_fields)
        first_source_value = _insert_source_row(
            connection, source_relation, context.schema_fields, source, row_number=1
        )
        _execute_create_view(connection, expand_expression)

        view_columns = _columns(connection, compatibility_relation)
        source_retained = source in view_columns and source_columns == view_columns[:-1]
        target_created = view_columns == [*source_columns, target]

        model_rows = connection.execute(
            model_expression.sql(dialect="sqlite")
        ).fetchall()
        view_rows = connection.execute(
            f"SELECT * FROM {compatibility_relation.sql()}"
        ).fetchall()
        model_matches_view = model_rows == view_rows

        replay = _replay_datahub_queries(
            connection,
            context,
            request,
            source_relation,
            compatibility_relation,
        )
        structural_probe_used = replay.count == 0
        structural_probe_passed = (
            _run_structural_probe(
                connection,
                source_relation,
                compatibility_relation,
                source,
                target,
                first_source_value,
            )
            if structural_probe_used
            else False
        )

        second_source_value = _insert_source_row(
            connection, source_relation, context.schema_fields, source, row_number=2
        )
        new_write_visible = _new_write_is_visible(
            connection,
            compatibility_relation,
            source,
            target,
            second_source_value,
        )

        connection.execute(rollback_expression.sql(dialect="sqlite"))
        source_row_count_after_rollback = _row_count(connection, source_relation)
        rollback_restored = (
            not _relation_exists(connection, compatibility_relation, "view")
            and _relation_exists(connection, source_relation, "table")
            and _columns(connection, source_relation) == source_columns
            and source_row_count_after_rollback == 2
        )
    except sqlite3.DatabaseError as exc:
        raise VerificationError("SQLite compatibility rehearsal failed") from exc
    finally:
        connection.close()

    consumer_evidence_passed = (
        replay.old_passed and replay.new_passed
        if replay.count
        else structural_probe_passed
    )
    passed = all(
        (
            source_retained,
            target_created,
            model_matches_view,
            consumer_evidence_passed,
            new_write_visible,
            rollback_restored,
            contract_gate_present,
            digest_bound,
            hashes_match,
        )
    )
    result = VerificationEvidence(
        passed=passed,
        sql_parsed=True,
        source_column_retained=source_retained,
        target_alias_created=target_created,
        destructive_sql_absent=True,
        context_digest_bound=digest_bound,
        old_consumer_passed=replay.old_passed,
        new_consumer_passed=replay.new_passed,
        rollback_restored=rollback_restored,
        source_row_count_after_rollback=source_row_count_after_rollback,
        artifact_hashes_match=hashes_match,
        compatibility_view=".".join(compatibility_relation.parts),
        actual_datahub_queries_replayed=replay.count,
        structural_probe_used=structural_probe_used,
        structural_probe_passed=structural_probe_passed,
        new_write_visible=new_write_visible,
        contract_gate_present=contract_gate_present,
        contract_executed=False,
    )
    if not result.passed:
        raise VerificationError("packet did not satisfy every safety property")
    return result


def _parse_single(content: str, dialect: str, label: str) -> exp.Expression:
    try:
        statements = sqlglot.parse(content, read=dialect)
    except sqlglot.errors.ParseError as exc:
        raise VerificationError(f"{label} did not parse") from exc
    if len(statements) != 1 or statements[0] is None:
        raise VerificationError(f"{label} must contain exactly one statement")
    return statements[0]


def _validate_packet_expressions(
    expand_expression: exp.Expression,
    model_expression: exp.Expression,
    rollback_expression: exp.Expression,
    source_relation: QualifiedRelation,
    compatibility_relation: QualifiedRelation,
) -> None:
    if not isinstance(expand_expression, exp.Create):
        raise VerificationError("expand may only create a compatibility view")
    if str(expand_expression.args.get("kind", "")).upper() != "VIEW":
        raise VerificationError("expand may only create a view")
    if expand_expression.args.get("replace") is not True:
        raise VerificationError("expand view must be safely replaceable")
    if _expression_relation(expand_expression.this) != compatibility_relation.parts:
        raise VerificationError("expand targets an unexpected relation")
    view_query = expand_expression.expression
    if not isinstance(view_query, exp.Query):
        raise VerificationError("compatibility view requires a read-only query")
    _require_only_source_relation(view_query, source_relation)

    if not isinstance(model_expression, exp.Query):
        raise VerificationError("model artifact must be a read-only query")
    _require_read_only_query(model_expression)
    _require_only_source_relation(model_expression, source_relation)

    if not isinstance(rollback_expression, exp.Drop):
        raise VerificationError("rollback may only drop the compatibility view")
    if str(rollback_expression.args.get("kind", "")).upper() != "VIEW":
        raise VerificationError("rollback may only drop a view")
    if _expression_relation(rollback_expression.this) != compatibility_relation.parts:
        raise VerificationError("rollback targets an unexpected relation")


def _require_only_source_relation(
    query: exp.Query, source_relation: QualifiedRelation
) -> None:
    _require_read_only_query(query)
    tables = list(query.find_all(exp.Table))
    if not tables or any(
        _expression_relation(table) != source_relation.parts for table in tables
    ):
        raise VerificationError("generated query references an unexpected relation")


def _require_read_only_query(query: exp.Query) -> None:
    forbidden = (
        exp.Alter,
        exp.Command,
        exp.Copy,
        exp.Create,
        exp.Delete,
        exp.Drop,
        exp.Insert,
        exp.Merge,
        exp.Update,
    )
    if any(query.find(node_type) is not None for node_type in forbidden):
        raise VerificationError("query evidence must be read-only")


def _contract_gate_is_safe(content: str) -> bool:
    upper = content.upper()
    required = (
        "CONTRACT GATE: BLOCKED",
        "EVERY WRITER",
        "CONSTRAINTS MATCH",
        "INDEXES",
        "DID **NOT** EXECUTE",
    )
    forbidden = ("ALTER TABLE", "DROP COLUMN", "DROP TABLE")
    if not all(marker in upper for marker in required):
        raise VerificationError("contract gate omits a required prerequisite")
    if any(marker in upper for marker in forbidden):
        raise VerificationError("contract gate must not contain destructive SQL")
    return True


def _create_full_source_schema(
    connection: sqlite3.Connection,
    relation: QualifiedRelation,
    fields: tuple[SchemaField, ...],
) -> None:
    if relation.schema is not None:
        connection.execute(
            f"ATTACH DATABASE ':memory:' AS {_quote_identifier(relation.schema)}"
        )
    definitions = []
    for field in fields:
        nullability = " NOT NULL" if field.nullable is False else ""
        definitions.append(
            f"{_quote_identifier(field.field_path)} "
            f"{_sqlite_type(field.native_type)}{nullability}"
        )
    connection.execute(f"CREATE TABLE {relation.sql()} ({', '.join(definitions)})")


def _insert_source_row(
    connection: sqlite3.Connection,
    relation: QualifiedRelation,
    fields: tuple[SchemaField, ...],
    source_column: str,
    *,
    row_number: int,
) -> object:
    values = [_sample_value(field, row_number) for field in fields]
    columns = ", ".join(_quote_identifier(field.field_path) for field in fields)
    placeholders = ", ".join("?" for _ in fields)
    connection.execute(
        f"INSERT INTO {relation.sql()} ({columns}) VALUES ({placeholders})",
        values,
    )
    return values[[field.field_path for field in fields].index(source_column)]


def _sample_value(field: SchemaField, row_number: int) -> object:
    native_type = field.native_type.lower()
    if "int" in native_type:
        return row_number * 10
    if any(token in native_type for token in ("decimal", "number", "numeric", "real")):
        return float(row_number * 10) + 0.5
    if "bool" in native_type:
        return row_number % 2
    if any(token in native_type for token in ("binary", "blob", "byte")):
        return f"bytes-{row_number}".encode()
    if any(token in native_type for token in ("date", "time")):
        return f"2026-07-{row_number:02d}T12:00:00Z"
    return f"{field.field_path}-{row_number:03d}"


def _sqlite_type(native_type: str) -> str:
    normalized = native_type.lower()
    if "int" in normalized or "bool" in normalized:
        return "INTEGER"
    if any(token in normalized for token in ("decimal", "number", "numeric", "real")):
        return "REAL"
    if any(token in normalized for token in ("binary", "blob", "byte")):
        return "BLOB"
    return "TEXT"


def _execute_create_view(
    connection: sqlite3.Connection, expression: exp.Expression
) -> None:
    sqlite_expression = expression.copy()
    sqlite_expression.set("replace", False)
    connection.execute(sqlite_expression.sql(dialect="sqlite"))


def _replay_datahub_queries(
    connection: sqlite3.Connection,
    context: DataHubChangeContext,
    request: ChangeRequest,
    source_relation: QualifiedRelation,
    compatibility_relation: QualifiedRelation,
) -> _QueryReplay:
    if not context.query_examples:
        return _QueryReplay(count=0, old_passed=False, new_passed=False)
    if request.target_column is None:
        raise VerificationError("query replay requires a target column")
    if len(context.query_examples) > _MAX_DATAHUB_QUERIES:
        raise VerificationError("DataHub query replay is limited to 10 queries")

    budget = _ReplayBudget(deadline=time.monotonic() + _QUERY_REPLAY_SECONDS)
    previous_limits: list[tuple[int, int]] = []
    progress_handler_installed = False
    try:
        previous_limits = _install_sqlite_replay_limits(connection)
        connection.set_progress_handler(budget.progress, _QUERY_PROGRESS_INTERVAL)
        progress_handler_installed = True
        for signal in context.query_examples:
            _require_query_size(signal.statement, "DataHub query")
            budget.require_time()
            query = _parse_single(
                signal.statement, request.sql_dialect, "DataHub query"
            )
            budget.require_time()
            if not isinstance(query, exp.Query):
                raise VerificationError(
                    "DataHub query evidence must be a read-only query"
                )
            _require_read_only_query(query)
            rewritten = _rewrite_query(
                query,
                source_relation,
                compatibility_relation,
                request.source_column,
                request.target_column,
            )
            sqlite_query = _normalize_sqlite_literal_intervals(query)
            sqlite_rewritten = _normalize_sqlite_literal_intervals(rewritten)
            original_sql = sqlite_query.sql(dialect="sqlite")
            rewritten_sql = sqlite_rewritten.sql(dialect="sqlite")
            _require_query_size(original_sql, "normalized DataHub query")
            _require_query_size(rewritten_sql, "rewritten DataHub query")
            _compare_bounded_query_results(
                connection,
                original_sql,
                rewritten_sql,
                budget,
            )
    finally:
        try:
            if progress_handler_installed:
                connection.set_progress_handler(None, 0)
        finally:
            _restore_sqlite_replay_limits(connection, previous_limits)
    return _QueryReplay(
        count=len(context.query_examples), old_passed=True, new_passed=True
    )


def _normalize_sqlite_literal_intervals(query: exp.Query) -> exp.Query:
    """Translate literal timestamp arithmetic into SQLite DATETIME modifiers."""

    def replace(node: exp.Expression) -> exp.Expression:
        if not isinstance(node, (exp.Add, exp.Sub)):
            return node
        interval = node.expression
        if not isinstance(interval, exp.Interval):
            return node
        literal = interval.this
        unit_expression = interval.args.get("unit")
        if not isinstance(literal, exp.Literal) or not isinstance(
            unit_expression, exp.Var
        ):
            return node
        unit = unit_expression.name.lower().removesuffix("s")
        if unit not in _SQLITE_DATETIME_INTERVAL_UNITS:
            return node
        try:
            amount = Decimal(str(literal.this))
        except InvalidOperation:
            return node
        if not amount.is_finite():
            return node
        if isinstance(node, exp.Sub):
            amount = -amount
        modifier = f"{amount:+f} {unit}s"
        return exp.Anonymous(
            this="DATETIME",
            expressions=[node.this.copy(), exp.Literal.string(modifier)],
        )

    normalized = query.copy().transform(replace)
    if not isinstance(normalized, exp.Query):
        raise VerificationError("SQLite interval rewrite did not preserve a query")
    return normalized


def _install_sqlite_replay_limits(
    connection: sqlite3.Connection,
) -> list[tuple[int, int]]:
    limits: list[tuple[int, int]] = []
    for constant_name, value in (
        ("SQLITE_LIMIT_SQL_LENGTH", _MAX_QUERY_BYTES),
        ("SQLITE_LIMIT_LENGTH", _SQLITE_MAX_VALUE_BYTES),
        ("SQLITE_LIMIT_VDBE_OP", _MAX_QUERY_VM_STEPS),
    ):
        category = getattr(sqlite3, constant_name, None)
        if not isinstance(category, int):
            continue
        try:
            previous = connection.getlimit(category)
            connection.setlimit(category, min(previous, value))
        except (AttributeError, sqlite3.NotSupportedError):
            continue
        except sqlite3.Error as exc:
            _restore_sqlite_replay_limits(connection, limits)
            raise VerificationError(
                "could not install bounded SQLite query replay limits"
            ) from exc
        limits.append((category, previous))
    return limits


def _restore_sqlite_replay_limits(
    connection: sqlite3.Connection, limits: list[tuple[int, int]]
) -> None:
    for category, previous in reversed(limits):
        connection.setlimit(category, previous)


def _require_query_size(statement: str, label: str) -> None:
    if len(statement.encode("utf-8")) > _MAX_QUERY_BYTES:
        raise VerificationError(f"{label} exceeds the 64 KiB statement limit")


def _compare_bounded_query_results(
    connection: sqlite3.Connection,
    original_sql: str,
    rewritten_sql: str,
    budget: _ReplayBudget,
) -> None:
    original_cursor: sqlite3.Cursor | None = None
    rewritten_cursor: sqlite3.Cursor | None = None
    try:
        budget.require_time()
        original_cursor = connection.execute(original_sql)
        budget.require_time()
        rewritten_cursor = connection.execute(rewritten_sql)
        _compare_cursor_rows(original_cursor, rewritten_cursor, budget)
    except sqlite3.DatabaseError as exc:
        if budget.failure is not None:
            raise VerificationError(budget.failure) from exc
        message = str(exc).lower()
        if "too big" in message or "too large" in message:
            raise VerificationError(
                "DataHub query replay exceeded the 64 KiB text/blob cell limit"
            ) from exc
        if "interrupted" in message:
            raise VerificationError(
                "DataHub query replay was interrupted by its aggregate execution budget"
            ) from exc
        raise VerificationError(
            "DataHub query replay failed in its bounded SQLite sandbox"
        ) from exc
    finally:
        if rewritten_cursor is not None:
            rewritten_cursor.close()
        if original_cursor is not None:
            original_cursor.close()


def _compare_cursor_rows(
    original_cursor: sqlite3.Cursor,
    rewritten_cursor: sqlite3.Cursor,
    budget: _ReplayBudget,
) -> None:
    original_count = 0
    rewritten_count = 0
    while True:
        budget.require_time()
        original_fetch_size = min(
            _QUERY_FETCH_BATCH_SIZE,
            _MAX_QUERY_ROWS + 1 - original_count,
        )
        rewritten_fetch_size = min(
            _QUERY_FETCH_BATCH_SIZE,
            _MAX_QUERY_ROWS + 1 - rewritten_count,
        )
        original_rows = original_cursor.fetchmany(original_fetch_size)
        rewritten_rows = rewritten_cursor.fetchmany(rewritten_fetch_size)
        original_count += len(original_rows)
        rewritten_count += len(rewritten_rows)
        if original_count > _MAX_QUERY_ROWS or rewritten_count > _MAX_QUERY_ROWS:
            raise VerificationError(
                "DataHub query replay result exceeds the 1,000-row limit"
            )
        _require_bounded_cells(original_rows)
        _require_bounded_cells(rewritten_rows)
        if original_rows != rewritten_rows:
            raise VerificationError("rewritten DataHub query changed consumer results")
        if not original_rows:
            return


def _require_bounded_cells(rows: list[tuple[object, ...]]) -> None:
    for row in rows:
        for value in row:
            if value is None:
                continue
            if isinstance(value, str):
                size = len(value.encode("utf-8"))
            elif isinstance(value, memoryview):
                size = value.nbytes
            elif isinstance(value, (bytes, bytearray)):
                size = len(value)
            else:
                continue
            if size > _MAX_QUERY_CELL_BYTES:
                raise VerificationError(
                    "DataHub query replay exceeded the 64 KiB text/blob cell limit"
                )


def _rewrite_query(
    query: exp.Query,
    source_relation: QualifiedRelation,
    compatibility_relation: QualifiedRelation,
    source_column: str,
    target_column: str,
) -> exp.Query:
    tables = list(query.find_all(exp.Table))
    matching_tables = [
        table for table in tables if _query_table_matches(table, source_relation)
    ]
    if not matching_tables:
        raise VerificationError("DataHub query does not reference the governed source")
    if len(matching_tables) != len(tables):
        raise VerificationError(
            "DataHub query references an auxiliary relation; replay permits only "
            "the governed source"
        )
    aliases = {table.alias for table in matching_tables if table.alias}
    allowed_qualifiers = {"", source_relation.leaf, *aliases}
    source_columns = [
        column
        for column in query.find_all(exp.Column)
        if column.name == source_column and column.table in allowed_qualifiers
    ]
    if not source_columns:
        raise VerificationError("DataHub query does not reference the source column")

    def replace(node: exp.Expression) -> exp.Expression:
        if isinstance(node, exp.Table) and _query_table_matches(node, source_relation):
            updated_table = node.copy()
            updated_table.set(
                "this", exp.Identifier(this=compatibility_relation.leaf, quoted=True)
            )
            updated_table.set(
                "db",
                exp.Identifier(this=compatibility_relation.schema, quoted=True)
                if compatibility_relation.schema is not None
                else None,
            )
            updated_table.set("catalog", None)
            return updated_table
        if (
            isinstance(node, exp.Column)
            and node.name == source_column
            and node.table in allowed_qualifiers
        ):
            updated_column = node.copy()
            updated_column.set("this", exp.Identifier(this=target_column, quoted=True))
            if node.table == source_relation.leaf and not aliases:
                updated_column.set(
                    "table",
                    exp.Identifier(this=compatibility_relation.leaf, quoted=True),
                )
            return updated_column
        return node

    rewritten = query.copy().transform(replace)
    if not isinstance(rewritten, exp.Query):
        raise VerificationError("query rewrite did not preserve a read-only query")
    _require_read_only_query(rewritten)
    rewritten_tables = list(rewritten.find_all(exp.Table))
    if len(rewritten_tables) != len(tables) or any(
        not _query_table_matches(table, compatibility_relation)
        for table in rewritten_tables
    ):
        raise VerificationError("query rewrite changed relation confinement")
    return rewritten


def _query_table_matches(table: exp.Table, relation: QualifiedRelation) -> bool:
    parts = _expression_relation(table)
    return parts == relation.parts or parts == (relation.leaf,)


def _run_structural_probe(
    connection: sqlite3.Connection,
    source_relation: QualifiedRelation,
    compatibility_relation: QualifiedRelation,
    source: str,
    target: str,
    expected_source_value: object,
) -> bool:
    base_value = connection.execute(
        f"SELECT {_quote_identifier(source)} FROM {source_relation.sql()}"
    ).fetchone()
    view_value = connection.execute(
        f"SELECT {_quote_identifier(source)}, {_quote_identifier(target)} "
        f"FROM {compatibility_relation.sql()}"
    ).fetchone()
    return bool(
        base_value == (expected_source_value,)
        and view_value
        == (
            expected_source_value,
            expected_source_value,
        )
    )


def _new_write_is_visible(
    connection: sqlite3.Connection,
    compatibility_relation: QualifiedRelation,
    source: str,
    target: str,
    expected_source_value: object,
) -> bool:
    row = connection.execute(
        f"SELECT {_quote_identifier(source)}, {_quote_identifier(target)} "
        f"FROM {compatibility_relation.sql()} "
        f"WHERE {_quote_identifier(source)} = ?",
        (expected_source_value,),
    ).fetchone()
    return bool(row == (expected_source_value, expected_source_value))


def _columns(connection: sqlite3.Connection, relation: QualifiedRelation) -> list[str]:
    schema = _quote_identifier(relation.schema or "main")
    table = _quote_identifier(relation.leaf)
    return [
        str(row[1])
        for row in connection.execute(f"PRAGMA {schema}.table_info({table})").fetchall()
    ]


def _relation_exists(
    connection: sqlite3.Connection,
    relation: QualifiedRelation,
    relation_type: str,
) -> bool:
    schema = _quote_identifier(relation.schema or "main")
    row = connection.execute(
        f"SELECT type FROM {schema}.sqlite_master WHERE name = ? AND type = ?",
        (relation.leaf, relation_type),
    ).fetchone()
    return bool(row == (relation_type,))


def _row_count(connection: sqlite3.Connection, relation: QualifiedRelation) -> int:
    row = connection.execute(f"SELECT COUNT(*) FROM {relation.sql()}").fetchone()
    return int(row[0]) if row is not None else 0


def _expression_relation(expression: exp.Expression) -> tuple[str, ...]:
    if not isinstance(expression, exp.Table):
        raise VerificationError("expected a table or view relation")
    return tuple(
        part for part in (expression.catalog, expression.db, expression.name) if part
    )


def _quote_identifier(value: str) -> str:
    if not value or not (value[0].isalpha() or value[0] == "_"):
        raise VerificationError("unsafe SQL identifier")
    if not all(character.isalnum() or character == "_" for character in value):
        raise VerificationError("unsafe SQL identifier")
    if not value.isascii():
        raise VerificationError("unsafe SQL identifier")
    return f'"{value}"'
