"""Deterministic compiler for a mergeable expand-migrate-contract packet."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path

import yaml

from rehearsal.domain import (
    ArtifactEvidence,
    ChangeDecision,
    ChangeRequest,
    DataHubChangeContext,
)

_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DATASET_URN_PREFIX = "urn:li:dataset:("
_PLATFORM_URN_PREFIX = "urn:li:dataPlatform:"
_POSTGRES_IDENTIFIER_LIMIT = 63


class CompilationError(ValueError):
    """Catalog or request input cannot produce a bounded migration packet."""


@dataclass(frozen=True)
class QualifiedRelation:
    parts: tuple[str, ...]

    @property
    def leaf(self) -> str:
        return self.parts[-1]

    @property
    def schema(self) -> str | None:
        return self.parts[0] if len(self.parts) == 2 else None

    def sql(self) -> str:
        return ".".join(_quote_identifier(part) for part in self.parts)


@dataclass(frozen=True)
class MigrationPacket:
    files: dict[str, str]

    def evidence(self) -> tuple[ArtifactEvidence, ...]:
        return tuple(
            ArtifactEvidence(
                relative_path=name,
                sha256=_digest(content.encode()),
                bytes_written=len(content.encode()),
            )
            for name, content in sorted(self.files.items())
        )

    def write_to(self, directory: Path) -> tuple[ArtifactEvidence, ...]:
        directory.mkdir(parents=True, exist_ok=True)
        for name, content in self.files.items():
            (directory / name).write_text(content, encoding="utf-8")
        return self.evidence()


def compile_rename(
    request: ChangeRequest,
    context: DataHubChangeContext,
    decision: ChangeDecision,
) -> MigrationPacket:
    """Compile a non-destructive compatibility view and contract safety gate."""

    source_relation, compatibility_relation = resolve_relations(request, context)
    if request.target_column is None or context.source_field is None:
        raise CompilationError("a complete rename context is required")
    source = request.source_column
    target = request.target_column
    digest = context.snapshot_digest
    source_sql = _quote_identifier(source)
    target_sql = _quote_identifier(target)
    header = (
        f"-- Rehearsal context: {digest}\n"
        f"-- Change: {request.change_id} ({source} -> {target})\n"
    )
    select_fields = [
        _quote_identifier(field.field_path) for field in context.schema_fields
    ]
    rendered_fields = ",\n    ".join([*select_fields, f"{source_sql} AS {target_sql}"])
    compatibility_select = (
        f"SELECT\n    {rendered_fields}\nFROM {source_relation.sql()}"
    )
    expand = (
        header
        + "-- Additive only: the governed source relation is never altered.\n"
        + f"CREATE OR REPLACE VIEW {compatibility_relation.sql()} AS\n"
        + compatibility_select
        + ";\n"
    )
    rollback = (
        header
        + "-- Removes only the additive compatibility view.\n"
        + f"DROP VIEW IF EXISTS {compatibility_relation.sql()};\n"
    )
    model_sql = (
        header
        + "-- dbt-compatible definition for the additive compatibility relation.\n"
        + compatibility_select
        + ";\n"
    )
    schema_yaml = yaml.safe_dump(
        {
            "version": 2,
            "models": [
                {
                    "name": compatibility_relation.leaf,
                    "description": (
                        f"Additive compatibility view for {source} -> {target}; "
                        f"source {'.'.join(source_relation.parts)}; "
                        f"DataHub context {digest}"
                    ),
                    "columns": [
                        {
                            "name": source,
                            "description": "Deprecated compatibility column.",
                            "data_tests": ["not_null"],
                        },
                        {
                            "name": target,
                            "description": f"Additive alias of {source}.",
                            "data_tests": ["not_null"],
                        },
                    ],
                }
            ],
        },
        sort_keys=False,
    )
    consumers = _consumer_checklist(context, source, target)
    consumer_markdown = f"""# Consumer migration

Context: `{digest}`
Compatibility view: `{".".join(compatibility_relation.parts)}`

The governed source is unchanged. The compatibility view exposes every existing
column plus `{source} AS {target}` and therefore reflects ongoing source writes.

{consumers}

- [ ] Known queries updated and validated.
- [ ] Every writer prerequisite in `03-contract-gate.md` is proven.
- [ ] A separate owner approval is bound to a fresh DataHub context.
"""
    contract_gate = f"""# Contract gate: BLOCKED

Context: `{digest}`

Rehearsal did **not** execute or emit destructive contract SQL. The governed
source `{".".join(source_relation.parts)}` still contains `{source}`.

Do not remove or rename `{source}` until a separate deployment proves all of:

- [ ] every writer emits `{target}` or writes through an approved compatibility layer;
- [ ] target nullability, uniqueness, key, and foreign-key constraints match;
- [ ] required indexes and access paths exist and have workload evidence;
- [ ] every impacted consumer below has migrated and passed its own tests;
- [ ] the compatibility view has no remaining readers;
- [ ] a rollback that preserves post-migration writes has been rehearsed; and
- [ ] the accountable owner approves a fresh request, context digest, and plan.

Impacted consumers:

{consumers}
"""
    reasons = "\n".join(f"- {reason}" for reason in decision.reasons)
    query_evidence = (
        f"Rehearsal must replay {len(context.query_examples)} DataHub query "
        "example(s) against both the governed source and compatibility view."
        if context.query_examples
        else "DataHub supplied zero query examples; proof must label its fallback "
        "as a structural compatibility probe."
    )
    pr_body = f"""# Rehearsal: `{source}` to `{target}`

DataHub context: `{digest}`
Change ID: `{request.change_id}`
Risk: **{decision.risk.value} ({decision.score}/100)**
Approval required: **{"yes" if decision.approval_required else "no"}**
Governed source: `{".".join(source_relation.parts)}`
Compatibility view: `{".".join(compatibility_relation.parts)}`

## Why this plan

{reasons}

## Deployment

1. Create the additive view with `01-expand.sql`.
2. Review or deploy the equivalent `model.sql` and `schema.yml` path.
3. Complete `02-consumer-migration.md`.
4. Keep the destructive contract blocked by `03-contract-gate.md`.

## Required proof

- All DataHub-returned columns are created in a bounded SQLite semantic model.
- {query_evidence}
- A new source row must become visible through the live compatibility view.
- `rollback.sql` must remove only that view and preserve the source table.
- `proof.json` records artifact hashes, query count, structural-probe use, and
  explicitly records that contract execution was false.
"""
    return MigrationPacket(
        files={
            "01-expand.sql": expand,
            "02-consumer-migration.md": consumer_markdown,
            "03-contract-gate.md": contract_gate,
            "rollback.sql": rollback,
            "model.sql": model_sql,
            "schema.yml": schema_yaml,
            "pull-request.md": pr_body,
        }
    )


def resolve_relations(
    request: ChangeRequest, context: DataHubChangeContext
) -> tuple[QualifiedRelation, QualifiedRelation]:
    """Resolve and validate the only relations the compiler may reference."""

    if request.asset_urn != context.asset_urn:
        raise CompilationError("request and DataHub context identify different assets")
    if request.sql_dialect != "postgres":
        raise CompilationError("the compatibility-view compiler supports postgres only")
    source_relation = _relation_from_dataset_urn(request.asset_urn)
    if request.repository_model != source_relation.leaf:
        raise CompilationError(
            "repository_model must equal the DataHub dataset leaf "
            f"{source_relation.leaf!r}"
        )
    if request.target_column is None:
        raise CompilationError("rename requires a target column")

    field_names: list[str] = []
    for field in context.schema_fields:
        field_names.append(_validate_identifier(field.field_path, "schema field"))
    if len(field_names) != len(set(field_names)):
        raise CompilationError("DataHub schema contains duplicate field identifiers")
    if request.source_column not in field_names or context.source_field is None:
        raise CompilationError(
            "source column is absent from the DataHub-returned schema"
        )
    if context.source_field.field_path != request.source_column:
        raise CompilationError(
            "DataHub source-field evidence does not match the request"
        )
    if request.target_column in field_names:
        raise CompilationError("target column already exists in the DataHub schema")
    for consumer in context.downstream:
        for column in consumer.impacted_columns:
            _validate_identifier(column, "impacted lineage column")

    view_name = _compatibility_view_name(
        source_relation,
        request.source_column,
        request.target_column,
        request.change_id,
    )
    view_parts = (*source_relation.parts[:-1], view_name)
    return source_relation, QualifiedRelation(view_parts)


def _relation_from_dataset_urn(asset_urn: str) -> QualifiedRelation:
    if not asset_urn.startswith(_DATASET_URN_PREFIX) or not asset_urn.endswith(")"):
        raise CompilationError("asset_urn is not a canonical DataHub dataset URN")
    inner = asset_urn[len(_DATASET_URN_PREFIX) : -1]
    parts = inner.split(",")
    if len(parts) != 3:
        raise CompilationError(
            "dataset URN must contain platform, name, and environment"
        )
    platform_urn, dataset_name, environment = parts
    if not platform_urn.startswith(_PLATFORM_URN_PREFIX):
        raise CompilationError("dataset URN has an invalid platform")
    _validate_identifier(
        platform_urn.removeprefix(_PLATFORM_URN_PREFIX), "DataHub platform"
    )
    _validate_identifier(environment, "DataHub environment")
    relation_parts = tuple(dataset_name.split("."))
    if len(relation_parts) not in {1, 2}:
        raise CompilationError(
            "Postgres dataset names must be table or schema.table identifiers"
        )
    for part in relation_parts:
        _validate_identifier(part, "dataset relation")
    return QualifiedRelation(relation_parts)


def _compatibility_view_name(
    source: QualifiedRelation, source_column: str, target: str, change_id: str
) -> str:
    base = f"{source.leaf}__rehearsal_{target}"
    digest = hashlib.sha256(
        f"{'.'.join(source.parts)}|{source_column}|{target}|{change_id}".encode()
    ).hexdigest()[:8]
    maximum_base_length = _POSTGRES_IDENTIFIER_LIMIT - len(digest) - 1
    candidate = f"{base[:maximum_base_length]}_{digest}"
    return _validate_identifier(candidate, "compatibility view")


def _consumer_checklist(context: DataHubChangeContext, source: str, target: str) -> str:
    if not context.downstream:
        return (
            "- [ ] DataHub reported no downstream consumers; owner confirms that "
            "the complete lineage result is expected."
        )
    lines: list[str] = []
    for consumer in context.downstream:
        name = _inline_code(consumer.name)
        urn = _inline_code(consumer.urn)
        if consumer.impacted_columns:
            columns = ", ".join(
                f"`{_inline_code(column)}`" for column in consumer.impacted_columns
            )
            action = (
                f"migrate `{source}` reads to `{target}`"
                if source in consumer.impacted_columns
                else (
                    f"validate the mapped dependency on `{source}` before "
                    f"changing {columns}"
                )
            )
            lines.append(
                f"- [ ] `{name}` (`{urn}`), impacted columns {columns}: {action}."
            )
        else:
            lines.append(
                f"- [ ] `{name}` (`{urn}`): column mapping is absent; capture it "
                "before contract approval."
            )
    return "\n".join(lines)


def _validate_identifier(value: str, label: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        raise CompilationError(f"unsafe {label} identifier: {value!r}")
    return value


def _quote_identifier(value: str) -> str:
    return f'"{_validate_identifier(value, "SQL")}"'


def _inline_code(value: str) -> str:
    return " ".join(value.replace("`", "'").split())


def build_proof(
    *,
    request: ChangeRequest,
    context: DataHubChangeContext,
    decision: ChangeDecision,
    artifacts: tuple[ArtifactEvidence, ...],
    verification: object | None,
    approval: object | None,
    status: str,
    retry_count: int,
    write_operations: tuple[str, ...] = (),
    document_urn: str | None = None,
    fresh_read_verified: bool = False,
) -> str:
    """Create canonical evidence without claiming that proof hashes itself."""

    frozen_packet_digest = packet_digest(request, context, decision, artifacts)
    payload = {
        "schema_version": "rehearsal-proof/v1",
        "status": status,
        "request": request.model_dump(mode="json"),
        "datahub_context": context.model_dump(mode="json"),
        "context_digest": context.snapshot_digest,
        "packet_digest": frozen_packet_digest,
        "decision": decision.model_dump(mode="json"),
        "approval": (
            approval.model_dump(mode="json")
            if hasattr(approval, "model_dump")
            else approval
        ),
        "artifacts": [item.model_dump(mode="json") for item in artifacts],
        "verification": (
            verification.model_dump(mode="json")
            if hasattr(verification, "model_dump")
            else verification
        ),
        "validator_versions": _validator_versions(),
        "retry_count": retry_count,
        "datahub_writeback": {
            "operations": list(write_operations),
            "document_urn": document_urn,
            "fresh_read_verified": fresh_read_verified,
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def packet_digest(
    request: ChangeRequest,
    context: DataHubChangeContext,
    decision: ChangeDecision,
    artifacts: tuple[ArtifactEvidence, ...],
) -> str:
    """Bind the request, policy result, context, and exact review artifacts."""

    payload = {
        "schema": "rehearsal-packet/v1",
        "request": request.model_dump(mode="json"),
        "context_digest": context.snapshot_digest,
        "decision": decision.model_dump(mode="json"),
        "artifacts": [
            artifact.model_dump(mode="json")
            for artifact in sorted(artifacts, key=lambda item: item.relative_path)
        ],
    }
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return _digest(canonical)


def _validator_versions() -> dict[str, str]:
    import sqlite3

    return {
        "sqlglot": version("sqlglot"),
        "sqlite": sqlite3.sqlite_version,
        "rehearsal_proof_schema": "v1",
    }


def _digest(content: bytes) -> str:
    return f"sha256:{hashlib.sha256(content).hexdigest()}"
