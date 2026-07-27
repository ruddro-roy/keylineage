"""Strict domain contracts for counterfactual schema-change compilation."""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Annotated, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    computed_field,
    model_validator,
)

NonEmptyString = Annotated[
    str,
    StringConstraints(strict=True, strip_whitespace=True, min_length=1),
]
SqlIdentifier = Annotated[
    str,
    StringConstraints(
        strict=True,
        strip_whitespace=True,
        pattern=r"^[A-Za-z_][A-Za-z0-9_]*$",
    ),
]
Sha256Digest = Annotated[
    str,
    StringConstraints(strict=True, pattern=r"^sha256:[0-9a-f]{64}$"),
]


class FrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ChangeKind(StrEnum):
    RENAME_COLUMN = "RENAME_COLUMN"
    DROP_COLUMN = "DROP_COLUMN"
    CHANGE_TYPE = "CHANGE_TYPE"


class ChangeMode(StrEnum):
    EXPAND_CONTRACT = "EXPAND_CONTRACT"
    DIRECT = "DIRECT"
    BLOCK = "BLOCK"


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class BlockReason(StrEnum):
    UNSUPPORTED_CHANGE = "UNSUPPORTED_CHANGE"
    SOURCE_FIELD_MISSING = "SOURCE_FIELD_MISSING"
    TARGET_FIELD_COLLISION = "TARGET_FIELD_COLLISION"
    MISSING_OWNER = "MISSING_OWNER"
    INCOMPLETE_LINEAGE = "INCOMPLETE_LINEAGE"
    FAILING_BASELINE = "FAILING_BASELINE"
    STALE_CONTEXT = "STALE_CONTEXT"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    UNAUTHORIZED_APPROVER = "UNAUTHORIZED_APPROVER"
    STALE_PACKET = "STALE_PACKET"


class ChangeRequest(FrozenModel):
    change_id: Annotated[
        str,
        StringConstraints(
            strict=True,
            strip_whitespace=True,
            pattern=r"^[a-z0-9][a-z0-9-]{2,62}$",
        ),
    ]
    asset_urn: NonEmptyString
    kind: ChangeKind
    source_column: SqlIdentifier
    target_column: SqlIdentifier | None = None
    target_type: NonEmptyString | None = None
    requested_by: NonEmptyString
    reason: NonEmptyString
    repository_model: Annotated[
        str,
        StringConstraints(
            strict=True,
            strip_whitespace=True,
            pattern=r"^[A-Za-z0-9_]+$",
        ),
    ]
    sql_dialect: Annotated[
        str,
        StringConstraints(
            strict=True,
            strip_whitespace=True,
            pattern=r"^[a-z][a-z0-9_]*$",
        ),
    ] = "postgres"

    @model_validator(mode="after")
    def change_shape_is_consistent(self) -> Self:
        if not self.asset_urn.startswith("urn:li:dataset:"):
            raise ValueError("asset_urn must identify a DataHub dataset")
        if self.kind is ChangeKind.RENAME_COLUMN:
            if self.target_column is None:
                raise ValueError("rename requires target_column")
            if self.target_column == self.source_column:
                raise ValueError("source_column and target_column must differ")
            if self.target_type is not None:
                raise ValueError("rename cannot include target_type")
        elif self.kind is ChangeKind.CHANGE_TYPE:
            if self.target_type is None:
                raise ValueError("type change requires target_type")
            if self.target_column is not None:
                raise ValueError("type change cannot include target_column")
        elif self.target_column is not None or self.target_type is not None:
            raise ValueError("drop cannot include target_column or target_type")
        return self


class SchemaField(FrozenModel):
    field_path: NonEmptyString
    native_type: NonEmptyString
    nullable: bool | None = None
    description: str | None = None
    is_key: bool = False
    tags: tuple[NonEmptyString, ...] = ()
    glossary_terms: tuple[NonEmptyString, ...] = ()


class Owner(FrozenModel):
    urn: NonEmptyString
    owner_type: NonEmptyString | None = None


class LineageConsumer(FrozenModel):
    urn: NonEmptyString
    name: NonEmptyString
    entity_type: NonEmptyString
    platform: NonEmptyString | None = None
    degree: int = Field(ge=1)
    impacted_columns: tuple[NonEmptyString, ...] = ()


class AssertionSignal(FrozenModel):
    urn: NonEmptyString
    assertion_type: NonEmptyString
    status: NonEmptyString | None = None
    column: NonEmptyString | None = None

    @property
    def is_failing(self) -> bool:
        return (self.status or "").upper() in {"FAIL", "FAILING", "ERROR"}


class QuerySignal(FrozenModel):
    source: NonEmptyString
    statement: NonEmptyString


class DataHubChangeContext(FrozenModel):
    asset_urn: NonEmptyString
    asset_name: NonEmptyString
    platform: NonEmptyString | None = None
    owners: tuple[Owner, ...]
    domain: NonEmptyString | None = None
    tags: tuple[NonEmptyString, ...] = ()
    glossary_terms: tuple[NonEmptyString, ...] = ()
    schema_fields: tuple[SchemaField, ...]
    source_field: SchemaField | None = None
    downstream: tuple[LineageConsumer, ...] = ()
    assertions: tuple[AssertionSignal, ...] = ()
    query_examples: tuple[QuerySignal, ...] = ()
    lineage_complete: bool
    collected_at: AwareDatetime

    @computed_field  # type: ignore[prop-decorator]
    @property
    def snapshot_digest(self) -> str:
        payload = self.model_dump(
            mode="json",
            exclude={"snapshot_digest", "collected_at"},
        )
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


class ChangeDecision(FrozenModel):
    mode: ChangeMode
    risk: RiskLevel
    score: int = Field(ge=0, le=100)
    approval_required: bool
    reasons: tuple[NonEmptyString, ...] = Field(min_length=1)
    blockers: tuple[BlockReason, ...] = ()

    @model_validator(mode="after")
    def block_state_is_consistent(self) -> Self:
        if self.mode is ChangeMode.BLOCK and not self.blockers:
            raise ValueError("blocked decisions require blockers")
        if self.mode is not ChangeMode.BLOCK and self.blockers:
            raise ValueError("non-blocked decisions cannot contain blockers")
        return self


class ArtifactEvidence(FrozenModel):
    relative_path: NonEmptyString
    sha256: Sha256Digest
    bytes_written: int = Field(ge=1)


class VerificationEvidence(FrozenModel):
    passed: bool
    sql_parsed: bool
    source_column_retained: bool
    target_alias_created: bool
    destructive_sql_absent: bool
    context_digest_bound: bool
    old_consumer_passed: bool
    new_consumer_passed: bool
    rollback_restored: bool
    source_row_count_after_rollback: int = Field(ge=0)
    artifact_hashes_match: bool
    compatibility_view: NonEmptyString
    actual_datahub_queries_replayed: int = Field(ge=0)
    structural_probe_used: bool
    structural_probe_passed: bool
    new_write_visible: bool
    contract_gate_present: bool
    contract_executed: bool

    @model_validator(mode="after")
    def contract_is_never_reported_as_executed(self) -> Self:
        if self.contract_executed:
            raise ValueError("Rehearsal verification cannot execute the contract phase")
        return self


class ApprovalEvidence(FrozenModel):
    approved_by: NonEmptyString
    approved_context_digest: Sha256Digest
    approved_packet_digest: Sha256Digest
    approved_at: AwareDatetime


class CompilationResult(FrozenModel):
    change_id: NonEmptyString
    status: Annotated[
        str,
        StringConstraints(
            strict=True,
            pattern=r"^(BLOCKED|PLANNED|COMPLETED)$",
        ),
    ]
    context_digest: Sha256Digest
    packet_digest: Sha256Digest
    decision: ChangeDecision
    artifacts: tuple[ArtifactEvidence, ...] = ()
    verification: VerificationEvidence | None = None
    approval: ApprovalEvidence | None = None
    retry_count: int = Field(default=0, ge=0, le=2)
    write_operations: tuple[NonEmptyString, ...] = ()
    datahub_document_urn: NonEmptyString | None = None
    datahub_re_read_verified: bool = False
