"""Typed boundary for cryptographic rotation backends.

The models in this module intentionally contain opaque identifiers rather than
filesystem paths. Paths are resolved from a server-owned backend manifest.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

OpaqueId = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    ),
]
Sha256Digest = Annotated[
    str,
    StringConstraints(strict=True, pattern=r"^sha256:[0-9a-f]{64}$"),
]
BackendVersion = Annotated[
    str,
    StringConstraints(
        strict=True,
        pattern=r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$",
    ),
]
GitCommit = Annotated[
    str,
    StringConstraints(strict=True, pattern=r"^[0-9a-f]{40}$"),
]


class StrictModel(BaseModel):
    """Base model for data crossing the backend trust boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class RotationMode(StrEnum):
    FAST_REWRAP = "FAST_REWRAP"
    DEEP_ROTATE = "DEEP_ROTATE"


class BackendErrorCode(StrEnum):
    CONFIGURATION = "CONFIGURATION"
    TARGET_NOT_FOUND = "TARGET_NOT_FOUND"
    BINARY_DIGEST_MISMATCH = "BINARY_DIGEST_MISMATCH"
    BINARY_VERSION_MISMATCH = "BINARY_VERSION_MISMATCH"
    BACKEND_TIMEOUT = "BACKEND_TIMEOUT"
    OUTPUT_LIMIT_EXCEEDED = "OUTPUT_LIMIT_EXCEEDED"
    INVALID_INVOCATION = "INVALID_INVOCATION"
    OPERATION_FAILED = "OPERATION_FAILED"
    UNEXPECTED_EXIT = "UNEXPECTED_EXIT"
    INVALID_OUTPUT = "INVALID_OUTPUT"
    TARGET_CHANGED = "TARGET_CHANGED"
    UNSUPPORTED_ASSERTION = "UNSUPPORTED_ASSERTION"


class BackendError(RuntimeError):
    """A backend failure whose message is safe to expose to operators."""

    def __init__(self, code: BackendErrorCode, message: str) -> None:
        self.code = code
        super().__init__(message)


class BackendTarget(StrictModel):
    """Opaque target selected from a server-owned manifest."""

    target_id: OpaqueId
    expected_generation: int | None = Field(default=None, strict=True, ge=0)


class BackendChange(StrictModel):
    """Backend-specific portion of an already approved remediation plan."""

    mode: RotationMode
    desired_recipients: tuple[OpaqueId, ...]
    removed_recipients: tuple[OpaqueId, ...] = ()
    policy_digest: Sha256Digest
    current_generation: int = Field(strict=True, ge=0)
    target_generation: int = Field(strict=True, ge=1)
    expected_source_sha256: Sha256Digest | None = None

    @model_validator(mode="after")
    def validate_change(self) -> BackendChange:
        _validate_recipient_transition(
            self.desired_recipients,
            self.removed_recipients,
        )
        if self.target_generation != self.current_generation + 1:
            raise ValueError("target generation must increment by exactly one")
        return self


class RecipientKeyPin(StrictModel):
    recipient_id: OpaqueId
    public_key_sha256: Sha256Digest
    identity_binding_verified: Literal[True]


class PayloadRegionEvidence(StrictModel):
    format_version: int = Field(strict=True, ge=1)
    header_size: int = Field(strict=True, ge=1)
    plaintext_size: int = Field(strict=True, ge=0)
    payload_sha256: Sha256Digest
    plaintext_hmac_sha256: Sha256Digest | None = None


class BackendPlan(StrictModel):
    backend: OpaqueId
    target: BackendTarget
    mode: RotationMode
    desired_recipients: tuple[OpaqueId, ...]
    removed_recipients: tuple[OpaqueId, ...]
    current_generation: int = Field(strict=True, ge=0)
    target_generation: int = Field(strict=True, ge=1)
    policy_digest: Sha256Digest
    plan_digest: Sha256Digest
    source_sha256: Sha256Digest
    backend_version: BackendVersion
    backend_commit: GitCommit
    backend_binary_sha256: Sha256Digest
    current_unlock_recipient: OpaqueId
    verification_recipient: OpaqueId
    recipient_key_pins: tuple[RecipientKeyPin, ...]
    payload_evidence: PayloadRegionEvidence

    @model_validator(mode="after")
    def validate_plan(self) -> BackendPlan:
        _validate_recipient_transition(
            self.desired_recipients,
            self.removed_recipients,
        )
        if self.target_generation != self.current_generation + 1:
            raise ValueError("target generation must increment by exactly one")
        if self.verification_recipient not in self.desired_recipients:
            raise ValueError("verification recipient must remain desired")
        transition_ids = tuple(
            sorted({*self.desired_recipients, *self.removed_recipients})
        )
        if self.current_unlock_recipient not in transition_ids:
            raise ValueError(
                "current unlock recipient must remain desired or be explicitly removed"
            )
        if (
            self.mode is RotationMode.DEEP_ROTATE
            and self.payload_evidence.plaintext_hmac_sha256 is None
        ):
            raise ValueError("deep rotation requires plaintext HMAC evidence")
        if (
            self.mode is RotationMode.FAST_REWRAP
            and self.payload_evidence.plaintext_hmac_sha256 is not None
        ):
            raise ValueError("fast rewrap cannot carry plaintext HMAC evidence")
        pinned_ids = tuple(pin.recipient_id for pin in self.recipient_key_pins)
        if pinned_ids != transition_ids:
            raise ValueError(
                "recipient key pins must cover every desired and removed recipient"
            )
        return self


class Argon2idParameters(StrictModel):
    time: int = Field(strict=True, ge=1, le=64)
    memory_kib: int = Field(strict=True, ge=8, le=1024 * 1024)
    threads: int = Field(strict=True, ge=1, le=64)


class KeySlotInspection(StrictModel):
    slot_type: int = Field(strict=True, ge=0, le=255)
    body_size: int = Field(strict=True, ge=0, le=65535)
    argon2id: Argon2idParameters | None = None


class Inspection(StrictModel):
    backend: OpaqueId
    target_id: OpaqueId
    format_version: int = Field(strict=True, ge=1)
    armored: bool
    header_size: int = Field(strict=True, ge=1)
    file_size: int | None = Field(default=None, strict=True, ge=1)
    plaintext_size: int | None = Field(default=None, strict=True, ge=0)
    slots: tuple[KeySlotInspection, ...]
    ciphertext_sha256: Sha256Digest


class BackendResult(StrictModel):
    backend: OpaqueId
    backend_version: BackendVersion
    backend_commit: GitCommit
    target_id: OpaqueId
    mode: RotationMode
    previous_generation: int = Field(strict=True, ge=0)
    new_generation: int = Field(strict=True, ge=1)
    plan_digest: Sha256Digest
    source_sha256: Sha256Digest
    result_sha256: Sha256Digest
    bytes_written: int = Field(strict=True, ge=1)
    plaintext_size: int = Field(strict=True, ge=0)
    source_payload_sha256: Sha256Digest
    result_payload_sha256: Sha256Digest
    plaintext_hmac_sha256: Sha256Digest | None = None
    desired_recipients: tuple[OpaqueId, ...]
    removed_recipients: tuple[OpaqueId, ...]
    recipient_key_pins: tuple[RecipientKeyPin, ...]

    @model_validator(mode="after")
    def validate_result(self) -> BackendResult:
        _validate_recipient_transition(
            self.desired_recipients,
            self.removed_recipients,
        )
        if self.new_generation != self.previous_generation + 1:
            raise ValueError("new generation must increment by exactly one")
        if self.source_sha256 == self.result_sha256:
            raise ValueError("rotation must change the full ciphertext")
        if self.mode is RotationMode.DEEP_ROTATE and self.plaintext_hmac_sha256 is None:
            raise ValueError("deep rotation requires plaintext HMAC evidence")
        if (
            self.mode is RotationMode.FAST_REWRAP
            and self.plaintext_hmac_sha256 is not None
        ):
            raise ValueError("fast rewrap cannot carry plaintext HMAC evidence")
        transition_ids = tuple(
            sorted({*self.desired_recipients, *self.removed_recipients})
        )
        pinned_ids = tuple(pin.recipient_id for pin in self.recipient_key_pins)
        if pinned_ids != transition_ids:
            raise ValueError(
                "recipient key pins must cover every desired and removed recipient"
            )
        return self


class VerificationAssertion(StrEnum):
    AUTHORIZED_IDENTITY_CAN_DECRYPT = "authorized_identity_can_decrypt"
    REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY = (
        "removed_identity_cannot_decrypt_current_copy"
    )
    PAYLOAD_IDENTITY_PRESERVED = "payload_identity_preserved"
    RECIPIENT_SET_MATCHES_PLAN = "recipient_set_matches_plan"
    OUTPUT_VALIDATES = "output_validates_under_backend"


class VerificationResult(StrictModel):
    backend: OpaqueId
    target_id: OpaqueId
    passed: bool
    assertions: dict[VerificationAssertion, bool]
    failures: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_result(self) -> VerificationResult:
        derived_passed = bool(self.assertions) and all(self.assertions.values())
        if self.passed != derived_passed:
            raise ValueError("passed must equal the aggregate assertion result")
        if self.passed and self.failures:
            raise ValueError("a passing verification cannot contain failures")
        if not self.passed and not self.failures:
            raise ValueError("a failed verification must explain at least one failure")
        return self


class BackendCapabilities(StrictModel):
    inspect: bool
    recipient_update_without_data_key_rotation: bool
    data_key_rotation: bool
    deterministic_json_output: bool
    verify_authorized_decrypt: bool
    verify_removed_recipient_failure: bool
    verify_payload_identity: bool
    atomic_replace: bool
    checkpoint_resume: bool


@runtime_checkable
class RotationBackend(Protocol):
    name: str

    async def capabilities(self) -> BackendCapabilities: ...

    async def inspect(self, target: BackendTarget) -> Inspection: ...

    async def plan(
        self,
        target: BackendTarget,
        requested: BackendChange,
        *,
        plan_digest: str | None = None,
    ) -> BackendPlan: ...

    async def execute(
        self,
        plan: BackendPlan,
        confirmation_token: str,
    ) -> BackendResult: ...

    async def verify(
        self,
        before: Inspection,
        approved_plan: BackendPlan,
        result: BackendResult,
        assertions: list[VerificationAssertion],
    ) -> VerificationResult: ...


def _validate_recipient_transition(
    desired_recipients: tuple[str, ...],
    removed_recipients: tuple[str, ...],
) -> None:
    if not desired_recipients:
        raise ValueError("at least one desired recipient is required")
    if len(set(desired_recipients)) != len(desired_recipients):
        raise ValueError("desired recipients must be unique")
    if len(set(removed_recipients)) != len(removed_recipients):
        raise ValueError("removed recipients must be unique")
    if set(desired_recipients) & set(removed_recipients):
        raise ValueError("a recipient cannot be both desired and removed")
