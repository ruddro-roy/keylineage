"""Production-safe adapter for the pinned Sindook 0.x command-line interface.

Sindook is a pre-existing cryptographic dependency. This module does not copy
or alter its construction. It exposes only typed operations over server-owned
manifest entries and never accepts a caller-provided path or argv vector.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import tempfile
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn

from pydantic import Field, ValidationError

from keylineage.backends.base import (
    Argon2idParameters,
    BackendCapabilities,
    BackendChange,
    BackendError,
    BackendErrorCode,
    BackendPlan,
    BackendResult,
    BackendTarget,
    Inspection,
    KeySlotInspection,
    PayloadRegionEvidence,
    RecipientKeyPin,
    RotationMode,
    StrictModel,
    VerificationAssertion,
    VerificationResult,
)
from keylineage.backends.process import (
    ProcessHashResult,
    ProcessLaunchError,
    ProcessOutputLimitError,
    ProcessResult,
    ProcessRunner,
    ProcessTimeoutError,
)

_OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_DIGEST_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
_VERSION_OUTPUT_RE = re.compile(
    r"\Asindook (?P<version>\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)"
    r" \((?P<commit>[0-9a-f]{12})(?P<dirty>-dirty)?"
    r"(?:, [^)\r\n]+)?\)\r?\n?\Z"
)
_PUBLIC_KEY_RE = re.compile(r"^sindookpk1:[A-Za-z0-9+/]+$")
_MAX_PUBLIC_KEY_FILE_BYTES = 16 * 1024
_MAX_IDENTITY_FILE_BYTES = 1024 * 1024
_MAX_SLOTS = 64
_VERIFICATION_HMAC_KEY_BYTES = 32
_PLAINTEXT_HMAC_DOMAIN = b"keylineage/sindook/plaintext/v1\x00"


@dataclass(frozen=True, slots=True)
class SindookPin:
    """Exact release, source revision, and executable digest allowlist."""

    expected_version: str
    expected_commit: str
    expected_sha256: str

    def __post_init__(self) -> None:
        if not _VERSION_RE.fullmatch(self.expected_version):
            raise ValueError("expected_version must be an exact semantic version")
        commit = self.expected_commit.lower()
        if not _COMMIT_RE.fullmatch(commit):
            raise ValueError("expected_commit must be a full 40-character Git commit")
        digest_match = _DIGEST_RE.fullmatch(self.expected_sha256.lower())
        if digest_match is None:
            raise ValueError("expected_sha256 must be one SHA-256 digest")
        object.__setattr__(self, "expected_commit", commit)
        object.__setattr__(self, "expected_sha256", f"sha256:{digest_match.group(1)}")


@dataclass(frozen=True, slots=True)
class SindookRecipient:
    """Server-owned public recipient and optional verification identity."""

    public_key_file: Path
    identity_file: Path | None = None


@dataclass(frozen=True, slots=True)
class SindookTargetConfig:
    """Server-owned target path and identity that currently unlocks it."""

    path: Path
    unlock_identity_id: str


@dataclass(frozen=True, slots=True)
class SindookConfig:
    binary_path: Path
    pin: SindookPin
    target_root: Path
    credential_root: Path
    work_root: Path
    verification_hmac_key_file: Path
    targets: Mapping[str, SindookTargetConfig]
    recipients: Mapping[str, SindookRecipient]

    def __post_init__(self) -> None:
        binary_path = _regular_file(self.binary_path, label="binary")
        if binary_path.stat().st_mode & 0o022:
            raise ValueError("Sindook binary must not be group- or world-writable")

        target_root = _private_or_readonly_directory(
            self.target_root, label="target root"
        )
        credential_root = _private_or_readonly_directory(
            self.credential_root,
            label="credential root",
        )
        work_root = _private_directory(self.work_root, label="work root")
        verification_hmac_key_file = _manifest_file(
            self.verification_hmac_key_file,
            root=credential_root,
            label="verification HMAC key",
            secret=True,
        )

        targets: dict[str, SindookTargetConfig] = {}
        for target_id, target in self.targets.items():
            _validate_opaque_id(target_id, "target ID")
            _validate_opaque_id(target.unlock_identity_id, "unlock identity ID")
            target_path = _manifest_file(
                target.path,
                root=target_root,
                label="target",
                secret=False,
            )
            targets[target_id] = SindookTargetConfig(
                path=target_path,
                unlock_identity_id=target.unlock_identity_id,
            )

        recipients: dict[str, SindookRecipient] = {}
        for recipient_id, recipient in self.recipients.items():
            _validate_opaque_id(recipient_id, "recipient ID")
            public_key_file = _manifest_file(
                recipient.public_key_file,
                root=credential_root,
                label="recipient public key",
                secret=False,
            )
            identity_file = None
            if recipient.identity_file is not None:
                identity_file = _manifest_file(
                    recipient.identity_file,
                    root=credential_root,
                    label="recipient identity",
                    secret=True,
                )
            recipients[recipient_id] = SindookRecipient(
                public_key_file=public_key_file,
                identity_file=identity_file,
            )

        for target in targets.values():
            unlock = recipients.get(target.unlock_identity_id)
            if unlock is None or unlock.identity_file is None:
                raise ValueError(
                    "each target unlock identity must have a private identity file"
                )

        object.__setattr__(self, "binary_path", binary_path)
        object.__setattr__(self, "target_root", target_root)
        object.__setattr__(self, "credential_root", credential_root)
        object.__setattr__(self, "work_root", work_root)
        object.__setattr__(
            self,
            "verification_hmac_key_file",
            verification_hmac_key_file,
        )
        object.__setattr__(self, "targets", MappingProxyType(targets))
        object.__setattr__(self, "recipients", MappingProxyType(recipients))


class _InspectArgon2id(StrictModel):
    time: int = Field(alias="Time", strict=True, ge=1, le=64)
    memory_kib: int = Field(alias="MemoryKiB", strict=True, ge=8, le=1024 * 1024)
    threads: int = Field(alias="Threads", strict=True, ge=1, le=64)


class _InspectSlot(StrictModel):
    slot_type: int = Field(alias="type", strict=True, ge=0, le=255)
    body_size: int = Field(strict=True, ge=0, le=65535)
    argon2id: _InspectArgon2id | None = None


class _InspectReport(StrictModel):
    file: str = Field(strict=True, min_length=1, max_length=4096)
    armored: bool = False
    version: int = Field(strict=True, ge=1, le=2)
    header_size: int = Field(strict=True, ge=1)
    file_size: int | None = Field(default=None, strict=True, ge=1)
    plaintext_size: int | None = Field(default=None, strict=True, ge=0)
    slots: list[_InspectSlot] = Field(min_length=1, max_length=_MAX_SLOTS)


@dataclass(frozen=True, slots=True)
class _FileSnapshot:
    device: int
    inode: int
    size: int
    modified_ns: int
    changed_ns: int
    mode: int


class SindookBackend:
    """Path-B CLI adapter with a fail-closed, pinned execution boundary."""

    name = "sindook"

    def __init__(
        self,
        config: SindookConfig,
        *,
        runner: ProcessRunner | None = None,
    ) -> None:
        self._config = config
        self._runner = runner or ProcessRunner()
        self._verification_hmac_key = _read_verification_hmac_key(
            config.verification_hmac_key_file
        )
        self._active_unlock_ids = {
            target_id: target.unlock_identity_id
            for target_id, target in config.targets.items()
        }
        values: set[str] = set(config.targets)
        values.update(config.recipients)
        values.add(str(config.binary_path))
        values.add(str(config.verification_hmac_key_file))
        for target in config.targets.values():
            values.add(str(target.path))
            values.add(target.unlock_identity_id)
        for recipient in config.recipients.values():
            values.add(str(recipient.public_key_file))
            if recipient.identity_file is not None:
                values.add(str(recipient.identity_file))
        self._redactions = tuple(sorted(values, key=len, reverse=True))

    async def capabilities(self) -> BackendCapabilities:
        # Only `inspect -json` is structured. Rewrap and verify are stable
        # exit-code interfaces, so backend-wide deterministic JSON is false.
        return BackendCapabilities(
            inspect=True,
            recipient_update_without_data_key_rotation=True,
            data_key_rotation=True,
            deterministic_json_output=False,
            verify_authorized_decrypt=True,
            verify_removed_recipient_failure=True,
            verify_payload_identity=False,
            atomic_replace=True,
            checkpoint_resume=False,
        )

    async def inspect(self, target: BackendTarget) -> Inspection:
        target_config = self._resolve_target(target.target_id)
        target_path = self._validated_target_path(target_config)
        return await self._inspect_path(target.target_id, target_path)

    async def _inspect_path(self, target_id: str, target_path: Path) -> Inspection:
        before = _snapshot(target_path)
        with self._private_working_directory() as work_dir:
            completed = await self._run_command(
                ("inspect", "-json", str(target_path)),
                cwd=work_dir,
            )
        if completed.returncode != 0:
            self._raise_for_exit("inspect", completed)
        report = self._parse_inspect_json(completed.stdout)
        if report.file not in {"[REDACTED]", "[REDACTED_PATH]"}:
            raise BackendError(
                BackendErrorCode.INVALID_OUTPUT,
                "Sindook inspect returned an unexpected target identifier",
            )
        after = _snapshot(target_path)
        digest = await asyncio.to_thread(_sha256_file, target_path)
        final = _snapshot(target_path)
        if before != after or after != final:
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "backend target changed during inspection",
            )
        if report.file_size is not None and report.file_size != final.size:
            raise BackendError(
                BackendErrorCode.INVALID_OUTPUT,
                "Sindook inspect reported an inconsistent file size",
            )
        if report.header_size > final.size:
            raise BackendError(
                BackendErrorCode.INVALID_OUTPUT,
                "Sindook inspect reported an impossible header size",
            )

        return Inspection(
            backend=self.name,
            target_id=target_id,
            format_version=report.version,
            armored=report.armored,
            header_size=report.header_size,
            file_size=report.file_size,
            plaintext_size=report.plaintext_size,
            slots=tuple(
                KeySlotInspection(
                    slot_type=slot.slot_type,
                    body_size=slot.body_size,
                    argon2id=(
                        Argon2idParameters(
                            time=slot.argon2id.time,
                            memory_kib=slot.argon2id.memory_kib,
                            threads=slot.argon2id.threads,
                        )
                        if slot.argon2id is not None
                        else None
                    ),
                )
                for slot in report.slots
            ),
            ciphertext_sha256=digest,
        )

    async def plan(
        self,
        target: BackendTarget,
        requested: BackendChange,
        *,
        plan_digest: str | None = None,
    ) -> BackendPlan:
        if target.expected_generation is not None and (
            target.expected_generation != requested.current_generation
        ):
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "target generation differs from the requested change",
            )
        for recipient_id in (
            *requested.desired_recipients,
            *requested.removed_recipients,
        ):
            if recipient_id not in self._config.recipients:
                raise BackendError(
                    BackendErrorCode.CONFIGURATION,
                    "remediation plan references an unknown recipient",
                )
        verification_recipient_ids = tuple(
            sorted(
                {
                    *requested.desired_recipients,
                    *requested.removed_recipients,
                }
            )
        )
        if any(
            self._config.recipients[recipient_id].identity_file is None
            for recipient_id in verification_recipient_ids
        ):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "every desired recipient and removed recipient "
                "must have a verification identity",
            )

        inspection = await self.inspect(target)
        if (
            requested.expected_source_sha256 is not None
            and requested.expected_source_sha256 != inspection.ciphertext_sha256
        ):
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "backend target differs from the approved source digest",
            )
        if inspection.armored or inspection.plaintext_size is None:
            raise BackendError(
                BackendErrorCode.UNSUPPORTED_ASSERTION,
                "armored or unsized targets cannot prove ciphertext payload boundaries",
            )
        target_path = self._validated_target_path(
            self._resolve_target(target.target_id)
        )
        if inspection.header_size >= target_path.stat().st_size:
            raise BackendError(
                BackendErrorCode.INVALID_OUTPUT,
                "target does not contain a bounded encrypted payload region",
            )
        payload_digest = await asyncio.to_thread(
            _sha256_file_region,
            target_path,
            inspection.header_size,
        )
        bound_digest = await asyncio.to_thread(_sha256_file, target_path)
        if bound_digest != inspection.ciphertext_sha256:
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "backend target changed while binding payload evidence",
            )

        current_unlock = await self._select_unlock_identity(
            target.target_id,
            target_path,
        )
        if current_unlock not in verification_recipient_ids:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "the current unlock recipient must remain desired "
                "or be explicitly removed",
            )
        for recipient_id in verification_recipient_ids:
            await self._assert_identity_matches_public_key(recipient_id)

        plaintext_hmac = None
        if requested.mode is RotationMode.DEEP_ROTATE:
            plaintext_hmac = await self._hmac_plaintext(
                current_unlock,
                target_path,
                inspection.plaintext_size,
            )

        recipient_key_pins = tuple(
            RecipientKeyPin(
                recipient_id=recipient_id,
                public_key_sha256=_recipient_file_digest(
                    self._validated_public_key_file(
                        self._config.recipients[recipient_id]
                    )
                ),
                identity_binding_verified=True,
            )
            for recipient_id in verification_recipient_ids
        )
        payload_evidence = PayloadRegionEvidence(
            format_version=inspection.format_version,
            header_size=inspection.header_size,
            plaintext_size=inspection.plaintext_size,
            payload_sha256=payload_digest,
            plaintext_hmac_sha256=plaintext_hmac,
        )
        try:
            provisional = BackendPlan(
                backend=self.name,
                target=target,
                mode=requested.mode,
                desired_recipients=requested.desired_recipients,
                removed_recipients=requested.removed_recipients,
                current_generation=requested.current_generation,
                target_generation=requested.target_generation,
                policy_digest=requested.policy_digest,
                plan_digest="sha256:" + "0" * 64,
                source_sha256=inspection.ciphertext_sha256,
                backend_version=self._config.pin.expected_version,
                backend_commit=self._config.pin.expected_commit,
                backend_binary_sha256=self._config.pin.expected_sha256,
                current_unlock_recipient=current_unlock,
                verification_recipient=requested.desired_recipients[0],
                recipient_key_pins=recipient_key_pins,
                payload_evidence=payload_evidence,
            )
        except ValidationError as exc:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "backend plan digest is invalid",
            ) from exc
        computed_digest = _canonical_plan_digest_from_plan(provisional)
        if plan_digest is not None and not hmac.compare_digest(
            plan_digest,
            computed_digest,
        ):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "supplied plan digest does not match canonical backend plan",
            )
        return provisional.model_copy(update={"plan_digest": computed_digest})

    async def execute(
        self,
        plan: BackendPlan,
        confirmation_token: str,
    ) -> BackendResult:
        async with self._target_execution_lock(plan.target.target_id):
            return await self._execute_under_lock(plan, confirmation_token)

    async def _execute_under_lock(
        self,
        plan: BackendPlan,
        confirmation_token: str,
    ) -> BackendResult:
        if plan.backend != self.name:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "plan belongs to a different backend",
            )
        if not isinstance(confirmation_token, str):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "confirmation token must be a canonical digest",
            )
        canonical_digest = _canonical_plan_digest_from_plan(plan)
        if not hmac.compare_digest(plan.plan_digest, canonical_digest):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "backend plan fields no longer match its canonical digest",
            )
        if not hmac.compare_digest(plan.plan_digest, confirmation_token):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "confirmation token does not match the approved plan",
            )
        if (
            plan.backend_version != self._config.pin.expected_version
            or plan.backend_commit != self._config.pin.expected_commit
            or plan.backend_binary_sha256 != self._config.pin.expected_sha256
        ):
            raise BackendError(
                BackendErrorCode.BINARY_DIGEST_MISMATCH,
                "backend pin differs from the approved plan",
            )

        approved_key_pins = {
            pin.recipient_id: pin.public_key_sha256 for pin in plan.recipient_key_pins
        }
        for recipient_id, expected_digest in approved_key_pins.items():
            recipient = self._config.recipients.get(recipient_id)
            if recipient is None:
                raise BackendError(
                    BackendErrorCode.CONFIGURATION,
                    "approved recipient is no longer in the server manifest",
                )
            public_key_file = self._validated_public_key_file(recipient)
            if _recipient_file_digest(public_key_file) != expected_digest:
                raise BackendError(
                    BackendErrorCode.TARGET_CHANGED,
                    "recipient public key changed after plan approval",
                )
            await self._assert_identity_matches_public_key(recipient_id)

        target_config = self._resolve_target(plan.target.target_id)
        target_path = self._validated_target_path(target_config)
        source_snapshot = _snapshot(target_path)
        source_digest = await asyncio.to_thread(_sha256_file, target_path)
        if (
            source_digest != plan.source_sha256
            or _snapshot(target_path) != source_snapshot
        ):
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "backend target changed after planning",
            )
        source_payload_digest = await asyncio.to_thread(
            _sha256_file_region,
            target_path,
            plan.payload_evidence.header_size,
        )
        if source_payload_digest != plan.payload_evidence.payload_sha256:
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "encrypted payload region changed after planning",
            )

        current_unlock = self._config.recipients.get(plan.current_unlock_recipient)
        if current_unlock is None or current_unlock.identity_file is None:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "approved current unlock identity is unavailable",
            )
        if not await self._identity_can_decrypt(
            plan.current_unlock_recipient,
            target_path,
            expected_public_key_sha256=approved_key_pins.get(
                plan.current_unlock_recipient
            ),
        ):
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "approved current unlock identity no longer decrypts the target",
            )
        if plan.mode is RotationMode.DEEP_ROTATE:
            if plan.payload_evidence.plaintext_hmac_sha256 is None:
                raise BackendError(
                    BackendErrorCode.UNSUPPORTED_ASSERTION,
                    "deep rotation requires approved plaintext identity evidence",
                )
            current_plaintext_hmac = await self._hmac_plaintext(
                plan.current_unlock_recipient,
                target_path,
                plan.payload_evidence.plaintext_size,
                expected_public_key_sha256=approved_key_pins.get(
                    plan.current_unlock_recipient
                ),
            )
            if current_plaintext_hmac != plan.payload_evidence.plaintext_hmac_sha256:
                raise BackendError(
                    BackendErrorCode.TARGET_CHANGED,
                    "logical plaintext changed after planning",
                )

        output_path = _reserve_private_output(target_path.parent)
        try:
            with self._private_working_directory() as work_dir:
                recipient_file = self._write_recipient_bundle(
                    work_dir,
                    plan.desired_recipients,
                    approved_key_pins,
                )
                async with self._bound_identity(
                    plan.current_unlock_recipient,
                    work_dir,
                    expected_public_key_sha256=approved_key_pins.get(
                        plan.current_unlock_recipient
                    ),
                ) as unlock_identity:
                    argv = [
                        "rewrap",
                        "-i",
                        str(unlock_identity),
                        "-R",
                        str(recipient_file),
                    ]
                    if plan.mode is RotationMode.DEEP_ROTATE:
                        argv.append("-deep")
                    argv.extend(("-o", str(output_path), "-f", str(target_path)))
                    completed = await self._run_command(tuple(argv), cwd=work_dir)
            if completed.returncode != 0:
                self._raise_for_exit("rewrap", completed)

            if _snapshot(target_path) != source_snapshot:
                raise BackendError(
                    BackendErrorCode.TARGET_CHANGED,
                    "backend target changed during execution",
                )
            candidate = await self._inspect_path(plan.target.target_id, output_path)
            output_stat = output_path.lstat()
            if not stat.S_ISREG(output_stat.st_mode) or output_stat.st_size < 1:
                raise BackendError(
                    BackendErrorCode.INVALID_OUTPUT,
                    "Sindook did not produce a regular non-empty output",
                )
            if candidate.armored or candidate.plaintext_size is None:
                raise BackendError(
                    BackendErrorCode.UNSUPPORTED_ASSERTION,
                    "candidate output has no provable ciphertext payload boundary",
                )
            if (
                candidate.format_version != plan.payload_evidence.format_version
                or candidate.plaintext_size != plan.payload_evidence.plaintext_size
            ):
                raise BackendError(
                    BackendErrorCode.INVALID_OUTPUT,
                    "candidate output changed format or logical length",
                )
            if candidate.ciphertext_sha256 == plan.source_sha256:
                raise BackendError(
                    BackendErrorCode.INVALID_OUTPUT,
                    "rotation did not change the full ciphertext",
                )
            candidate_payload_digest = await asyncio.to_thread(
                _sha256_file_region,
                output_path,
                candidate.header_size,
            )
            if plan.mode is RotationMode.FAST_REWRAP:
                if candidate_payload_digest != plan.payload_evidence.payload_sha256:
                    raise BackendError(
                        BackendErrorCode.INVALID_OUTPUT,
                        "fast rewrap changed the encrypted payload region",
                    )
            elif candidate_payload_digest == plan.payload_evidence.payload_sha256:
                raise BackendError(
                    BackendErrorCode.INVALID_OUTPUT,
                    "deep rotation did not change the encrypted payload region",
                )

            for recipient_id in plan.desired_recipients:
                if not await self._identity_can_decrypt(
                    recipient_id,
                    output_path,
                    expected_public_key_sha256=approved_key_pins.get(recipient_id),
                ):
                    raise BackendError(
                        BackendErrorCode.INVALID_OUTPUT,
                        "candidate output failed authorized decrypt verification "
                        "for a desired identity",
                    )
            for recipient_id in plan.removed_recipients:
                if await self._identity_can_decrypt(
                    recipient_id,
                    output_path,
                    expected_public_key_sha256=approved_key_pins.get(recipient_id),
                ):
                    raise BackendError(
                        BackendErrorCode.INVALID_OUTPUT,
                        "candidate output remains decryptable by a removed identity",
                    )
            if plan.mode is RotationMode.DEEP_ROTATE:
                candidate_plaintext_hmac = await self._hmac_plaintext(
                    plan.verification_recipient,
                    output_path,
                    plan.payload_evidence.plaintext_size,
                    expected_public_key_sha256=approved_key_pins.get(
                        plan.verification_recipient
                    ),
                )
                if (
                    candidate_plaintext_hmac
                    != plan.payload_evidence.plaintext_hmac_sha256
                ):
                    raise BackendError(
                        BackendErrorCode.INVALID_OUTPUT,
                        "deep rotation changed logical plaintext",
                    )

            final_source_snapshot = _snapshot(target_path)
            final_source_digest = await asyncio.to_thread(_sha256_file, target_path)
            if (
                final_source_snapshot != source_snapshot
                or final_source_digest != plan.source_sha256
                or _snapshot(target_path) != final_source_snapshot
            ):
                raise BackendError(
                    BackendErrorCode.TARGET_CHANGED,
                    "backend target changed before atomic replacement",
                )
            _durably_replace(
                output_path,
                target_path,
                stat.S_IMODE(source_snapshot.mode),
                expected_target_snapshot=source_snapshot,
                expected_target_sha256=plan.source_sha256,
            )
            self._active_unlock_ids[plan.target.target_id] = plan.verification_recipient
            return BackendResult(
                backend=self.name,
                backend_version=self._config.pin.expected_version,
                backend_commit=self._config.pin.expected_commit,
                target_id=plan.target.target_id,
                mode=plan.mode,
                previous_generation=plan.current_generation,
                new_generation=plan.target_generation,
                plan_digest=plan.plan_digest,
                source_sha256=source_digest,
                result_sha256=candidate.ciphertext_sha256,
                bytes_written=output_stat.st_size,
                plaintext_size=plan.payload_evidence.plaintext_size,
                source_payload_sha256=plan.payload_evidence.payload_sha256,
                result_payload_sha256=candidate_payload_digest,
                plaintext_hmac_sha256=(plan.payload_evidence.plaintext_hmac_sha256),
                desired_recipients=plan.desired_recipients,
                removed_recipients=plan.removed_recipients,
                recipient_key_pins=plan.recipient_key_pins,
            )
        except FileNotFoundError as exc:
            raise BackendError(
                BackendErrorCode.INVALID_OUTPUT,
                "Sindook output disappeared before atomic replacement",
            ) from exc
        finally:
            output_path.unlink(missing_ok=True)

    async def verify(
        self,
        before: Inspection,
        approved_plan: BackendPlan,
        result: BackendResult,
        assertions: list[VerificationAssertion],
    ) -> VerificationResult:
        canonical_plan_digest = _canonical_plan_digest_from_plan(approved_plan)
        if not hmac.compare_digest(
            approved_plan.plan_digest,
            canonical_plan_digest,
        ):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "approved verification plan is not canonical",
            )
        if (
            before.backend != self.name
            or approved_plan.backend != self.name
            or result.backend != self.name
        ):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "verification inputs belong to a different backend",
            )
        if (
            approved_plan.backend_version != self._config.pin.expected_version
            or approved_plan.backend_commit != self._config.pin.expected_commit
            or approved_plan.backend_binary_sha256 != self._config.pin.expected_sha256
        ):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "approved verification plan does not match the configured backend pin",
            )
        plan_evidence = approved_plan.payload_evidence
        before_matches_plan = (
            before.target_id == approved_plan.target.target_id
            and before.ciphertext_sha256 == approved_plan.source_sha256
            and before.format_version == plan_evidence.format_version
            and before.header_size == plan_evidence.header_size
            and before.plaintext_size == plan_evidence.plaintext_size
            and not before.armored
        )
        result_matches_plan = (
            result.backend_version == approved_plan.backend_version
            and result.backend_commit == approved_plan.backend_commit
            and result.target_id == approved_plan.target.target_id
            and result.mode is approved_plan.mode
            and result.previous_generation == approved_plan.current_generation
            and result.new_generation == approved_plan.target_generation
            and result.plan_digest == approved_plan.plan_digest
            and result.source_sha256 == approved_plan.source_sha256
            and result.result_sha256 != result.source_sha256
            and result.plaintext_size == plan_evidence.plaintext_size
            and result.source_payload_sha256 == plan_evidence.payload_sha256
            and result.plaintext_hmac_sha256 == plan_evidence.plaintext_hmac_sha256
            and result.desired_recipients == approved_plan.desired_recipients
            and result.removed_recipients == approved_plan.removed_recipients
            and result.recipient_key_pins == approved_plan.recipient_key_pins
        )
        if not before_matches_plan or not result_matches_plan:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "verification inputs do not match the approved plan",
            )

        target = BackendTarget(target_id=approved_plan.target.target_id)
        after = await self.inspect(target)
        after_matches_result = (
            after.ciphertext_sha256 == result.result_sha256
            and after.format_version == plan_evidence.format_version
            and after.plaintext_size == result.plaintext_size
            and (after.file_size is None or after.file_size == result.bytes_written)
        )
        if not after_matches_result:
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "backend target changed after execution",
            )

        requested = tuple(dict.fromkeys(assertions))
        if not requested:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "at least one verification assertion is required",
            )
        outcomes: dict[VerificationAssertion, bool] = {}
        failures: list[str] = []
        authorized_result: bool | None = None

        for assertion in requested:
            if assertion in {
                VerificationAssertion.AUTHORIZED_IDENTITY_CAN_DECRYPT,
                VerificationAssertion.OUTPUT_VALIDATES,
            }:
                if authorized_result is None:
                    authorized_result = await self._verify_authorized(result, target)
                outcomes[assertion] = authorized_result
                if not authorized_result:
                    failures.append(
                        "no configured authorized identity verified the output"
                    )
            elif (
                assertion
                is VerificationAssertion.REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY
            ):
                if authorized_result is None:
                    authorized_result = await self._verify_authorized(result, target)
                removed = authorized_result and await self._verify_removed(
                    result, target
                )
                outcomes[assertion] = removed
                if not removed:
                    failures.append(
                        "a removed identity was not proven unable to decrypt"
                    )
            elif assertion is VerificationAssertion.PAYLOAD_IDENTITY_PRESERVED:
                payload_identity = await self._verify_payload_identity(result, after)
                outcomes[assertion] = payload_identity
                if not payload_identity:
                    failures.append("logical payload identity verification failed")
            elif assertion is VerificationAssertion.RECIPIENT_SET_MATCHES_PLAN:
                outcomes[assertion] = False
                failures.append("Sindook inspect does not expose recipient identities")
            else:  # pragma: no cover - the enum makes this branch defensive
                outcomes[assertion] = False
                failures.append("unsupported backend verification assertion")

        return VerificationResult(
            backend=self.name,
            target_id=result.target_id,
            passed=all(outcomes.values()),
            assertions=outcomes,
            failures=tuple(dict.fromkeys(failures)),
        )

    async def _verify_payload_identity(
        self,
        result: BackendResult,
        after: Inspection,
    ) -> bool:
        if after.armored or after.plaintext_size != result.plaintext_size:
            return False
        target_path = self._validated_target_path(
            self._resolve_target(result.target_id)
        )
        current_payload_digest = await asyncio.to_thread(
            _sha256_file_region,
            target_path,
            after.header_size,
        )
        if current_payload_digest != result.result_payload_sha256:
            return False
        if result.mode is RotationMode.FAST_REWRAP:
            return result.result_payload_sha256 == result.source_payload_sha256
        if (
            result.result_payload_sha256 == result.source_payload_sha256
            or result.plaintext_hmac_sha256 is None
        ):
            return False
        if not result.desired_recipients:
            return False
        recipient_id = result.desired_recipients[0]
        approved_key_pins = {
            pin.recipient_id: pin.public_key_sha256 for pin in result.recipient_key_pins
        }
        plaintext_hmac = await self._hmac_plaintext(
            recipient_id,
            target_path,
            result.plaintext_size,
            expected_public_key_sha256=approved_key_pins.get(recipient_id),
        )
        return plaintext_hmac == result.plaintext_hmac_sha256

    async def _verify_authorized(
        self,
        result: BackendResult,
        target: BackendTarget,
    ) -> bool:
        if not result.desired_recipients:
            return False
        approved_key_pins = {
            pin.recipient_id: pin.public_key_sha256 for pin in result.recipient_key_pins
        }
        target_path = self._validated_target_path(
            self._resolve_target(target.target_id)
        )
        for recipient_id in result.desired_recipients:
            if not await self._identity_can_decrypt(
                recipient_id,
                target_path,
                expected_public_key_sha256=approved_key_pins.get(recipient_id),
            ):
                return False
        return True

    async def _verify_removed(
        self,
        result: BackendResult,
        target: BackendTarget,
    ) -> bool:
        if not result.removed_recipients:
            return True
        target_path = self._validated_target_path(
            self._resolve_target(target.target_id)
        )
        approved_key_pins = {
            pin.recipient_id: pin.public_key_sha256 for pin in result.recipient_key_pins
        }
        for recipient_id in result.removed_recipients:
            if await self._identity_can_decrypt(
                recipient_id,
                target_path,
                expected_public_key_sha256=approved_key_pins.get(recipient_id),
            ):
                return False
        return True

    async def _select_unlock_identity(self, target_id: str, target_path: Path) -> str:
        preferred = self._active_unlock_ids.get(target_id)
        candidates = ([preferred] if preferred is not None else []) + sorted(
            self._config.recipients
        )
        for recipient_id in dict.fromkeys(candidates):
            recipient = self._config.recipients.get(recipient_id)
            if recipient is None or recipient.identity_file is None:
                continue
            if await self._identity_can_decrypt(recipient_id, target_path):
                self._active_unlock_ids[target_id] = recipient_id
                return recipient_id
        raise BackendError(
            BackendErrorCode.OPERATION_FAILED,
            "no configured identity can decrypt the current backend target",
        )

    async def _identity_can_decrypt(
        self,
        recipient_id: str,
        target_path: Path,
        *,
        expected_public_key_sha256: str | None = None,
    ) -> bool:
        with self._private_working_directory() as work_dir:
            async with self._bound_identity(
                recipient_id,
                work_dir,
                expected_public_key_sha256=expected_public_key_sha256,
            ) as identity_file:
                completed = await self._run_command(
                    ("verify", "-i", str(identity_file), str(target_path)),
                    cwd=work_dir,
                )
        if completed.returncode == 0:
            return True
        if completed.returncode == 1:
            return False
        self._raise_for_exit("verify", completed)

    async def _hmac_plaintext(
        self,
        recipient_id: str,
        target_path: Path,
        expected_bytes: int,
        *,
        expected_public_key_sha256: str | None = None,
    ) -> str:
        with self._private_working_directory() as work_dir:
            async with self._bound_identity(
                recipient_id,
                work_dir,
                expected_public_key_sha256=expected_public_key_sha256,
            ) as identity_file:
                completed = await self._run_hash_command(
                    (
                        "open",
                        "-i",
                        str(identity_file),
                        "-o",
                        "-",
                        str(target_path),
                    ),
                    cwd=work_dir,
                    expected_stdout_bytes=expected_bytes,
                )
        if completed.returncode != 0:
            self._raise_for_hash_exit("open", completed)
        if completed.stdout_bytes != expected_bytes:
            raise BackendError(
                BackendErrorCode.INVALID_OUTPUT,
                "Sindook open returned an unexpected plaintext length",
            )
        plaintext_digest = bytes.fromhex(
            completed.stdout_sha256.removeprefix("sha256:")
        )
        hmac_message = (
            _PLAINTEXT_HMAC_DOMAIN
            + expected_bytes.to_bytes(8, "big")
            + plaintext_digest
        )
        return (
            "sha256:"
            + hmac.new(
                self._verification_hmac_key,
                hmac_message,
                hashlib.sha256,
            ).hexdigest()
        )

    async def _assert_identity_matches_public_key(self, recipient_id: str) -> None:
        with self._private_working_directory() as work_dir:
            async with self._bound_identity(recipient_id, work_dir):
                return

    @asynccontextmanager
    async def _bound_identity(
        self,
        recipient_id: str,
        work_dir: Path,
        *,
        expected_public_key_sha256: str | None = None,
    ) -> AsyncIterator[Path]:
        recipient = self._config.recipients.get(recipient_id)
        if recipient is None or recipient.identity_file is None:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "recipient verification identity is unavailable",
            )
        public_key_file = self._validated_public_key_file(recipient)
        public_key, public_key_digest = _read_public_key(public_key_file)
        if (
            expected_public_key_sha256 is not None
            and public_key_digest != expected_public_key_sha256
        ):
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "recipient public key differs from its approved pin",
            )
        identity_file = self._validated_identity_file(recipient)
        identity_snapshot = work_dir / f"identity-{recipient_id}.snapshot"
        try:
            _copy_regular_file_snapshot(
                identity_file,
                identity_snapshot,
                mode=0o400,
                max_bytes=_MAX_IDENTITY_FILE_BYTES,
            )
        except (OSError, ValueError) as exc:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "recipient identity could not be snapshotted safely",
            ) from exc

        expected_output = f"{public_key}\n".encode("ascii")
        completed = await self._run_hash_command(
            ("pubkey", str(identity_snapshot)),
            cwd=work_dir,
            expected_stdout_bytes=len(expected_output),
        )
        if completed.returncode != 0:
            self._raise_for_hash_exit("pubkey", completed)
        expected_digest = "sha256:" + hashlib.sha256(expected_output).hexdigest()
        if (
            completed.stdout_bytes != len(expected_output)
            or completed.stdout_sha256 != expected_digest
        ):
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "recipient identity does not match its pinned public key",
            )
        yield identity_snapshot

    async def _run_command(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
    ) -> ProcessResult:
        with self._attested_binary_copy(cwd) as executable:
            await self._verify_attested_binary(executable, cwd)
            return await self._safe_run(executable, argv, cwd=cwd)

    async def _run_hash_command(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        expected_stdout_bytes: int,
    ) -> ProcessHashResult:
        with self._attested_binary_copy(cwd) as executable:
            await self._verify_attested_binary(executable, cwd)
            try:
                return await self._runner.run_stdout_sha256(
                    executable,
                    argv,
                    cwd=cwd,
                    expected_stdout_bytes=expected_stdout_bytes,
                    sensitive_values=self._redactions,
                )
            except ProcessTimeoutError as exc:
                raise BackendError(
                    BackendErrorCode.BACKEND_TIMEOUT,
                    "Sindook process exceeded its configured deadline",
                ) from exc
            except ProcessOutputLimitError as exc:
                raise BackendError(
                    BackendErrorCode.OUTPUT_LIMIT_EXCEEDED,
                    "Sindook plaintext output exceeded its approved length",
                ) from exc
            except ProcessLaunchError as exc:
                raise BackendError(
                    BackendErrorCode.CONFIGURATION,
                    "Sindook process could not be started safely",
                ) from exc

    @contextmanager
    def _attested_binary_copy(self, cwd: Path) -> Any:
        executable = cwd / "sindook.attested"
        try:
            digest = _copy_regular_file_snapshot(
                self._config.binary_path,
                executable,
                mode=0o500,
                max_bytes=128 * 1024 * 1024,
            )
        except (OSError, ValueError) as exc:
            raise BackendError(
                BackendErrorCode.BINARY_DIGEST_MISMATCH,
                "Sindook executable could not be snapshotted safely",
            ) from exc
        if digest != self._config.pin.expected_sha256:
            executable.unlink(missing_ok=True)
            raise BackendError(
                BackendErrorCode.BINARY_DIGEST_MISMATCH,
                "Sindook executable digest does not match the configured pin",
            )
        try:
            yield executable
        finally:
            executable.unlink(missing_ok=True)

    async def _verify_attested_binary(self, executable: Path, cwd: Path) -> None:
        completed = await self._safe_run(executable, ("version",), cwd=cwd)
        if completed.returncode != 0:
            self._raise_for_exit("version", completed)
        match = _VERSION_OUTPUT_RE.fullmatch(completed.stdout)
        if match is None or match.group("dirty") is not None:
            raise BackendError(
                BackendErrorCode.BINARY_VERSION_MISMATCH,
                "Sindook executable did not report clean pinned provenance",
            )
        if match.group("version") != self._config.pin.expected_version or not (
            self._config.pin.expected_commit.startswith(match.group("commit"))
        ):
            raise BackendError(
                BackendErrorCode.BINARY_VERSION_MISMATCH,
                "Sindook executable version or commit does not match "
                "the configured pin",
            )

    async def _safe_run(
        self,
        executable: Path,
        argv: Sequence[str],
        *,
        cwd: Path,
    ) -> ProcessResult:
        try:
            return await self._runner.run(
                executable,
                argv,
                cwd=cwd,
                sensitive_values=self._redactions,
            )
        except ProcessTimeoutError as exc:
            raise BackendError(
                BackendErrorCode.BACKEND_TIMEOUT,
                "Sindook process exceeded its configured deadline",
            ) from exc
        except ProcessOutputLimitError as exc:
            raise BackendError(
                BackendErrorCode.OUTPUT_LIMIT_EXCEEDED,
                "Sindook process exceeded its configured output bound",
            ) from exc
        except ProcessLaunchError as exc:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "Sindook process could not be started safely",
            ) from exc

    @staticmethod
    def _parse_inspect_json(raw: str) -> _InspectReport:
        try:
            decoded = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
            if not isinstance(decoded, list) or len(decoded) != 1:
                raise ValueError("expected one inspect report")
            return _InspectReport.model_validate(decoded[0], strict=True)
        except (TypeError, ValueError, ValidationError) as exc:
            raise BackendError(
                BackendErrorCode.INVALID_OUTPUT,
                "Sindook inspect returned invalid JSON",
            ) from exc

    @staticmethod
    def _raise_for_exit(operation: str, completed: ProcessResult) -> NoReturn:
        if completed.returncode == 1:
            code = BackendErrorCode.OPERATION_FAILED
        elif completed.returncode == 2:
            code = BackendErrorCode.INVALID_INVOCATION
        else:
            code = BackendErrorCode.UNEXPECTED_EXIT
        detail = completed.stderr.strip()
        suffix = f": {detail}" if detail else ""
        raise BackendError(code, f"Sindook {operation} failed{suffix}")

    @staticmethod
    def _raise_for_hash_exit(operation: str, completed: ProcessHashResult) -> NoReturn:
        if completed.returncode == 1:
            code = BackendErrorCode.OPERATION_FAILED
        elif completed.returncode == 2:
            code = BackendErrorCode.INVALID_INVOCATION
        else:
            code = BackendErrorCode.UNEXPECTED_EXIT
        detail = completed.stderr.strip()
        suffix = f": {detail}" if detail else ""
        raise BackendError(code, f"Sindook {operation} failed{suffix}")

    def _resolve_target(self, target_id: str) -> SindookTargetConfig:
        target = self._config.targets.get(target_id)
        if target is None:
            raise BackendError(
                BackendErrorCode.TARGET_NOT_FOUND,
                "backend target ID is not present in the server manifest",
            )
        return target

    def _validated_target_path(self, target: SindookTargetConfig) -> Path:
        try:
            return _manifest_file(
                target.path,
                root=self._config.target_root,
                label="target",
                secret=False,
            )
        except ValueError as exc:
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "backend target no longer matches the server manifest",
            ) from exc

    def _write_recipient_bundle(
        self,
        work_dir: Path,
        recipient_ids: Sequence[str],
        approved_key_pins: Mapping[str, str],
    ) -> Path:
        lines: list[str] = []
        for recipient_id in recipient_ids:
            recipient = self._config.recipients.get(recipient_id)
            if recipient is None:
                raise BackendError(
                    BackendErrorCode.CONFIGURATION,
                    "remediation plan references an unknown recipient",
                )
            public_key_file = self._validated_public_key_file(recipient)
            key, digest = _read_public_key(public_key_file)
            if digest != approved_key_pins.get(recipient_id):
                raise BackendError(
                    BackendErrorCode.TARGET_CHANGED,
                    "recipient public key changed while preparing execution",
                )
            lines.append(key)
        bundle_path = work_dir / "recipients.keys"
        descriptor = os.open(
            bundle_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as handle:
                handle.write("\n".join(lines) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            bundle_path.unlink(missing_ok=True)
            raise
        return bundle_path

    def _validated_public_key_file(self, recipient: SindookRecipient) -> Path:
        try:
            return _manifest_file(
                recipient.public_key_file,
                root=self._config.credential_root,
                label="recipient public key",
                secret=False,
            )
        except ValueError as exc:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "recipient public key no longer matches the server manifest",
            ) from exc

    def _validated_identity_file(self, recipient: SindookRecipient) -> Path:
        if recipient.identity_file is None:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "recipient verification identity is unavailable",
            )
        try:
            return _manifest_file(
                recipient.identity_file,
                root=self._config.credential_root,
                label="recipient identity",
                secret=True,
            )
        except ValueError as exc:
            raise BackendError(
                BackendErrorCode.CONFIGURATION,
                "recipient identity no longer matches the server manifest",
            ) from exc

    @asynccontextmanager
    async def _target_execution_lock(
        self,
        target_id: str,
    ) -> AsyncIterator[None]:
        target_path = self._validated_target_path(self._resolve_target(target_id))
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(target_path, flags)
        except OSError as exc:
            raise BackendError(
                BackendErrorCode.TARGET_CHANGED,
                "backend target could not be locked safely",
            ) from exc

        acquired = False
        deadline = time.monotonic() + self._runner.limits.timeout_seconds
        try:
            while True:
                try:
                    fcntl.flock(
                        descriptor,
                        fcntl.LOCK_EX | fcntl.LOCK_NB,
                    )
                    acquired = True
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise BackendError(
                            BackendErrorCode.BACKEND_TIMEOUT,
                            "timed out waiting for the target execution lock",
                        ) from None
                    await asyncio.sleep(0.05)

            locked_snapshot = _snapshot_from_stat(os.fstat(descriptor))
            if _snapshot(target_path) != locked_snapshot:
                raise BackendError(
                    BackendErrorCode.TARGET_CHANGED,
                    "backend target changed while waiting for execution",
                )
            yield
        finally:
            if acquired:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    @contextmanager
    def _private_working_directory(self) -> Any:
        work_dir = Path(
            tempfile.mkdtemp(prefix="keylineage-sindook-", dir=self._config.work_root)
        )
        os.chmod(work_dir, 0o700)
        try:
            yield work_dir
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)


def _validate_opaque_id(value: str, label: str) -> None:
    if not isinstance(value, str) or _OPAQUE_ID_RE.fullmatch(value) is None:
        raise ValueError(f"{label} is not a valid opaque ID")


def _regular_file(path: Path, *, label: str) -> Path:
    if not path.is_absolute() or path.is_symlink():
        raise ValueError(f"{label} path must be an absolute non-symlink")
    try:
        resolved = path.resolve(strict=True)
        mode = resolved.stat().st_mode
    except OSError as exc:
        raise ValueError(f"{label} path is unavailable") from exc
    if not stat.S_ISREG(mode):
        raise ValueError(f"{label} path must be a regular file")
    return resolved


def _private_or_readonly_directory(path: Path, *, label: str) -> Path:
    if not path.is_absolute() or path.is_symlink():
        raise ValueError(f"{label} must be an absolute non-symlink directory")
    try:
        resolved = path.resolve(strict=True)
        mode = resolved.stat().st_mode
    except OSError as exc:
        raise ValueError(f"{label} is unavailable") from exc
    if not stat.S_ISDIR(mode):
        raise ValueError(f"{label} must be a directory")
    if stat.S_IMODE(mode) & 0o022:
        raise ValueError(f"{label} must not be group- or world-writable")
    return resolved


def _private_directory(path: Path, *, label: str) -> Path:
    resolved = _private_or_readonly_directory(path, label=label)
    if stat.S_IMODE(resolved.stat().st_mode) & 0o077:
        raise ValueError(f"{label} permissions must be 0700 or stricter")
    return resolved


def _manifest_file(
    path: Path,
    *,
    root: Path,
    label: str,
    secret: bool,
) -> Path:
    resolved = _regular_file(path, label=label)
    if not resolved.is_relative_to(root):
        raise ValueError(f"{label} path escapes its configured root")
    if stat.S_IMODE(resolved.stat().st_mode) & 0o022:
        raise ValueError(f"{label} must not be group- or world-writable")
    if secret and stat.S_IMODE(resolved.stat().st_mode) & 0o077:
        raise ValueError(f"{label} permissions expose secret material")
    return resolved


def _snapshot(path: Path) -> _FileSnapshot:
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode):
        raise BackendError(
            BackendErrorCode.TARGET_CHANGED,
            "configured backend file is no longer regular",
        )
    return _snapshot_from_stat(info)


def _snapshot_from_stat(info: os.stat_result) -> _FileSnapshot:
    if not stat.S_ISREG(info.st_mode):
        raise BackendError(
            BackendErrorCode.TARGET_CHANGED,
            "configured backend file is no longer regular",
        )
    return _FileSnapshot(
        device=info.st_dev,
        inode=info.st_ino,
        size=info.st_size,
        modified_ns=info.st_mtime_ns,
        changed_ns=info.st_ctime_ns,
        mode=info.st_mode,
    )


def _copy_regular_file_snapshot(
    source: Path,
    destination: Path,
    *,
    mode: int,
    max_bytes: int,
) -> str:
    source_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    source_flags |= getattr(os, "O_NOFOLLOW", 0)
    source_descriptor = os.open(source, source_flags)
    destination_descriptor = -1
    completed = False
    try:
        before = _snapshot_from_stat(os.fstat(source_descriptor))
        if before.size > max_bytes:
            raise ValueError("source file exceeds its snapshot bound")
        destination_descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            mode,
        )
        os.fchmod(destination_descriptor, mode)
        digest = hashlib.sha256()
        copied = 0
        while True:
            chunk = os.read(source_descriptor, 1024 * 1024)
            if not chunk:
                break
            copied += len(chunk)
            if copied > max_bytes:
                raise ValueError("source file grew beyond its snapshot bound")
            digest.update(chunk)
            remaining = memoryview(chunk)
            while remaining:
                written = os.write(destination_descriptor, remaining)
                if written < 1:
                    raise OSError("snapshot write made no progress")
                remaining = remaining[written:]
        os.fsync(destination_descriptor)
        after = _snapshot_from_stat(os.fstat(source_descriptor))
        if before != after or copied != before.size:
            raise ValueError("source file changed while it was snapshotted")
        completed = True
        return f"sha256:{digest.hexdigest()}"
    finally:
        os.close(source_descriptor)
        if destination_descriptor >= 0:
            os.close(destination_descriptor)
        if not completed:
            destination.unlink(missing_ok=True)


def _read_verification_hmac_key(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            before = _snapshot_from_stat(os.fstat(descriptor))
            if before.size != _VERIFICATION_HMAC_KEY_BYTES:
                raise ValueError("verification HMAC key must contain exactly 32 bytes")
            key = os.read(descriptor, _VERIFICATION_HMAC_KEY_BYTES + 1)
            after = _snapshot_from_stat(os.fstat(descriptor))
            if len(key) != _VERIFICATION_HMAC_KEY_BYTES or before != after:
                raise ValueError("verification HMAC key changed while it was read")
            return key
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ValueError("verification HMAC key could not be read safely") from exc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _read_public_key(path: Path) -> tuple[str, str]:
    try:
        if path.stat().st_size > _MAX_PUBLIC_KEY_FILE_BYTES:
            raise OSError("recipient public key file is too large")
        raw_bytes = path.read_bytes()
        raw = raw_bytes.decode("ascii")
    except (OSError, UnicodeError) as exc:
        raise BackendError(
            BackendErrorCode.CONFIGURATION,
            "recipient public key file could not be read safely",
        ) from exc
    keys = [
        line.strip()
        for line in raw.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if len(keys) != 1 or _PUBLIC_KEY_RE.fullmatch(keys[0]) is None:
        raise BackendError(
            BackendErrorCode.CONFIGURATION,
            "recipient public key file does not contain exactly one Sindook key",
        )
    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    return keys[0], digest


def _recipient_file_digest(path: Path) -> str:
    _, digest = _read_public_key(path)
    return digest


def _sha256_file_region(path: Path, offset: int) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        handle.seek(offset)
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _canonical_plan_digest_from_plan(plan: BackendPlan) -> str:
    payload = plan.model_dump(mode="json", exclude={"plan_digest"})
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


def _reserve_private_output(parent: Path) -> Path:
    descriptor, raw_path = tempfile.mkstemp(prefix=".keylineage-rewrap-", dir=parent)
    try:
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)
    return Path(raw_path)


def _durably_replace(
    output: Path,
    target: Path,
    mode: int,
    *,
    expected_target_snapshot: _FileSnapshot,
    expected_target_sha256: str,
) -> None:
    os.chmod(output, mode & 0o777)
    descriptor = os.open(output, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    target_snapshot = _snapshot(target)
    target_sha256 = _sha256_file(target)
    if (
        target_snapshot != expected_target_snapshot
        or target_sha256 != expected_target_sha256
        or _snapshot(target) != target_snapshot
    ):
        raise BackendError(
            BackendErrorCode.TARGET_CHANGED,
            "backend target changed at the atomic replacement boundary",
        )
    os.replace(output, target)
    directory = os.open(target.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant: {value}")


__all__ = [
    "SindookBackend",
    "SindookConfig",
    "SindookPin",
    "SindookRecipient",
    "SindookTargetConfig",
]
