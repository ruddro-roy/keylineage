from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest
from pydantic import ValidationError

import keylineage.backends.sindook as sindook_module
from keylineage.backends.base import (
    BackendChange,
    BackendError,
    BackendErrorCode,
    BackendResult,
    BackendTarget,
    RotationMode,
    VerificationAssertion,
    VerificationResult,
)
from keylineage.backends.capability import BackendCapabilities
from keylineage.backends.process import ProcessLimits, ProcessResult, ProcessRunner
from keylineage.backends.sindook import (
    SindookBackend,
    SindookConfig,
    SindookPin,
    SindookRecipient,
    SindookTargetConfig,
    _canonical_plan_digest_from_plan,
)

_COMMIT = "a" * 40
_POLICY_DIGEST = "sha256:" + "3" * 64


class _SwapAfterVersionRunner(ProcessRunner):
    """Replace the configured binary after its attested copy reports version."""

    def __init__(self) -> None:
        super().__init__()
        self.configured_binary: Path | None = None
        self.replacement_log: Path | None = None
        self.swapped = False

    async def run(
        self,
        executable: Path,
        argv: Sequence[str],
        *,
        cwd: Path,
        sensitive_values: Sequence[str] = (),
    ) -> ProcessResult:
        result = await super().run(
            executable,
            argv,
            cwd=cwd,
            sensitive_values=sensitive_values,
        )
        if tuple(argv) == ("version",) and not self.swapped:
            assert self.configured_binary is not None
            assert self.replacement_log is not None
            replacement = self.configured_binary.with_name("sindook-replacement")
            replacement.write_text(
                f"""#!{sys.executable}
import pathlib

pathlib.Path({str(self.replacement_log)!r}).write_text(
    "replacement-ran", encoding="utf-8"
)
""",
                encoding="utf-8",
            )
            replacement.chmod(0o700)
            replacement.replace(self.configured_binary)
            self.swapped = True
        return result


class _PauseFirstRewrapRunner(ProcessRunner):
    """Hold the first mutation so a competing execute reaches the target lock."""

    def __init__(self) -> None:
        super().__init__(ProcessLimits(timeout_seconds=5))
        self.rewrap_started = asyncio.Event()
        self.release_rewrap = asyncio.Event()
        self._paused = False

    async def run(
        self,
        executable: Path,
        argv: Sequence[str],
        *,
        cwd: Path,
        sensitive_values: Sequence[str] = (),
    ) -> ProcessResult:
        if argv and argv[0] == "rewrap" and not self._paused:
            self._paused = True
            self.rewrap_started.set()
            await self.release_rewrap.wait()
        return await super().run(
            executable,
            argv,
            cwd=cwd,
            sensitive_values=sensitive_values,
        )


def _sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _fake_sindook(
    root: Path,
    *,
    mode: str = "normal",
    version: str = "0.4.0",
) -> tuple[Path, Path]:
    argv_log = root / "argv.jsonl"
    executable = root / "sindook-fake"
    executable.write_text(
        f"""#!{sys.executable}
import json
import pathlib
import sys

MODE = {mode!r}
ARGV_LOG = pathlib.Path({str(argv_log)!r})
with ARGV_LOG.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")

if len(sys.argv) < 2:
    raise SystemExit(2)
command = sys.argv[1]
if command == "version":
    if MODE == "version-failure":
        raise SystemExit(1)
    dirty = "-dirty" if MODE == "dirty-version" else ""
    print("sindook {version} ({_COMMIT[:12]}" + dirty + ", 2026-07-26T00:00:00Z)")
elif command == "pubkey":
    identity = pathlib.Path(sys.argv[-1]).read_text(encoding="ascii")
    if "old-user-identity" in identity:
        print("sindookpk1:AAAA")
    elif "new-user-identity" in identity:
        print("sindookpk1:BBBB")
    else:
        raise SystemExit(1)
elif command == "inspect":
    target = pathlib.Path(sys.argv[-1])
    if MODE == "inspect-failure":
        print(f"{{target}}: failed", file=sys.stderr)
        raise SystemExit(1)
    elif MODE == "invalid-json":
        print("{{not-json")
    elif MODE == "duplicate-json":
        print('[{{"file":"x","file":"y"}}]')
    elif MODE == "root-json":
        print("{{}}")
    elif MODE == "output-flood":
        print("x" * 10000)
    elif MODE == "timeout":
        import time
        time.sleep(5)
    else:
        report = {{
            "file": str(target),
            "version": 2,
            "header_size": 20,
            "file_size": target.stat().st_size,
            "plaintext_size": max(0, target.stat().st_size - 20),
            "slots": [{{"type": 1, "body_size": 32}}],
        }}
        if MODE == "armored":
            report["armored"] = True
        elif MODE == "candidate-armored" and target.name.startswith(".keylineage-"):
            report["armored"] = True
        elif MODE == "candidate-format" and target.name.startswith(".keylineage-"):
            report["version"] = 1
        elif MODE == "size-mismatch":
            report["file_size"] += 1
        elif MODE == "bad-header":
            report["header_size"] = report["file_size"] + 1
        elif MODE == "empty-payload":
            report["header_size"] = report["file_size"]
        if MODE == "extra-field":
            report["untrusted"] = True
        print(json.dumps([report]))
elif command == "rewrap":
    target = pathlib.Path(sys.argv[-1])
    if MODE == "rewrap-failure":
        print(f"{{target}}: recipient old-user rejected", file=sys.stderr)
        raise SystemExit(1)
    output = pathlib.Path(sys.argv[sys.argv.index("-o") + 1])
    if MODE == "delete-output":
        output.unlink()
        raise SystemExit(0)
    source = target.read_bytes()
    if MODE == "unchanged-output":
        result = source
    elif MODE == "fast-corrupt" and "-deep" not in sys.argv:
        result = source + b"corrupt"
    elif MODE == "deep-unchanged" and "-deep" in sys.argv:
        result = b"D" * 20 + source[20:]
    elif "-deep" in sys.argv:
        result = b"D" * 20 + bytes(value ^ 1 for value in source[20:])
    else:
        header_byte = b"G" if source.startswith(b"F" * 20) else b"F"
        result = header_byte * 20 + source[20:]
    output.write_bytes(result)
elif command == "verify":
    identity = pathlib.Path(sys.argv[sys.argv.index("-i") + 1])
    target = pathlib.Path(sys.argv[-1])
    identity_text = identity.read_text(encoding="ascii")
    is_old_identity = "old-user-identity" in identity_text
    is_new_identity = "new-user-identity" in identity_text
    rotated = target.read_bytes().startswith((b"F" * 20, b"G" * 20, b"D" * 20))
    if (is_old_identity and rotated and MODE != "removed-still-works") or (
        MODE == "candidate-auth-failure" and is_new_identity and rotated
    ):
        print(f"{{sys.argv[-1]}}: FAILED")
        raise SystemExit(1)
    print(f"{{sys.argv[-1]}}: ok")
elif command == "open":
    target = pathlib.Path(sys.argv[-1])
    size = max(0, target.stat().st_size - 20)
    if MODE == "deep-corrupt" and target.read_bytes().startswith(b"D" * 20):
        fill = b"Q"
    else:
        fill = b"P"
    sys.stdout.buffer.write(fill * size)
else:
    raise SystemExit(2)
""",
        encoding="utf-8",
    )
    executable.chmod(0o700)
    return executable, argv_log


def _backend(
    tmp_path: Path,
    *,
    mode: str = "normal",
    reported_version: str = "0.4.0",
    expected_version: str = "0.4.0",
    expected_digest: str | None = None,
    target_permissions: int = 0o640,
    public_key_permissions: int = 0o644,
    new_identity: bool = True,
    old_identity: bool = True,
    runner: ProcessRunner | None = None,
    unlock_identity_id: str = "old-user",
    binary_permissions: int = 0o700,
    verification_hmac_key_bytes: bytes = b"K" * 32,
) -> tuple[SindookBackend, Path, Path]:
    tmp_path.chmod(0o700)
    targets = tmp_path / "targets"
    credentials = tmp_path / "credentials"
    work = tmp_path / "work"
    for directory in (targets, credentials, work):
        directory.mkdir(mode=0o700)
        directory.chmod(0o700)

    target = targets / "vault.sindook"
    target.write_bytes(b"SINDOOK2" + b"x" * 96)
    target.chmod(target_permissions)

    recipients: dict[str, SindookRecipient] = {}
    public_keys = {"old-user": "sindookpk1:AAAA\n", "new-user": "sindookpk1:BBBB\n"}
    for recipient_id, filename in (("old-user", "old"), ("new-user", "new")):
        public_key = credentials / f"{filename}.pub"
        public_key.write_text(public_keys[recipient_id], encoding="ascii")
        public_key.chmod(public_key_permissions)
        identity = credentials / f"{filename}.key"
        identity.write_text(f"{recipient_id}-identity\n", encoding="ascii")
        identity.chmod(0o600)
        include_identity = new_identity if filename == "new" else old_identity
        recipients[recipient_id] = SindookRecipient(
            public_key_file=public_key,
            identity_file=identity if include_identity else None,
        )

    executable, argv_log = _fake_sindook(
        tmp_path,
        mode=mode,
        version=reported_version,
    )
    executable.chmod(binary_permissions)
    pin = SindookPin(
        expected_version=expected_version,
        expected_commit=_COMMIT,
        expected_sha256=expected_digest or _sha256(executable),
    )
    verification_hmac_key = credentials / "verification.hmac"
    verification_hmac_key.write_bytes(verification_hmac_key_bytes)
    verification_hmac_key.chmod(0o600)
    config = SindookConfig(
        binary_path=executable,
        pin=pin,
        target_root=targets,
        credential_root=credentials,
        work_root=work,
        verification_hmac_key_file=verification_hmac_key,
        targets={
            "customer-export": SindookTargetConfig(
                path=target,
                unlock_identity_id=unlock_identity_id,
            )
        },
        recipients=recipients,
    )
    return SindookBackend(config, runner=runner), target, argv_log


def _plan(
    backend: SindookBackend,
    target_path: Path,
    *,
    mode: RotationMode = RotationMode.FAST_REWRAP,
    generation: int = 7,
    desired_recipients: tuple[str, ...] = ("new-user",),
    removed_recipients: tuple[str, ...] = ("old-user",),
):
    target = BackendTarget(target_id="customer-export", expected_generation=generation)
    change = BackendChange(
        mode=mode,
        desired_recipients=desired_recipients,
        removed_recipients=removed_recipients,
        policy_digest=_POLICY_DIGEST,
        current_generation=generation,
        target_generation=generation + 1,
        expected_source_sha256=_sha256(target_path),
    )
    return asyncio.run(backend.plan(target, change))


def _retag(plan, **updates):
    changed = plan.model_copy(update=updates)
    digest = _canonical_plan_digest_from_plan(changed)
    return changed.model_copy(update={"plan_digest": digest})


def test_capabilities_are_honest_about_path_b_limits(tmp_path: Path) -> None:
    backend, _, _ = _backend(tmp_path)

    capabilities = asyncio.run(backend.capabilities())

    assert isinstance(capabilities, BackendCapabilities)
    assert capabilities.inspect
    assert capabilities.recipient_update_without_data_key_rotation
    assert capabilities.data_key_rotation
    assert capabilities.atomic_replace
    assert not capabilities.deterministic_json_output
    assert not capabilities.verify_payload_identity
    assert not capabilities.checkpoint_resume


def test_inspect_parses_only_the_strict_json_schema(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path)

    inspection = asyncio.run(
        backend.inspect(BackendTarget(target_id="customer-export"))
    )

    assert inspection.target_id == "customer-export"
    assert inspection.format_version == 2
    assert inspection.file_size == target_path.stat().st_size
    assert inspection.ciphertext_sha256 == _sha256(target_path)
    assert inspection.slots[0].slot_type == 1


@pytest.mark.parametrize("mode", ["invalid-json", "extra-field"])
def test_inspect_rejects_invalid_or_extended_json(tmp_path: Path, mode: str) -> None:
    backend, _, _ = _backend(tmp_path, mode=mode)

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))

    assert captured.value.code is BackendErrorCode.INVALID_OUTPUT
    assert "not-json" not in str(captured.value)


def test_version_mismatch_fails_closed_before_inspection(tmp_path: Path) -> None:
    backend, _, argv_log = _backend(
        tmp_path,
        reported_version="0.4.0",
        expected_version="0.4.1",
    )

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))

    assert captured.value.code is BackendErrorCode.BINARY_VERSION_MISMATCH
    calls = [json.loads(line) for line in argv_log.read_text().splitlines()]
    assert calls == [["version"]]


def test_digest_mismatch_fails_before_executing_the_binary(tmp_path: Path) -> None:
    backend, _, argv_log = _backend(tmp_path, expected_digest="sha256:" + "0" * 64)

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))

    assert captured.value.code is BackendErrorCode.BINARY_DIGEST_MISMATCH
    assert not argv_log.exists()


def test_attested_command_uses_snapshot_when_configured_binary_is_replaced(
    tmp_path: Path,
) -> None:
    runner = _SwapAfterVersionRunner()
    backend, _, argv_log = _backend(tmp_path, runner=runner)
    runner.configured_binary = tmp_path / "sindook-fake"
    runner.replacement_log = tmp_path / "replacement-ran"

    inspection = asyncio.run(
        backend.inspect(BackendTarget(target_id="customer-export"))
    )

    assert inspection.target_id == "customer-export"
    calls = [json.loads(line) for line in argv_log.read_text().splitlines()]
    assert [call[0] for call in calls] == ["version", "inspect"]
    assert not runner.replacement_log.exists()

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))

    assert captured.value.code is BackendErrorCode.BINARY_DIGEST_MISMATCH
    assert not runner.replacement_log.exists()


def test_execute_uses_internal_argv_and_atomically_replaces_target(
    tmp_path: Path,
) -> None:
    backend, target_path, argv_log = _backend(tmp_path)
    original = target_path.read_bytes()
    original_mode = target_path.stat().st_mode & 0o777
    plan = _plan(backend, target_path)

    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    assert result.source_sha256 == "sha256:" + hashlib.sha256(original).hexdigest()
    assert result.result_sha256 == _sha256(target_path)
    assert result.plan_digest == plan.plan_digest
    assert target_path.read_bytes() == b"F" * 20 + original[20:]
    assert target_path.stat().st_mode & 0o777 == original_mode
    calls = [json.loads(line) for line in argv_log.read_text().splitlines()]
    rewrap = next(call for call in calls if call[0] == "rewrap")
    assert rewrap[0] == "rewrap"
    assert "-i" in rewrap and "-R" in rewrap and "-o" in rewrap and "-f" in rewrap
    assert "-deep" not in rewrap
    assert "old-user" not in rewrap and "new-user" not in rewrap


def test_concurrent_execute_commits_exactly_one_generation(tmp_path: Path) -> None:
    runner = _PauseFirstRewrapRunner()
    backend, target_path, argv_log = _backend(tmp_path, runner=runner)
    original = target_path.read_bytes()

    async def compete() -> tuple[
        BackendResult | BaseException,
        BackendResult | BaseException,
    ]:
        plan = await backend.plan(
            BackendTarget(target_id="customer-export", expected_generation=7),
            BackendChange(
                mode=RotationMode.FAST_REWRAP,
                desired_recipients=("new-user",),
                removed_recipients=("old-user",),
                policy_digest=_POLICY_DIGEST,
                current_generation=7,
                target_generation=8,
                expected_source_sha256=_sha256(target_path),
            ),
        )
        first = asyncio.create_task(backend.execute(plan, plan.plan_digest))
        await asyncio.wait_for(runner.rewrap_started.wait(), timeout=15)
        second = asyncio.create_task(backend.execute(plan, plan.plan_digest))
        await asyncio.sleep(0.1)
        runner.release_rewrap.set()
        return await asyncio.wait_for(
            asyncio.gather(first, second, return_exceptions=True),
            timeout=15,
        )

    outcomes = asyncio.run(compete())

    successes = [outcome for outcome in outcomes if isinstance(outcome, BackendResult)]
    failures = [outcome for outcome in outcomes if isinstance(outcome, BackendError)]
    assert len(successes) == 1
    assert len(failures) == 1
    assert successes[0].previous_generation == 7
    assert successes[0].new_generation == 8
    assert failures[0].code is BackendErrorCode.TARGET_CHANGED
    assert target_path.read_bytes() == b"F" * 20 + original[20:]
    calls = [json.loads(line) for line in argv_log.read_text().splitlines()]
    assert sum(call[0] == "rewrap" for call in calls) == 1


def test_execute_maps_exit_code_and_redacts_path_and_recipient(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path, mode="rewrap-failure")
    plan = _plan(backend, target_path)

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.OPERATION_FAILED
    message = str(captured.value)
    assert str(target_path) not in message
    assert "old-user" not in message
    assert "[REDACTED]" in message


def test_verify_checks_authorized_success_and_removed_failure(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path)
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    verification = asyncio.run(
        backend.verify(
            before,
            plan,
            result,
            [
                VerificationAssertion.AUTHORIZED_IDENTITY_CAN_DECRYPT,
                VerificationAssertion.REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY,
                VerificationAssertion.OUTPUT_VALIDATES,
                VerificationAssertion.PAYLOAD_IDENTITY_PRESERVED,
            ],
        )
    )

    assert verification.passed
    assert all(verification.assertions.values())
    assert verification.failures == ()


def test_fast_rewrap_rejects_changed_payload_before_replace(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path, mode="fast-corrupt")
    original = target_path.read_bytes()
    plan = _plan(backend, target_path)

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.INVALID_OUTPUT
    assert target_path.read_bytes() == original


def test_deep_rotation_proves_payload_change_and_plaintext_identity(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    original = target_path.read_bytes()
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path, mode=RotationMode.DEEP_ROTATE)

    result = asyncio.run(backend.execute(plan, plan.plan_digest))
    verified = asyncio.run(
        backend.verify(
            before,
            plan,
            result,
            [VerificationAssertion.PAYLOAD_IDENTITY_PRESERVED],
        )
    )

    assert result.mode is RotationMode.DEEP_ROTATE
    assert verified.passed
    assert target_path.read_bytes() != original
    assert target_path.read_bytes()[20:] != original[20:]


def test_serialized_deep_evidence_exposes_only_keyed_plaintext_tag(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    plan = _plan(backend, target_path, mode=RotationMode.DEEP_ROTATE)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    serialized_plan = plan.model_dump_json()
    serialized_result = result.model_dump_json()
    assert '"plaintext_hmac_sha256"' in serialized_plan
    assert '"plaintext_hmac_sha256"' in serialized_result
    assert '"plaintext_sha256"' not in serialized_plan
    assert '"plaintext_sha256"' not in serialized_result

    raw_plaintext_sha256 = (
        "sha256:"
        + hashlib.sha256(b"P" * plan.payload_evidence.plaintext_size).hexdigest()
    )
    assert plan.payload_evidence.plaintext_hmac_sha256 != raw_plaintext_sha256
    assert result.plaintext_hmac_sha256 != raw_plaintext_sha256


def test_deep_rotation_rejects_wrong_plaintext_before_replace(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path, mode="deep-corrupt")
    original = target_path.read_bytes()
    plan = _plan(backend, target_path, mode=RotationMode.DEEP_ROTATE)

    with pytest.raises(BackendError, match="logical plaintext") as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.INVALID_OUTPUT
    assert target_path.read_bytes() == original


def test_execute_rejects_tampered_plan_even_with_old_confirmation(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    plan = _plan(backend, target_path)
    tampered = plan.model_copy(update={"desired_recipients": ("new-user", "old-user")})

    with pytest.raises(BackendError, match="canonical digest") as captured:
        asyncio.run(backend.execute(tampered, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.CONFIGURATION


def test_execute_rejects_recipient_key_swap_after_approval(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path)
    original = target_path.read_bytes()
    plan = _plan(backend, target_path)
    public_key = tmp_path / "credentials" / "new.pub"
    public_key.write_text("sindookpk1:CCCC\n", encoding="ascii")

    with pytest.raises(BackendError, match="public key changed") as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.TARGET_CHANGED
    assert target_path.read_bytes() == original


@pytest.mark.parametrize("phase", ["plan", "execute"])
def test_swapped_identity_is_rejected_before_mutation(
    tmp_path: Path,
    phase: str,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    original = target_path.read_bytes()
    plan = _plan(backend, target_path) if phase == "execute" else None
    new_identity = tmp_path / "credentials" / "new.key"
    new_identity.write_text("old-user-identity\n", encoding="ascii")

    with pytest.raises(BackendError, match="identity does not match") as captured:
        if plan is None:
            _plan(backend, target_path)
        else:
            asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.CONFIGURATION
    assert target_path.read_bytes() == original


def test_retained_desired_identity_must_verify_before_commit(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path)
    original = target_path.read_bytes()
    plan = _plan(
        backend,
        target_path,
        desired_recipients=("new-user", "old-user"),
        removed_recipients=(),
    )

    with pytest.raises(BackendError, match="desired identity") as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.INVALID_OUTPUT
    assert target_path.read_bytes() == original


def test_unlock_identity_reconciles_after_removed_rotation(tmp_path: Path) -> None:
    backend, target_path, argv_log = _backend(tmp_path)
    first = _plan(backend, target_path, generation=7)
    asyncio.run(backend.execute(first, first.plan_digest))
    second = _plan(backend, target_path, generation=8)
    asyncio.run(backend.execute(second, second.plan_digest))

    calls = [json.loads(line) for line in argv_log.read_text().splitlines()]
    rewrap_calls = [call for call in calls if call[0] == "rewrap"]
    second_identity = rewrap_calls[-1][rewrap_calls[-1].index("-i") + 1]
    assert second_identity.endswith("identity-new-user.snapshot")


def test_candidate_authorized_failure_does_not_replace_target(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path, mode="candidate-auth-failure")
    original = target_path.read_bytes()
    plan = _plan(backend, target_path)

    with pytest.raises(BackendError, match="authorized decrypt") as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.INVALID_OUTPUT
    assert target_path.read_bytes() == original


def test_deep_rotation_rejects_unchanged_payload_region(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path, mode="deep-unchanged")
    original = target_path.read_bytes()
    plan = _plan(backend, target_path, mode=RotationMode.DEEP_ROTATE)

    with pytest.raises(BackendError, match="did not change") as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.INVALID_OUTPUT
    assert target_path.read_bytes() == original


def test_plan_fails_closed_for_armored_payload_boundary(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path, mode="armored")

    with pytest.raises(BackendError, match="payload boundaries") as captured:
        _plan(backend, target_path)

    assert captured.value.code is BackendErrorCode.UNSUPPORTED_ASSERTION


def test_plan_requires_verifiable_desired_and_removed_identities(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path, new_identity=False)
    with pytest.raises(BackendError, match="desired recipient"):
        _plan(backend, target_path)

    other_root = tmp_path / "other"
    other_root.mkdir(mode=0o700)
    backend, target_path, _ = _backend(
        other_root,
        old_identity=False,
        unlock_identity_id="new-user",
    )
    with pytest.raises(BackendError, match="removed recipient"):
        _plan(backend, target_path)


def test_supplied_or_confirmation_digest_mismatch_is_rejected(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path)
    target = BackendTarget(target_id="customer-export", expected_generation=7)
    change = BackendChange(
        mode=RotationMode.FAST_REWRAP,
        desired_recipients=("new-user",),
        removed_recipients=("old-user",),
        policy_digest=_POLICY_DIGEST,
        current_generation=7,
        target_generation=8,
        expected_source_sha256=_sha256(target_path),
    )
    wrong = "sha256:" + "9" * 64
    with pytest.raises(BackendError, match="supplied plan digest"):
        asyncio.run(backend.plan(target, change, plan_digest=wrong))

    plan = asyncio.run(backend.plan(target, change))
    with pytest.raises(BackendError, match="confirmation token"):
        asyncio.run(backend.execute(plan, wrong))


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        ("timeout", BackendErrorCode.BACKEND_TIMEOUT),
        ("output-flood", BackendErrorCode.OUTPUT_LIMIT_EXCEEDED),
    ],
)
def test_adapter_maps_timeout_and_output_bounds(
    tmp_path: Path,
    mode: str,
    code: BackendErrorCode,
) -> None:
    runner = ProcessRunner(
        ProcessLimits(
            timeout_seconds=0.08 if mode == "timeout" else 2,
            terminate_grace_seconds=0.05,
            max_stdout_bytes=128,
            max_stderr_bytes=128,
        )
    )
    backend, _, _ = _backend(tmp_path, mode=mode, runner=runner)

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))

    assert captured.value.code is code


def test_verification_result_cannot_contradict_its_assertions() -> None:
    with pytest.raises(ValidationError, match="aggregate assertion"):
        VerificationResult(
            backend="sindook",
            target_id="customer-export",
            passed=True,
            assertions={VerificationAssertion.OUTPUT_VALIDATES: False},
            failures=(),
        )


def test_backend_target_rejects_paths() -> None:
    with pytest.raises(ValidationError):
        BackendTarget(target_id="../../untrusted/file")


@pytest.mark.parametrize(
    ("target_permissions", "public_key_permissions"),
    [(0o660, 0o644), (0o640, 0o666)],
)
def test_manifest_rejects_writable_target_or_public_key(
    tmp_path: Path,
    target_permissions: int,
    public_key_permissions: int,
) -> None:
    with pytest.raises(ValueError, match="writable"):
        _backend(
            tmp_path,
            target_permissions=target_permissions,
            public_key_permissions=public_key_permissions,
        )


@pytest.mark.parametrize(
    "mode",
    [
        "inspect-failure",
        "size-mismatch",
        "bad-header",
        "duplicate-json",
        "root-json",
    ],
)
def test_inspect_fails_closed_on_backend_or_schema_inconsistency(
    tmp_path: Path,
    mode: str,
) -> None:
    backend, _, _ = _backend(tmp_path, mode=mode)
    with pytest.raises(BackendError):
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))


def test_plan_rejects_generation_unknown_recipient_source_and_empty_payload(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    base = BackendChange(
        mode=RotationMode.FAST_REWRAP,
        desired_recipients=("new-user",),
        removed_recipients=("old-user",),
        policy_digest=_POLICY_DIGEST,
        current_generation=7,
        target_generation=8,
        expected_source_sha256=_sha256(target_path),
    )
    with pytest.raises(BackendError, match="generation"):
        asyncio.run(
            backend.plan(
                BackendTarget(target_id="customer-export", expected_generation=6),
                base,
            )
        )
    unknown = base.model_copy(update={"desired_recipients": ("unknown-user",)})
    with pytest.raises(BackendError, match="unknown recipient"):
        asyncio.run(backend.plan(BackendTarget(target_id="customer-export"), unknown))
    changed = base.model_copy(update={"expected_source_sha256": "sha256:" + "8" * 64})
    with pytest.raises(BackendError, match="approved source"):
        asyncio.run(backend.plan(BackendTarget(target_id="customer-export"), changed))

    empty_root = tmp_path / "empty"
    empty_root.mkdir(mode=0o700)
    empty_backend, empty_target, _ = _backend(empty_root, mode="empty-payload")
    with pytest.raises(BackendError, match="payload region"):
        _plan(empty_backend, empty_target)


def test_verify_rejects_empty_assertions_and_reports_unobservable_set(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    with pytest.raises(BackendError, match="at least one"):
        asyncio.run(backend.verify(before, plan, result, []))
    verification = asyncio.run(
        backend.verify(
            before,
            plan,
            result,
            [VerificationAssertion.RECIPIENT_SET_MATCHES_PLAN],
        )
    )
    assert not verification.passed
    assert "does not expose recipient identities" in verification.failures[0]


def test_pin_and_binary_permissions_validation(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="semantic version"):
        SindookPin("latest", _COMMIT, "0" * 64)
    with pytest.raises(ValueError, match="Git commit"):
        SindookPin("0.4.0", "bad", "0" * 64)
    with pytest.raises(ValueError, match="SHA-256"):
        SindookPin("0.4.0", _COMMIT, "bad")
    with pytest.raises(ValueError, match="binary"):
        _backend(tmp_path, binary_permissions=0o722)


@pytest.mark.parametrize("key_length", [31, 33])
def test_verification_hmac_key_must_be_exactly_32_bytes(
    tmp_path: Path,
    key_length: int,
) -> None:
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        _backend(tmp_path, verification_hmac_key_bytes=b"K" * key_length)


def test_dirty_version_and_unknown_target_fail_closed(tmp_path: Path) -> None:
    backend, _, _ = _backend(tmp_path, mode="dirty-version")
    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    assert captured.value.code is BackendErrorCode.BINARY_VERSION_MISMATCH

    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    backend, _, _ = _backend(other)
    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="missing-target")))
    assert captured.value.code is BackendErrorCode.TARGET_NOT_FOUND


@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("candidate-armored", "payload boundary"),
        ("candidate-format", "format or logical length"),
        ("unchanged-output", "full ciphertext"),
        ("removed-still-works", "removed identity"),
        ("delete-output", "output disappeared"),
    ],
)
def test_candidate_preflight_failure_preserves_source(
    tmp_path: Path,
    mode: str,
    message: str,
) -> None:
    backend, target_path, _ = _backend(tmp_path, mode=mode)
    original = target_path.read_bytes()
    plan = _plan(backend, target_path)

    with pytest.raises(BackendError, match=message):
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert target_path.read_bytes() == original


def test_execute_rechecks_source_and_backend_plan_fields(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path)
    plan = _plan(backend, target_path)

    wrong_backend = plan.model_copy(update={"backend": "other"})
    with pytest.raises(BackendError, match="different backend"):
        asyncio.run(backend.execute(wrong_backend, plan.plan_digest))
    with pytest.raises(BackendError, match="canonical digest"):
        asyncio.run(backend.execute(plan, None))  # type: ignore[arg-type]

    wrong_pin = _retag(plan, backend_binary_sha256="sha256:" + "1" * 64)
    with pytest.raises(BackendError, match="backend pin"):
        asyncio.run(backend.execute(wrong_pin, wrong_pin.plan_digest))

    target_path.write_bytes(target_path.read_bytes() + b"changed")
    with pytest.raises(BackendError, match="changed after planning"):
        asyncio.run(backend.execute(plan, plan.plan_digest))


def test_verify_rejects_mismatched_inputs_and_changed_committed_target(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    wrong_before = before.model_copy(update={"backend": "other"})
    with pytest.raises(BackendError, match="different backend"):
        asyncio.run(
            backend.verify(
                wrong_before,
                plan,
                result,
                [VerificationAssertion.OUTPUT_VALIDATES],
            )
        )
    wrong_source = before.model_copy(update={"ciphertext_sha256": "sha256:" + "4" * 64})
    with pytest.raises(BackendError, match="approved plan"):
        asyncio.run(
            backend.verify(
                wrong_source,
                plan,
                result,
                [VerificationAssertion.OUTPUT_VALIDATES],
            )
        )

    target_path.write_bytes(target_path.read_bytes() + b"changed")
    with pytest.raises(BackendError, match="changed after execution"):
        asyncio.run(
            backend.verify(
                before,
                plan,
                result,
                [VerificationAssertion.OUTPUT_VALIDATES],
            )
        )


def test_execute_rejects_inconsistent_bound_evidence_before_mutation(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    original = target_path.read_bytes()
    plan = _plan(backend, target_path)

    bad_payload = plan.payload_evidence.model_copy(
        update={"payload_sha256": "sha256:" + "7" * 64}
    )
    rebound = _retag(plan, payload_evidence=bad_payload)
    with pytest.raises(BackendError, match="payload region changed"):
        asyncio.run(backend.execute(rebound, rebound.plan_digest))

    no_unlock = _retag(plan, current_unlock_recipient="missing-user")
    with pytest.raises(BackendError, match="unlock identity"):
        asyncio.run(backend.execute(no_unlock, no_unlock.plan_digest))

    deep = _plan(backend, target_path, mode=RotationMode.DEEP_ROTATE)
    no_plaintext = deep.payload_evidence.model_copy(
        update={"plaintext_hmac_sha256": None}
    )
    deep = _retag(deep, payload_evidence=no_plaintext)
    with pytest.raises(BackendError, match="plaintext identity evidence"):
        asyncio.run(backend.execute(deep, deep.plan_digest))
    assert target_path.read_bytes() == original


def test_verify_rejects_forged_or_contradictory_evidence(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    no_authorized = result.model_copy(update={"desired_recipients": ()})
    with pytest.raises(BackendError, match="approved plan"):
        asyncio.run(
            backend.verify(
                before,
                plan,
                no_authorized,
                [VerificationAssertion.AUTHORIZED_IDENTITY_CAN_DECRYPT],
            )
        )

    no_removed = result.model_copy(update={"removed_recipients": ()})
    with pytest.raises(BackendError, match="approved plan"):
        asyncio.run(
            backend.verify(
                before,
                plan,
                no_removed,
                [VerificationAssertion.REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY],
            )
        )

    contradictory = result.model_copy(
        update={"result_payload_sha256": "sha256:" + "6" * 64}
    )
    payload = asyncio.run(
        backend.verify(
            before,
            plan,
            contradictory,
            [VerificationAssertion.PAYLOAD_IDENTITY_PRESERVED],
        )
    )
    assert not payload.passed

    still_authorized = result.model_copy(update={"removed_recipients": ("new-user",)})
    with pytest.raises(BackendError, match="approved plan"):
        asyncio.run(
            backend.verify(
                before,
                plan,
                still_authorized,
                [VerificationAssertion.REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY],
            )
        )


def test_verify_binds_schema_valid_result_to_approved_plan(tmp_path: Path) -> None:
    backend, target_path, _ = _backend(tmp_path)
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    forged_payload = result.model_dump()
    forged_payload["removed_recipients"] = ()
    forged_payload["recipient_key_pins"] = tuple(
        pin
        for pin in result.recipient_key_pins
        if pin.recipient_id in result.desired_recipients
    )
    forged = BackendResult.model_validate(forged_payload)

    with pytest.raises(BackendError, match="approved plan"):
        asyncio.run(
            backend.verify(
                before,
                plan,
                forged,
                [VerificationAssertion.REMOVED_IDENTITY_CANNOT_DECRYPT_CURRENT_COPY],
            )
        )


def test_verify_rejects_noncanonical_plan_and_result_plan_digest(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    noncanonical_plan = plan.model_copy(update={"policy_digest": "sha256:" + "9" * 64})
    with pytest.raises(BackendError, match="not canonical"):
        asyncio.run(
            backend.verify(
                before,
                noncanonical_plan,
                result,
                [VerificationAssertion.OUTPUT_VALIDATES],
            )
        )

    wrong_plan_digest = result.model_copy(update={"plan_digest": "sha256:" + "9" * 64})
    with pytest.raises(BackendError, match="approved plan"):
        asyncio.run(
            backend.verify(
                before,
                plan,
                wrong_plan_digest,
                [VerificationAssertion.OUTPUT_VALIDATES],
            )
        )


def test_unchanged_result_is_invalid_even_if_validation_is_bypassed(
    tmp_path: Path,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    before = asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    plan = _plan(backend, target_path)
    result = asyncio.run(backend.execute(plan, plan.plan_digest))

    unchanged_payload = result.model_dump()
    unchanged_payload["result_sha256"] = unchanged_payload["source_sha256"]
    with pytest.raises(ValidationError, match="full ciphertext"):
        BackendResult.model_validate(unchanged_payload)

    unchanged = result.model_copy(update={"result_sha256": result.source_sha256})
    with pytest.raises(BackendError, match="approved plan"):
        asyncio.run(
            backend.verify(
                before,
                plan,
                unchanged,
                [VerificationAssertion.OUTPUT_VALIDATES],
            )
        )


def test_execute_rechecks_target_inside_atomic_replace_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend, target_path, _ = _backend(tmp_path)
    plan = _plan(backend, target_path)
    original_replace = sindook_module._durably_replace

    def mutate_then_replace(
        output: Path,
        target: Path,
        mode: int,
        *,
        expected_target_snapshot,
        expected_target_sha256: str,
    ) -> None:
        target.write_bytes(target.read_bytes() + b"external-change")
        original_replace(
            output,
            target,
            mode,
            expected_target_snapshot=expected_target_snapshot,
            expected_target_sha256=expected_target_sha256,
        )

    monkeypatch.setattr(sindook_module, "_durably_replace", mutate_then_replace)

    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.execute(plan, plan.plan_digest))

    assert captured.value.code is BackendErrorCode.TARGET_CHANGED
    assert target_path.read_bytes().endswith(b"external-change")


def test_version_failure_and_malformed_public_key_fail_closed(tmp_path: Path) -> None:
    backend, _, _ = _backend(tmp_path, mode="version-failure")
    with pytest.raises(BackendError) as captured:
        asyncio.run(backend.inspect(BackendTarget(target_id="customer-export")))
    assert captured.value.code is BackendErrorCode.OPERATION_FAILED

    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    backend, target_path, _ = _backend(other)
    public_key = other / "credentials" / "new.pub"
    public_key.write_text("not-a-sindook-key\n", encoding="ascii")
    with pytest.raises(BackendError, match="exactly one"):
        _plan(backend, target_path)
