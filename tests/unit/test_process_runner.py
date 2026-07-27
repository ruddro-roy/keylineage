from __future__ import annotations

import asyncio
import hashlib
import time
from pathlib import Path

import pytest

from keylineage.backends.process import (
    ProcessLaunchError,
    ProcessLimits,
    ProcessOutputLimitError,
    ProcessRunner,
    ProcessTimeoutError,
)


def _executable(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "fake-backend"
    path.write_text(f"#!/bin/sh\nset -eu\n{body}\n", encoding="utf-8")
    path.chmod(0o700)
    return path


def _private(path: Path) -> Path:
    path.chmod(0o700)
    return path


def test_runner_passes_argv_without_shell_interpolation(tmp_path: Path) -> None:
    executable = _executable(tmp_path, "printf '%s\\n' \"$1\"")
    token = "$(printf injected); still-one-argument"

    result = asyncio.run(
        ProcessRunner().run(
            executable,
            (token,),
            cwd=_private(tmp_path),
        )
    )

    assert result.returncode == 0
    assert result.stdout == token + "\n"


def test_runner_uses_devnull_for_stdin_and_minimal_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable = _executable(
        tmp_path,
        "if read -r line; then exit 9; fi\n"
        'printf \'%s:%s:%s\\n\' "${KEYLINEAGE_TEST_SECRET-unset}" "$LANG" "$LC_ALL"',
    )
    monkeypatch.setenv("KEYLINEAGE_TEST_SECRET", "must-not-leak")

    result = asyncio.run(ProcessRunner().run(executable, (), cwd=_private(tmp_path)))

    assert result.returncode == 0
    assert result.stdout == "unset:C:C\n"


def test_runner_terminates_the_process_group_on_timeout(tmp_path: Path) -> None:
    sentinel = tmp_path / "escaped-child"
    executable = _executable(
        tmp_path,
        '(/bin/sleep 0.35; printf child > "$1") &\n/bin/sleep 5',
    )
    runner = ProcessRunner(
        ProcessLimits(timeout_seconds=0.08, terminate_grace_seconds=0.05)
    )

    with pytest.raises(ProcessTimeoutError, match="deadline"):
        asyncio.run(
            runner.run(
                executable,
                (str(sentinel),),
                cwd=_private(tmp_path),
            )
        )

    time.sleep(0.45)
    assert not sentinel.exists()


def test_runner_stops_on_bounded_output(tmp_path: Path) -> None:
    executable = _executable(
        tmp_path,
        'i=0\nwhile [ "$i" -lt 1000 ]; do printf x; i=$((i + 1)); done',
    )
    runner = ProcessRunner(ProcessLimits(max_stdout_bytes=64, max_stderr_bytes=64))

    with pytest.raises(ProcessOutputLimitError, match="stdout") as captured:
        asyncio.run(runner.run(executable, (), cwd=_private(tmp_path)))

    assert captured.value.stream_name == "stdout"


def test_runner_redacts_paths_recipient_ids_and_key_material(tmp_path: Path) -> None:
    secret_path = tmp_path / "private" / "alice.key"
    recipient_id = "alice-growth-v1"
    executable = _executable(
        tmp_path,
        'printf \'%s %s sindooksk1:TOPSECRET\\n\' "$1" "$2"\n'
        'printf \'%s %s\\n\' "$1" "$2" >&2',
    )

    result = asyncio.run(
        ProcessRunner().run(
            executable,
            (str(secret_path), recipient_id),
            cwd=_private(tmp_path),
            sensitive_values=(str(secret_path), recipient_id),
        )
    )

    combined = result.stdout + result.stderr
    assert str(secret_path) not in combined
    assert recipient_id not in combined
    assert "TOPSECRET" not in combined
    assert "[REDACTED]" in combined
    assert "[REDACTED_KEY]" in combined


def test_runner_rejects_non_allowlisted_environment() -> None:
    with pytest.raises(ValueError, match="non-allowlisted"):
        ProcessRunner(environment={"AWS_SECRET_ACCESS_KEY": "secret"})


def test_runner_hashes_binary_stdout_without_retaining_it(tmp_path: Path) -> None:
    plaintext = bytes.fromhex("62696e61727900706c61696e74657874ff")
    executable = _executable(
        tmp_path,
        "printf 'binary\\000plaintext\\377'",
    )

    result = asyncio.run(
        ProcessRunner().run_stdout_sha256(
            executable,
            (),
            cwd=_private(tmp_path),
            expected_stdout_bytes=len(plaintext),
        )
    )

    assert result.returncode == 0
    assert result.stdout_bytes == len(plaintext)
    assert result.stdout_sha256 == "sha256:" + hashlib.sha256(plaintext).hexdigest()
    assert not hasattr(result, "stdout")


def test_hash_only_runner_enforces_approved_plaintext_length(tmp_path: Path) -> None:
    executable = _executable(tmp_path, "printf 'too-long'")

    with pytest.raises(ProcessOutputLimitError, match="stdout"):
        asyncio.run(
            ProcessRunner().run_stdout_sha256(
                executable,
                (),
                cwd=_private(tmp_path),
                expected_stdout_bytes=3,
            )
        )


def test_runner_bounds_stderr_separately(tmp_path: Path) -> None:
    executable = _executable(
        tmp_path,
        'i=0\nwhile [ "$i" -lt 1000 ]; do printf x >&2; i=$((i + 1)); done',
    )
    runner = ProcessRunner(ProcessLimits(max_stdout_bytes=64, max_stderr_bytes=64))

    with pytest.raises(ProcessOutputLimitError) as captured:
        asyncio.run(runner.run(executable, (), cwd=_private(tmp_path)))

    assert captured.value.stream_name == "stderr"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout_seconds": 0},
        {"timeout_seconds": 301},
        {"terminate_grace_seconds": 0},
        {"max_stdout_bytes": 0},
        {"max_stderr_bytes": 1024 * 1024 + 1},
    ],
)
def test_process_limits_reject_unsafe_bounds(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        ProcessLimits(**kwargs)


def test_runner_rejects_insecure_workdir_and_unexecutable_file(
    tmp_path: Path,
) -> None:
    executable = _executable(tmp_path, "exit 0")
    tmp_path.chmod(0o755)
    with pytest.raises(ProcessLaunchError, match="permissions are too broad"):
        asyncio.run(ProcessRunner().run(executable, (), cwd=tmp_path))

    tmp_path.chmod(0o700)
    executable.chmod(0o600)
    with pytest.raises(ProcessLaunchError, match="not executable"):
        asyncio.run(ProcessRunner().run(executable, (), cwd=tmp_path))


def test_runner_rejects_invalid_paths_arguments_and_hash_bounds(
    tmp_path: Path,
) -> None:
    executable = _executable(tmp_path, "exit 0")
    runner = ProcessRunner()
    assert runner.limits.timeout_seconds == 30

    with pytest.raises(ValueError, match="NUL-free"):
        asyncio.run(runner.run(executable, ("bad\x00arg",), cwd=_private(tmp_path)))
    with pytest.raises(ValueError, match="absolute"):
        asyncio.run(runner.run(Path("relative"), (), cwd=tmp_path))
    with pytest.raises(ProcessLaunchError, match="unavailable"):
        asyncio.run(runner.run(tmp_path / "missing", (), cwd=tmp_path))
    with pytest.raises(ValueError, match="working directory"):
        asyncio.run(runner.run(executable, (), cwd=Path("relative")))
    with pytest.raises(ProcessLaunchError, match="working directory is unavailable"):
        asyncio.run(runner.run(executable, (), cwd=tmp_path / "missing-dir"))
    with pytest.raises(ValueError, match="hash-only bound"):
        asyncio.run(
            runner.run_stdout_sha256(
                executable,
                (),
                cwd=tmp_path,
                expected_stdout_bytes=-1,
            )
        )


def test_runner_rejects_nul_environment_value() -> None:
    with pytest.raises(ValueError, match="NUL"):
        ProcessRunner(environment={"PATH": "bad\x00path"})
