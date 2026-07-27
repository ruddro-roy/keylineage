"""Bounded, shell-free process execution for backend adapters."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import re
import signal
import stat
import time
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Generic, TypeVar

_MAX_CAPTURE_BYTES = 1024 * 1024
_MAX_TIMEOUT_SECONDS = 300.0
_MAX_HASHED_STDOUT_BYTES = 1024 * 1024 * 1024
_SAFE_ENVIRONMENT_KEYS = frozenset({"LANG", "LC_ALL", "PATH", "TMPDIR", "TZ"})
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
_CONTROL_CHARACTER_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_UNIX_PATH_RE = re.compile(r"(?<![A-Za-z0-9])/(?:[^\s\x00\"'<>]+/?)+")
_WINDOWS_PATH_RE = re.compile(r"(?i)(?<![A-Za-z0-9])[A-Z]:\\(?:[^\s\x00\"'<>]+\\?)+")
_SINDOOK_KEY_RE = re.compile(r"sindook(?:pk|sk)1:[A-Za-z0-9_+/=-]+")


class ProcessRunnerError(RuntimeError):
    """Base class for safe process-runner failures."""


class ProcessLaunchError(ProcessRunnerError):
    """The configured executable could not be started."""


class ProcessTimeoutError(ProcessRunnerError):
    """The process group exceeded its execution deadline."""


class ProcessOutputLimitError(ProcessRunnerError):
    """A process stream exceeded its configured capture bound."""

    def __init__(self, stream_name: str) -> None:
        self.stream_name = stream_name
        super().__init__(f"backend {stream_name} exceeded its capture limit")


@dataclass(frozen=True, slots=True)
class ProcessLimits:
    timeout_seconds: float = 30.0
    terminate_grace_seconds: float = 1.0
    max_stdout_bytes: int = 64 * 1024
    max_stderr_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        if isinstance(self.timeout_seconds, bool) or not (
            0 < self.timeout_seconds <= _MAX_TIMEOUT_SECONDS
        ):
            raise ValueError("timeout_seconds must be between 0 and 300")
        if isinstance(self.terminate_grace_seconds, bool) or not (
            0 < self.terminate_grace_seconds <= 10
        ):
            raise ValueError("terminate_grace_seconds must be between 0 and 10")
        for name, value in (
            ("max_stdout_bytes", self.max_stdout_bytes),
            ("max_stderr_bytes", self.max_stderr_bytes),
        ):
            if isinstance(value, bool) or not 0 < value <= _MAX_CAPTURE_BYTES:
                raise ValueError(f"{name} must be between 1 and {_MAX_CAPTURE_BYTES}")


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float


@dataclass(frozen=True, slots=True)
class ProcessHashResult:
    returncode: int
    stdout_sha256: str
    stdout_bytes: int
    stderr: str
    duration_seconds: float


_StdoutResult = TypeVar("_StdoutResult")


@dataclass(frozen=True, slots=True)
class _RawProcessResult(Generic[_StdoutResult]):
    returncode: int
    stdout: _StdoutResult
    stderr: bytes
    duration_seconds: float


class _RawOutputLimitError(Exception):
    def __init__(self, stream_name: str) -> None:
        self.stream_name = stream_name


def redact_process_text(text: str, sensitive_values: Sequence[str] = ()) -> str:
    """Remove configured identifiers, paths, keys, and terminal controls."""

    sanitized = _ANSI_ESCAPE_RE.sub("", text)
    sanitized = _CONTROL_CHARACTER_RE.sub("?", sanitized)
    for value in sorted(
        {item for item in sensitive_values if item}, key=len, reverse=True
    ):
        sanitized = sanitized.replace(value, "[REDACTED]")
    sanitized = _SINDOOK_KEY_RE.sub("[REDACTED_KEY]", sanitized)
    sanitized = _WINDOWS_PATH_RE.sub("[REDACTED_PATH]", sanitized)
    return _UNIX_PATH_RE.sub("[REDACTED_PATH]", sanitized)


class ProcessRunner:
    """Run one configured executable without a shell or inherited environment."""

    def __init__(
        self,
        limits: ProcessLimits | None = None,
        *,
        environment: Mapping[str, str] | None = None,
    ) -> None:
        self._limits = limits or ProcessLimits()
        supplied_environment = dict(environment or {})
        unknown = supplied_environment.keys() - _SAFE_ENVIRONMENT_KEYS
        if unknown:
            raise ValueError("process environment contains a non-allowlisted key")
        if any(
            "\x00" in key or "\x00" in value
            for key, value in supplied_environment.items()
        ):
            raise ValueError("process environment contains a NUL byte")
        self._environment = {
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            **supplied_environment,
        }

    @property
    def limits(self) -> ProcessLimits:
        return self._limits

    async def run(
        self,
        executable: Path,
        argv: Sequence[str],
        *,
        cwd: Path,
        sensitive_values: Sequence[str] = (),
    ) -> ProcessResult:
        executable_path = self._validated_executable(executable)
        working_directory = self._validated_working_directory(cwd)
        arguments = self._validated_arguments(argv)
        raw = await self._execute(
            executable_path,
            arguments,
            working_directory,
            lambda stream: self._read_bounded(
                stream,
                self._limits.max_stdout_bytes,
                "stdout",
            ),
        )
        stdout = raw.stdout.decode("utf-8", errors="replace")
        stderr = raw.stderr.decode("utf-8", errors="replace")
        return ProcessResult(
            returncode=raw.returncode,
            stdout=redact_process_text(stdout, sensitive_values),
            stderr=redact_process_text(stderr, sensitive_values),
            duration_seconds=raw.duration_seconds,
        )

    async def run_stdout_sha256(
        self,
        executable: Path,
        argv: Sequence[str],
        *,
        cwd: Path,
        expected_stdout_bytes: int,
        sensitive_values: Sequence[str] = (),
    ) -> ProcessHashResult:
        """Hash stdout while streaming it, without retaining plaintext bytes."""

        if isinstance(expected_stdout_bytes, bool) or not (
            0 <= expected_stdout_bytes <= _MAX_HASHED_STDOUT_BYTES
        ):
            raise ValueError("expected_stdout_bytes exceeds the hash-only bound")
        executable_path = self._validated_executable(executable)
        working_directory = self._validated_working_directory(cwd)
        arguments = self._validated_arguments(argv)
        raw = await self._execute(
            executable_path,
            arguments,
            working_directory,
            lambda stream: self._hash_bounded_stdout(
                stream,
                expected_stdout_bytes,
            ),
        )
        digest, byte_count = raw.stdout
        stderr = raw.stderr.decode("utf-8", errors="replace")
        return ProcessHashResult(
            returncode=raw.returncode,
            stdout_sha256=digest,
            stdout_bytes=byte_count,
            stderr=redact_process_text(stderr, sensitive_values),
            duration_seconds=raw.duration_seconds,
        )

    async def _execute(
        self,
        executable: Path,
        arguments: tuple[str, ...],
        working_directory: Path,
        stdout_consumer: Callable[
            [asyncio.StreamReader], Coroutine[Any, Any, _StdoutResult]
        ],
    ) -> _RawProcessResult[_StdoutResult]:
        environment = dict(self._environment)
        environment["TMPDIR"] = str(working_directory)
        started_at = time.monotonic()
        try:
            process = await asyncio.create_subprocess_exec(
                str(executable),
                *arguments,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(working_directory),
                env=environment,
                start_new_session=os.name == "posix",
            )
        except (OSError, ValueError) as exc:
            raise ProcessLaunchError(
                "configured backend executable could not start"
            ) from exc

        if process.stdout is None or process.stderr is None:
            await self._terminate_process_group(process)
            raise ProcessLaunchError("backend process pipes were not created")

        stdout_task: asyncio.Task[_StdoutResult] = asyncio.create_task(
            stdout_consumer(process.stdout)
        )
        stderr_task = asyncio.create_task(
            self._read_bounded(
                process.stderr,
                self._limits.max_stderr_bytes,
                "stderr",
            )
        )
        wait_task = asyncio.create_task(process.wait())
        tasks = (wait_task, stdout_task, stderr_task)
        try:
            _, stdout_result, stderr_bytes = await asyncio.wait_for(
                asyncio.gather(*tasks),
                timeout=self._limits.timeout_seconds,
            )
        except TimeoutError as exc:
            await self._terminate_process_group(process)
            await self._cancel_tasks(tasks)
            raise ProcessTimeoutError("backend process exceeded its deadline") from exc
        except _RawOutputLimitError as exc:
            await self._terminate_process_group(process)
            await self._cancel_tasks(tasks)
            raise ProcessOutputLimitError(exc.stream_name) from exc
        except BaseException:
            await self._terminate_process_group(process)
            await self._cancel_tasks(tasks)
            raise

        returncode = process.returncode
        if returncode is None:  # pragma: no cover - wait_task completed above
            await self._terminate_process_group(process)
            raise ProcessRunnerError("backend process did not report an exit status")
        return _RawProcessResult(
            returncode=returncode,
            stdout=stdout_result,
            stderr=stderr_bytes,
            duration_seconds=time.monotonic() - started_at,
        )

    @staticmethod
    def _validated_arguments(argv: Sequence[str]) -> tuple[str, ...]:
        arguments = tuple(argv)
        if any(not isinstance(arg, str) or "\x00" in arg for arg in arguments):
            raise ValueError("process arguments must be NUL-free strings")
        return arguments

    @staticmethod
    def _validated_executable(executable: Path) -> Path:
        if not executable.is_absolute():
            raise ValueError("backend executable path must be absolute")
        try:
            resolved = executable.resolve(strict=True)
            mode = resolved.stat().st_mode
        except OSError as exc:
            raise ProcessLaunchError(
                "configured backend executable is unavailable"
            ) from exc
        if not stat.S_ISREG(mode) or not os.access(resolved, os.X_OK):
            raise ProcessLaunchError("configured backend executable is not executable")
        return resolved

    @staticmethod
    def _validated_working_directory(cwd: Path) -> Path:
        if not cwd.is_absolute():
            raise ValueError("backend working directory must be absolute")
        try:
            resolved = cwd.resolve(strict=True)
            mode = resolved.stat().st_mode
        except OSError as exc:
            raise ProcessLaunchError(
                "backend working directory is unavailable"
            ) from exc
        if not stat.S_ISDIR(mode):
            raise ProcessLaunchError("backend working directory is not a directory")
        if stat.S_IMODE(mode) & 0o077:
            raise ProcessLaunchError(
                "backend working directory permissions are too broad"
            )
        return resolved

    @staticmethod
    async def _read_bounded(
        stream: asyncio.StreamReader,
        limit: int,
        stream_name: str,
    ) -> bytes:
        captured = bytearray()
        while True:
            chunk = await stream.read(min(16 * 1024, limit + 1))
            if not chunk:
                return bytes(captured)
            remaining = limit - len(captured)
            if len(chunk) > remaining:
                raise _RawOutputLimitError(stream_name)
            captured.extend(chunk)

    @staticmethod
    async def _hash_bounded_stdout(
        stream: asyncio.StreamReader,
        expected_bytes: int,
    ) -> tuple[str, int]:
        digest = hashlib.sha256()
        byte_count = 0
        while True:
            chunk = await stream.read(64 * 1024)
            if not chunk:
                return f"sha256:{digest.hexdigest()}", byte_count
            byte_count += len(chunk)
            if byte_count > expected_bytes:
                raise _RawOutputLimitError("stdout")
            digest.update(chunk)

    async def _terminate_process_group(
        self,
        process: asyncio.subprocess.Process,
    ) -> None:
        if os.name == "posix":
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGTERM)
        elif process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.terminate()

        if process.returncode is not None:
            return
        try:
            await asyncio.wait_for(
                process.wait(),
                timeout=self._limits.terminate_grace_seconds,
            )
            return
        except TimeoutError:
            pass

        if os.name == "posix":
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGKILL)
        else:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
        with contextlib.suppress(ProcessLookupError):
            await process.wait()

    @staticmethod
    async def _cancel_tasks(tasks: Sequence[asyncio.Task[object]]) -> None:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


__all__ = [
    "ProcessHashResult",
    "ProcessLaunchError",
    "ProcessLimits",
    "ProcessOutputLimitError",
    "ProcessResult",
    "ProcessRunner",
    "ProcessRunnerError",
    "ProcessTimeoutError",
    "redact_process_text",
]
