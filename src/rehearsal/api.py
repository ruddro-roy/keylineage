"""Local judge API exposing real Rehearsal execution and approval state."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from rehearsal.context import (
    ConnectionSettings,
    ContextProvider,
    DataHubContextProvider,
    FixtureContextProvider,
)
from rehearsal.domain import ChangeRequest
from rehearsal.service import EventSink, RehearsalService, load_request
from rehearsal.writeback import DataHubProofWriter, ProofWriter

RunMode = Literal["fixture", "live"]
RunState = Literal["IDLE", "RUNNING", "PLANNED", "BLOCKED", "COMPLETED", "ERROR"]


class StartRunRequest(BaseModel):
    """Optional request override accepted by the local client."""

    model_config = ConfigDict(extra="forbid")
    request: dict[str, object] | None = None


class ApprovalRequest(BaseModel):
    """Owner identity selected from the frozen DataHub context."""

    model_config = ConfigDict(extra="forbid")
    approved_by: str = Field(min_length=1)


class RunEvent(BaseModel):
    """One timestamped event emitted at an actual execution boundary."""

    model_config = ConfigDict(extra="forbid")
    sequence: int
    at: datetime
    stage: str
    operation: str
    detail: str
    data: dict[str, object] = Field(default_factory=dict)


class RunSnapshot(BaseModel):
    """Serializable client view of a live or fixture run."""

    model_config = ConfigDict(extra="forbid")
    run_id: str
    mode: RunMode
    state: RunState
    request: ChangeRequest
    output_directory: str
    events: tuple[RunEvent, ...]
    proof: dict[str, object] | None = None
    error: str | None = None


class _MutableRun:
    def __init__(
        self,
        *,
        run_id: str,
        mode: RunMode,
        request: ChangeRequest,
        output_directory: Path,
    ) -> None:
        self.run_id = run_id
        self.mode = mode
        self.state: RunState = "IDLE"
        self.request = request
        self.output_directory = output_directory
        self.events: list[RunEvent] = []
        self.proof: dict[str, object] | None = None
        self.error: str | None = None
        self.lock = threading.RLock()

    def emit(
        self,
        stage: str,
        operation: str,
        detail: str,
        data: Mapping[str, object] | None = None,
    ) -> None:
        with self.lock:
            self.events.append(
                RunEvent(
                    sequence=len(self.events) + 1,
                    at=datetime.now(UTC),
                    stage=stage,
                    operation=operation,
                    detail=detail,
                    data=dict(data or {}),
                )
            )

    def snapshot(self) -> RunSnapshot:
        with self.lock:
            return RunSnapshot(
                run_id=self.run_id,
                mode=self.mode,
                state=self.state,
                request=self.request,
                output_directory=str(self.output_directory),
                events=tuple(self.events),
                proof=self.proof,
                error=self.error,
            )


ProviderFactory = Callable[[], ContextProvider]
WriterFactory = Callable[[], ProofWriter | None]


class RunManager:
    """Own bounded in-memory runs; artifact data remains in isolated directories."""

    def __init__(
        self,
        *,
        mode: RunMode,
        default_request: ChangeRequest,
        provider_factory: ProviderFactory,
        writer_factory: WriterFactory,
        output_root: Path | None = None,
    ) -> None:
        self.mode = mode
        self.default_request = default_request
        self._provider_factory = provider_factory
        self._writer_factory = writer_factory
        self._output_root = output_root
        self._runs: dict[str, _MutableRun] = {}
        self._lock = threading.RLock()

    def create(self, request: ChangeRequest | None = None) -> RunSnapshot:
        run_id = uuid.uuid4().hex[:12]
        if self._output_root is None:
            output = Path(tempfile.mkdtemp(prefix=f"rehearsal-{run_id}-"))
        else:
            output = self._output_root / run_id
            output.mkdir(parents=True, exist_ok=False)
        run = _MutableRun(
            run_id=run_id,
            mode=self.mode,
            request=request or self.default_request,
            output_directory=output,
        )
        with self._lock:
            self._runs[run_id] = run
        return run.snapshot()

    def plan(self, run_id: str) -> None:
        run = self._run(run_id)
        with run.lock:
            if run.state != "IDLE":
                return
            run.state = "RUNNING"
        run.emit("CHANGE", "register_change", "Validated request contract")
        try:
            service = RehearsalService(self._provider_factory())
            result = service.execute(
                run.request,
                run.output_directory,
                event_sink=self._sink(run),
            )
            self._complete_from_result(run, result.status)
        except Exception as exc:
            self._fail(run, exc)

    def approve(self, run_id: str, approved_by: str) -> None:
        run = self._run(run_id)
        with run.lock:
            if run.state != "PLANNED" or run.proof is None:
                raise ValueError("run is not awaiting approval")
            frozen_digest = str(run.proof["context_digest"])
            frozen_packet_digest = str(run.proof["packet_digest"])
            run.state = "RUNNING"
        run.emit(
            "APPROVAL",
            "submit_owner_approval",
            "Submitted approval for the frozen packet",
            {"approved_by": approved_by},
        )
        try:
            service = RehearsalService(
                self._provider_factory(),
                proof_writer=self._writer_factory(),
            )
            result = service.execute(
                run.request,
                run.output_directory,
                approved_by=approved_by,
                expected_context_digest=frozen_digest,
                expected_packet_digest=frozen_packet_digest,
                event_sink=self._sink(run),
            )
            self._complete_from_result(run, result.status)
        except Exception as exc:
            self._fail(run, exc)

    def get(self, run_id: str) -> RunSnapshot:
        return self._run(run_id).snapshot()

    def artifact(self, run_id: str, relative_path: str) -> str:
        run = self._run(run_id)
        with run.lock:
            proof = run.proof
        if proof is None:
            raise FileNotFoundError(relative_path)
        raw_artifacts = proof.get("artifacts")
        if not isinstance(raw_artifacts, list):
            raise FileNotFoundError(relative_path)
        allowed = {
            str(item["relative_path"])
            for item in raw_artifacts
            if isinstance(item, Mapping) and "relative_path" in item
        }
        if relative_path not in allowed:
            raise FileNotFoundError(relative_path)
        path = (run.output_directory / relative_path).resolve()
        if path.parent != run.output_directory.resolve() or not path.is_file():
            raise FileNotFoundError(relative_path)
        return path.read_text(encoding="utf-8")

    def _complete_from_result(self, run: _MutableRun, status: str) -> None:
        proof_path = run.output_directory / "proof.json"
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
        state: RunState = status  # type: ignore[assignment]
        with run.lock:
            run.proof = proof
            run.state = state

    @staticmethod
    def _sink(run: _MutableRun) -> EventSink:
        def sink(
            stage: str,
            operation: str,
            detail: str,
            data: Mapping[str, object] | None = None,
        ) -> None:
            run.emit(stage, operation, detail, data)

        return sink

    @staticmethod
    def _fail(run: _MutableRun, exc: Exception) -> None:
        message = f"{type(exc).__name__}: {exc}"
        run.emit("PROOF", "run_failed", message)
        with run.lock:
            run.state = "ERROR"
            run.error = message

    def _run(self, run_id: str) -> _MutableRun:
        with self._lock:
            try:
                return self._runs[run_id]
            except KeyError as exc:
                raise KeyError("unknown run") from exc


def create_app(
    manager: RunManager | None = None,
    *,
    ui_dist: Path | None = None,
) -> FastAPI:
    """Create the local API; this module is imported only by the optional client."""

    runtime = manager or manager_from_environment()
    app = FastAPI(title="Rehearsal", version="1.0.0")

    @app.get("/api/config")
    def config() -> dict[str, object]:
        return {
            "mode": runtime.mode,
            "connection_label": (
                "Live DataHub" if runtime.mode == "live" else "Deterministic fixture"
            ),
            "default_request": runtime.default_request.model_dump(mode="json"),
        }

    @app.post("/api/runs", response_model=RunSnapshot, status_code=202)
    def start_run(
        payload: StartRunRequest,
        background: BackgroundTasks,
    ) -> RunSnapshot:
        request = (
            ChangeRequest.model_validate(payload.request, strict=False)
            if payload.request is not None
            else None
        )
        snapshot = runtime.create(request)
        background.add_task(runtime.plan, snapshot.run_id)
        return snapshot

    @app.get("/api/runs/{run_id}", response_model=RunSnapshot)
    def get_run(run_id: str) -> RunSnapshot:
        try:
            return runtime.get(run_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="run not found") from exc

    @app.post("/api/runs/{run_id}/approve", response_model=RunSnapshot, status_code=202)
    def approve_run(
        run_id: str,
        payload: ApprovalRequest,
        background: BackgroundTasks,
    ) -> RunSnapshot:
        try:
            snapshot = runtime.get(run_id)
            if snapshot.state != "PLANNED":
                raise ValueError("run is not awaiting approval")
            background.add_task(runtime.approve, run_id, payload.approved_by)
            return snapshot
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="run not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/runs/{run_id}/artifacts/{relative_path}")
    def get_artifact(run_id: str, relative_path: str) -> PlainTextResponse:
        try:
            return PlainTextResponse(runtime.artifact(run_id, relative_path))
        except (KeyError, FileNotFoundError) as exc:
            raise HTTPException(status_code=404, detail="artifact not found") from exc

    resolved_ui = ui_dist or _default_ui_dist()
    if resolved_ui.is_dir():
        app.mount("/", StaticFiles(directory=resolved_ui, html=True), name="ui")
    return app


def manager_from_environment() -> RunManager:
    """Build the local runtime without silently mixing live and fixture evidence."""

    mode_value = os.environ.get("REHEARSAL_MODE", "fixture").strip().lower()
    if mode_value not in {"fixture", "live"}:
        raise ValueError("REHEARSAL_MODE must be fixture or live")
    mode: RunMode = mode_value  # type: ignore[assignment]
    request_path, context_path = _resource_paths()
    request = load_request(request_path)
    if mode == "fixture":
        return RunManager(
            mode=mode,
            default_request=request,
            provider_factory=lambda: FixtureContextProvider(context_path),
            writer_factory=lambda: None,
            output_root=_output_root(),
        )

    settings = ConnectionSettings(
        server=os.environ.get("DATAHUB_SERVER", "http://127.0.0.1:8080"),
        token=(
            SecretStr(token) if (token := os.environ.get("DATAHUB_TOKEN")) else None
        ),
    )
    return RunManager(
        mode=mode,
        default_request=request,
        provider_factory=lambda: DataHubContextProvider.from_connection(settings),
        writer_factory=lambda: DataHubProofWriter(settings),
        output_root=_output_root(),
    )


def _resource_paths() -> tuple[Path, Path]:
    root = Path(__file__).resolve().parent / "resources"
    return root / "change-request.yaml", root / "context.json"


def _output_root() -> Path | None:
    value = os.environ.get("REHEARSAL_OUTPUT_ROOT")
    if value is None:
        return None
    path = Path(value).expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def _default_ui_dist() -> Path:
    module_path = Path(__file__).resolve()
    packaged = module_path.parent / "ui_dist"
    if (packaged / "index.html").is_file():
        return packaged
    return module_path.parents[2] / "ui" / "dist"
