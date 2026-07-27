from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import rehearsal.api as api_module
from rehearsal.api import RunManager, create_app, manager_from_environment
from rehearsal.context import FixtureContextProvider
from rehearsal.service import load_request


def _manager(repository_root: Path, tmp_path: Path) -> RunManager:
    request = load_request(repository_root / "demo/rehearsal/change-request.yaml")
    context = repository_root / "demo/rehearsal/context.json"
    return RunManager(
        mode="fixture",
        default_request=request,
        provider_factory=lambda: FixtureContextProvider(context),
        writer_factory=lambda: None,
        output_root=tmp_path,
    )


def test_client_runs_real_plan_approval_and_artifact_flow(
    repository_root: Path,
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(_manager(repository_root, tmp_path)))
    config = client.get("/api/config")
    assert config.status_code == 200
    assert config.json()["connection_label"] == "Deterministic fixture"

    started = client.post(
        "/api/runs",
        json={"request": config.json()["default_request"]},
    )
    assert started.status_code == 202
    run_id = started.json()["run_id"]

    planned = client.get(f"/api/runs/{run_id}")
    assert planned.status_code == 200
    planned_body = planned.json()
    assert planned_body["state"] == "PLANNED"
    assert planned_body["proof"]["status"] == "PLANNED"
    assert [item["operation"] for item in planned_body["events"]][-1] == (
        "await_owner_approval"
    )

    artifact_name = planned_body["proof"]["artifacts"][0]["relative_path"]
    artifact = client.get(f"/api/runs/{run_id}/artifacts/{artifact_name}")
    assert artifact.status_code == 200
    assert "CREATE OR REPLACE VIEW" in artifact.text

    approved = client.post(
        f"/api/runs/{run_id}/approve",
        json={"approved_by": "urn:li:corpuser:customer-data-owner"},
    )
    assert approved.status_code == 202
    completed = client.get(f"/api/runs/{run_id}").json()
    assert completed["state"] == "COMPLETED"
    assert completed["proof"]["verification"]["new_write_visible"] is True
    assert completed["proof"]["verification"]["contract_executed"] is False
    assert completed["events"][-1]["operation"] == "finalize_proof"


def test_client_blocks_claimed_identity_that_is_not_a_datahub_owner(
    repository_root: Path,
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(_manager(repository_root, tmp_path)))
    run_id = client.post("/api/runs", json={"request": None}).json()["run_id"]
    response = client.post(
        f"/api/runs/{run_id}/approve",
        json={"approved_by": "urn:li:corpuser:not-the-owner"},
    )
    assert response.status_code == 202
    blocked = client.get(f"/api/runs/{run_id}").json()
    assert blocked["state"] == "BLOCKED"
    assert blocked["proof"]["decision"]["blockers"] == ["UNAUTHORIZED_APPROVER"]


def test_client_rejects_invalid_state_unknown_runs_and_unlisted_artifacts(
    repository_root: Path,
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(_manager(repository_root, tmp_path)))
    assert client.get("/api/runs/missing").status_code == 404
    assert client.get("/api/runs/missing/artifacts/proof.json").status_code == 404

    run_id = client.post("/api/runs", json={"request": None}).json()["run_id"]
    assert client.get(f"/api/runs/{run_id}/artifacts/proof.json").status_code == 404
    client.post(
        f"/api/runs/{run_id}/approve",
        json={"approved_by": "urn:li:corpuser:customer-data-owner"},
    )
    conflict = client.post(
        f"/api/runs/{run_id}/approve",
        json={"approved_by": "urn:li:corpuser:customer-data-owner"},
    )
    assert conflict.status_code == 409


def test_run_manager_rejects_unknown_and_non_planned_approval(
    repository_root: Path,
    tmp_path: Path,
) -> None:
    manager = _manager(repository_root, tmp_path)
    snapshot = manager.create()
    try:
        manager.get("missing")
    except KeyError as exc:
        assert str(exc) == "'unknown run'"
    else:  # pragma: no cover
        raise AssertionError("unknown run was accepted")

    try:
        manager.approve(snapshot.run_id, "owner")
    except ValueError as exc:
        assert "not awaiting approval" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("idle run was approved")


def test_environment_manager_covers_fixture_live_and_invalid_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REHEARSAL_MODE", "fixture")
    monkeypatch.setenv("REHEARSAL_OUTPUT_ROOT", str(tmp_path / "runs"))
    fixture = manager_from_environment()
    assert fixture.mode == "fixture"
    created = fixture.create()
    assert Path(created.output_directory).parent == tmp_path / "runs"

    monkeypatch.setenv("REHEARSAL_MODE", "live")
    monkeypatch.setenv("DATAHUB_SERVER", "http://127.0.0.1:8080")
    monkeypatch.setenv("DATAHUB_TOKEN", "synthetic-test-token")
    live = manager_from_environment()
    assert live.mode == "live"

    monkeypatch.setenv("REHEARSAL_MODE", "invalid")
    with pytest.raises(ValueError, match="fixture or live"):
        manager_from_environment()


def test_default_manager_temp_output_and_static_ui_mount(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REHEARSAL_MODE", "fixture")
    monkeypatch.delenv("REHEARSAL_OUTPUT_ROOT", raising=False)
    manager = manager_from_environment()
    assert Path(manager.create().output_directory).is_dir()

    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "index.html").write_text("<h1>Rehearsal client</h1>", encoding="utf-8")
    response = TestClient(create_app(manager, ui_dist=ui)).get("/")
    assert response.status_code == 200
    assert "Rehearsal client" in response.text


def test_default_ui_dist_prefers_package_and_falls_back_to_repository(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_path = tmp_path / "project" / "src" / "rehearsal" / "api.py"
    packaged = module_path.parent / "ui_dist"
    repository = module_path.parents[2] / "ui" / "dist"
    packaged.mkdir(parents=True)
    repository.mkdir(parents=True)
    packaged_index = packaged / "index.html"
    packaged_index.write_text("packaged", encoding="utf-8")
    (repository / "index.html").write_text("repository", encoding="utf-8")
    monkeypatch.setattr(api_module, "__file__", str(module_path))

    assert api_module._default_ui_dist() == packaged

    packaged_index.unlink()
    assert api_module._default_ui_dist() == repository


def test_manager_records_plan_and_approval_worker_failures(
    repository_root: Path,
    tmp_path: Path,
) -> None:
    request = load_request(repository_root / "demo/rehearsal/change-request.yaml")

    def broken_provider():  # type: ignore[no-untyped-def]
        raise RuntimeError("provider failed")

    broken_plan = RunManager(
        mode="fixture",
        default_request=request,
        provider_factory=broken_provider,
        writer_factory=lambda: None,
        output_root=tmp_path / "plan",
    )
    snapshot = broken_plan.create()
    broken_plan.plan(snapshot.run_id)
    broken_plan.plan(snapshot.run_id)
    failed = broken_plan.get(snapshot.run_id)
    assert failed.state == "ERROR"
    assert failed.error == "RuntimeError: provider failed"

    context = repository_root / "demo/rehearsal/context.json"

    def broken_writer():  # type: ignore[no-untyped-def]
        raise RuntimeError("writer failed")

    broken_approval = RunManager(
        mode="fixture",
        default_request=request,
        provider_factory=lambda: FixtureContextProvider(context),
        writer_factory=broken_writer,
        output_root=tmp_path / "approval",
    )
    waiting = broken_approval.create()
    broken_approval.plan(waiting.run_id)
    broken_approval.approve(
        waiting.run_id,
        "urn:li:corpuser:customer-data-owner",
    )
    approval_failed = broken_approval.get(waiting.run_id)
    assert approval_failed.state == "ERROR"
    assert approval_failed.error == "RuntimeError: writer failed"


def test_artifact_rejects_preproof_and_escape_paths(
    repository_root: Path,
    tmp_path: Path,
) -> None:
    manager = _manager(repository_root, tmp_path)
    snapshot = manager.create()
    with pytest.raises(FileNotFoundError):
        manager.artifact(snapshot.run_id, "01-expand.sql")

    run = manager._run(snapshot.run_id)
    escaped = tmp_path / "escaped.sql"
    escaped.write_text("SELECT 1", encoding="utf-8")
    run.proof = {"artifacts": [{"relative_path": "../escaped.sql"}]}
    with pytest.raises(FileNotFoundError):
        manager.artifact(snapshot.run_id, "../escaped.sql")


def test_approve_route_returns_not_found_for_unknown_run(
    repository_root: Path,
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(_manager(repository_root, tmp_path)))
    response = client.post(
        "/api/runs/missing/approve",
        json={"approved_by": "urn:li:corpuser:customer-data-owner"},
    )
    assert response.status_code == 404
