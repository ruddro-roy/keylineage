from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

import rehearsal.cli as cli_module
from rehearsal.cli import app
from rehearsal.context import ContextProvider, FixtureContextProvider
from rehearsal.domain import ChangeRequest, DataHubChangeContext
from rehearsal.service import RehearsalService
from rehearsal.writeback import WritebackResult


class StaleProvider(ContextProvider):
    def __init__(self, context: DataHubChangeContext) -> None:
        self.context = context
        self.calls = 0

    def collect(self, asset_urn: str, source_column: str) -> DataHubChangeContext:
        self.calls += 1
        if self.calls == 1:
            return self.context
        return self.context.model_copy(update={"tags": (*self.context.tags, "changed")})


def test_approved_service_completes(
    tmp_path: Path,
    repository_root: Path,
    change_request: ChangeRequest,
) -> None:
    provider = FixtureContextProvider(repository_root / "demo/rehearsal/context.json")
    result = RehearsalService(provider).execute(
        change_request,
        tmp_path,
        approved_by="urn:li:corpuser:customer-data-owner",
    )
    assert result.status == "COMPLETED"
    assert result.verification is not None and result.verification.passed
    assert result.approval is not None
    assert (tmp_path / "proof.json").exists()
    assert len(list(tmp_path.iterdir())) == 8


def test_service_records_writeback_evidence(
    tmp_path: Path,
    repository_root: Path,
    change_request: ChangeRequest,
) -> None:
    provider = FixtureContextProvider(repository_root / "demo/rehearsal/context.json")

    class Writer:
        def expected_result(self, request: ChangeRequest) -> WritebackResult:
            return WritebackResult(
                document_urn="urn:li:document:proof",
                operations=("save_document", "fresh_get_entities"),
                fresh_read_verified=True,
            )

        def write(
            self,
            request: ChangeRequest,
            context: DataHubChangeContext,
            proof: str,
        ) -> WritebackResult:
            assert '"status": "COMPLETED"' in proof
            return self.expected_result(request)

    result = RehearsalService(provider, proof_writer=Writer()).execute(
        change_request,
        tmp_path,
        approved_by="urn:li:corpuser:customer-data-owner",
    )
    assert result.datahub_re_read_verified
    proof = json.loads((tmp_path / "proof.json").read_text())
    assert proof["datahub_writeback"]["fresh_read_verified"] is True


def test_service_pauses_without_required_approval(
    tmp_path: Path,
    repository_root: Path,
    change_request: ChangeRequest,
) -> None:
    provider = FixtureContextProvider(repository_root / "demo/rehearsal/context.json")
    result = RehearsalService(provider).execute(change_request, tmp_path)
    assert result.status == "PLANNED"
    assert result.decision.approval_required
    assert not result.decision.blockers
    proof = json.loads((tmp_path / "proof.json").read_text())
    assert proof["status"] == "PLANNED"
    assert proof["packet_digest"] == result.packet_digest


def test_service_blocks_stale_context(
    tmp_path: Path,
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    result = RehearsalService(StaleProvider(context)).execute(
        change_request,
        tmp_path,
        approved_by="urn:li:corpuser:customer-data-owner",
    )
    assert result.status == "BLOCKED"
    assert result.decision.blockers[0].value == "STALE_CONTEXT"


def test_service_rejects_non_owner_approval(
    tmp_path: Path,
    repository_root: Path,
    change_request: ChangeRequest,
) -> None:
    provider = FixtureContextProvider(repository_root / "demo/rehearsal/context.json")
    result = RehearsalService(provider).execute(
        change_request,
        tmp_path,
        approved_by="urn:li:corpuser:not-the-owner",
    )
    assert result.status == "BLOCKED"
    assert result.decision.blockers == ("UNAUTHORIZED_APPROVER",)


def test_service_rejects_changed_frozen_packet(
    tmp_path: Path,
    repository_root: Path,
    change_request: ChangeRequest,
) -> None:
    provider = FixtureContextProvider(repository_root / "demo/rehearsal/context.json")
    result = RehearsalService(provider).execute(
        change_request,
        tmp_path,
        approved_by="urn:li:corpuser:customer-data-owner",
        expected_packet_digest="sha256:" + "0" * 64,
    )
    assert result.status == "BLOCKED"
    assert result.decision.blockers == ("STALE_PACKET",)


def test_service_emits_actual_phase_boundaries(
    tmp_path: Path,
    repository_root: Path,
    change_request: ChangeRequest,
) -> None:
    provider = FixtureContextProvider(repository_root / "demo/rehearsal/context.json")
    events: list[tuple[str, str]] = []
    result = RehearsalService(provider).execute(
        change_request,
        tmp_path,
        event_sink=lambda stage, operation, detail, data: events.append(
            (stage, operation)
        ),
    )
    assert result.status == "PLANNED"
    assert events == [
        ("CONTEXT", "read_datahub_context"),
        ("CONTEXT", "freeze_context"),
        ("PLAN", "evaluate_policy"),
        ("PLAN", "compile_compatibility_packet"),
        ("APPROVAL", "await_owner_approval"),
    ]


def test_demo_cli_builds_packet(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["demo", "--output", str(tmp_path)])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["status"] == "COMPLETED"
    assert summary["risk"] == "HIGH"
    assert (tmp_path / "proof.json").exists()


def test_policy_block_writes_only_proof(
    tmp_path: Path,
    change_request: ChangeRequest,
    context: DataHubChangeContext,
) -> None:
    blocked_context = context.model_copy(update={"owners": ()})

    class BlockedProvider:
        def collect(self, asset_urn: str, source_column: str) -> DataHubChangeContext:
            return blocked_context

    result = RehearsalService(BlockedProvider()).execute(change_request, tmp_path)
    assert result.status == "BLOCKED"
    assert [item.name for item in tmp_path.iterdir()] == ["proof.json"]


def test_live_cli_uses_explicit_provider_without_fixture_fallback(
    tmp_path: Path,
    repository_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = FixtureContextProvider(repository_root / "demo/rehearsal/context.json")
    monkeypatch.setattr(
        cli_module.DataHubContextProvider,
        "from_connection",
        lambda settings: provider,
    )
    result = CliRunner().invoke(
        app,
        [
            "compile",
            str(repository_root / "demo/rehearsal/change-request.yaml"),
            "--output",
            str(tmp_path),
            "--approve",
            "urn:li:corpuser:customer-data-owner",
            "--no-write-back",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["status"] == "COMPLETED"


def test_live_cli_reports_context_failure(
    tmp_path: Path,
    repository_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rehearsal.context import DataHubContextError

    def fail(settings: object) -> None:
        raise DataHubContextError("catalog unavailable")

    monkeypatch.setattr(
        cli_module.DataHubContextProvider,
        "from_connection",
        fail,
    )
    result = CliRunner().invoke(
        app,
        [
            "compile",
            str(repository_root / "demo/rehearsal/change-request.yaml"),
            "--output",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 2
    assert "BLOCKED: catalog unavailable" in result.output
