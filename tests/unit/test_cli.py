from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

import keylineage.cli as cli_module
from keylineage.cli import app
from keylineage.datahub import (
    DataHubAssetSnapshot,
    DataHubLineageNode,
    DataHubLineageSlice,
    DataHubNamedReference,
    DataHubOwnerReference,
)
from keylineage.domain.events import CryptoEvent

REPOSITORY_ROOT = Path(__file__).parents[2]
EVENTS = REPOSITORY_ROOT / "demo" / "events"
CONTEXT = REPOSITORY_ROOT / "demo" / "context"
runner = CliRunner()


@pytest.mark.parametrize(
    ("event_name", "context_name"),
    [
        ("offboarding.yaml", "customer-orders.yaml"),
        ("wrapper-upgrade.yaml", "customer-orders.yaml"),
        ("data-key-compromise.yaml", "customer-orders.yaml"),
        ("missing-recovery.yaml", "customer-orders-no-recovery.yaml"),
    ],
)
def test_offline_fixture_plans_always_block_execution(
    event_name: str,
    context_name: str,
) -> None:
    result = runner.invoke(
        app,
        [
            "plan",
            str(EVENTS / event_name),
            str(CONTEXT / context_name),
        ],
    )

    assert result.exit_code == 0, result.output
    output = json.loads(result.stdout)
    assert output["mode"] == "BLOCK"
    assert "CATALOG_CONTEXT_NOT_LIVE" in output["block_reasons"]
    assert "INCOMPLETE_LINEAGE" in output["block_reasons"]
    assert "BACKEND_VERIFICATION_UNAVAILABLE" in output["block_reasons"]


def test_event_validate_prints_normalized_event() -> None:
    result = runner.invoke(
        app,
        ["event", "validate", str(EVENTS / "offboarding.yaml")],
    )

    assert result.exit_code == 0, result.output
    output = json.loads(result.stdout)
    assert output["event_id"] == "incident-offboarding-001"
    assert output["free_text_redacted"] is True
    assert "free_text" not in output


def test_event_validate_redacts_valid_untrusted_free_text(tmp_path: Path) -> None:
    event_file = tmp_path / "event.yaml"
    source = (EVENTS / "offboarding.yaml").read_text(encoding="utf-8")
    event_file.write_text(
        source.replace(
            "Remove a departing operator from the active recipient set.",
            "AGE-SECRET-KEY-1VALID-BUT-UNTRUSTED",
        ),
        encoding="utf-8",
    )

    result = runner.invoke(app, ["event", "validate", str(event_file)])

    assert result.exit_code == 0
    assert "AGE-SECRET-KEY-1VALID-BUT-UNTRUSTED" not in result.stdout


def test_event_validate_rejects_non_mapping(tmp_path: Path) -> None:
    invalid = tmp_path / "event.yaml"
    invalid.write_text("- not\n- an\n- event\n", encoding="utf-8")

    result = runner.invoke(app, ["event", "validate", str(invalid)])

    assert result.exit_code == 2
    assert "must contain one YAML mapping" in result.stderr


def test_validation_error_never_echoes_rejected_secret(tmp_path: Path) -> None:
    invalid = tmp_path / "event.yaml"
    invalid.write_text(
        "private_key: AGE-SECRET-KEY-1EXPOSED\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["event", "validate", str(invalid)])

    assert result.exit_code == 2
    assert "AGE-SECRET-KEY-1EXPOSED" not in result.stderr
    assert "private_key" in result.stderr


def test_context_yaml_cannot_assert_backend_verification(
    tmp_path: Path,
) -> None:
    untrusted = tmp_path / "context.yaml"
    source = (CONTEXT / "customer-orders.yaml").read_text(encoding="utf-8")
    untrusted.write_text(
        f"{source}\nbackend_can_independently_verify: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "plan",
            str(EVENTS / "offboarding.yaml"),
            str(untrusted),
        ],
    )

    assert result.exit_code == 2
    assert "backend_can_independently_verify" in result.stderr


@pytest.mark.parametrize(
    "contents",
    [
        ("event_id: first\nevent_id: second\n"),
        ("event_id: &event incident\nsource: *event\n"),
        ("event_id: &event\n  recursive: *event\n"),
    ],
)
def test_yaml_duplicates_and_aliases_are_rejected_without_traceback(
    tmp_path: Path,
    contents: str,
) -> None:
    invalid = tmp_path / "event.yaml"
    invalid.write_text(contents, encoding="utf-8")

    result = runner.invoke(app, ["event", "validate", str(invalid)])

    assert result.exit_code == 2
    assert "invalid YAML" in result.stderr
    assert "Traceback" not in result.stderr


def test_yaml_input_size_is_bounded(tmp_path: Path) -> None:
    invalid = tmp_path / "event.yaml"
    invalid.write_bytes(b"x" * (1024 * 1024 + 1))

    result = runner.invoke(app, ["event", "validate", str(invalid)])

    assert result.exit_code == 2
    assert "invalid YAML" in result.stderr


def test_yaml_loader_does_not_use_unbounded_read_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_read_bytes(path: Path) -> bytes:
        raise AssertionError(f"unbounded read attempted for {path}")

    monkeypatch.setattr(Path, "read_bytes", fail_read_bytes)

    result = runner.invoke(
        app,
        ["event", "validate", str(EVENTS / "offboarding.yaml")],
    )

    assert result.exit_code == 0, result.output


def test_yaml_loader_rejects_non_regular_file(tmp_path: Path) -> None:
    target = tmp_path / "event.yaml"
    target.write_text(
        (EVENTS / "offboarding.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    link = tmp_path / "event-link.yaml"
    link.symlink_to(target)

    result = runner.invoke(app, ["event", "validate", str(link)])

    assert result.exit_code == 2
    assert "invalid YAML" in result.stderr


def test_yaml_loader_rejects_file_growth_during_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event_file = tmp_path / "event.yaml"
    event_file.write_text(
        (EVENTS / "offboarding.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    original_fstat = os.fstat
    calls = 0

    def growing_fstat(descriptor: int) -> os.stat_result:
        nonlocal calls
        calls += 1
        if calls == 2:
            with event_file.open("ab") as stream:
                stream.write(b"\n")
        return original_fstat(descriptor)

    monkeypatch.setattr(os, "fstat", growing_fstat)

    with pytest.raises(typer.Exit):
        cli_module._load_yaml_model(event_file, CryptoEvent)


def _live_snapshot() -> DataHubAssetSnapshot:
    upstream = DataHubLineageSlice(
        nodes=(
            DataHubLineageNode(
                urn="urn:li:dataset:(urn:li:dataPlatform:kafka,checkout,PROD)",
                degree=1,
            ),
        ),
        reported_total=1,
        source_result_count=1,
        max_hops=2,
        requested_limit=100,
        is_truncated=False,
    )
    downstream = DataHubLineageSlice(
        nodes=(
            DataHubLineageNode(
                urn="urn:li:dataset:(urn:li:dataPlatform:snowflake,clv,PROD)",
                degree=1,
            ),
        ),
        reported_total=1,
        source_result_count=1,
        max_hops=2,
        requested_limit=100,
        is_truncated=False,
    )
    return DataHubAssetSnapshot(
        urn=("urn:li:dataset:(urn:li:dataPlatform:keylineage,customer_orders,PROD)"),
        collected_at=datetime(2026, 7, 26, tzinfo=UTC),
        name="customer_orders",
        owners=(
            DataHubOwnerReference(
                urn="urn:li:corpuser:customer-data-owner",
                ownership_type="DATAOWNER",
            ),
        ),
        domain=DataHubNamedReference(
            urn="urn:li:domain:customer-operations",
            name="Customer Operations",
        ),
        upstream=upstream,
        downstream=downstream,
    )


def test_datahub_plan_collects_live_lineage_and_fails_closed_without_backend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cli_module,
        "_collect_datahub_snapshot",
        lambda *args, **kwargs: _live_snapshot(),
    )

    result = runner.invoke(
        app,
        [
            "datahub",
            "plan",
            str(EVENTS / "offboarding.yaml"),
            str(CONTEXT / "customer-orders.yaml"),
        ],
    )

    assert result.exit_code == 0, result.output
    output = json.loads(result.stdout)
    assert output["context_source"] == "DATAHUB"
    assert output["lineage"] == {
        "downstream_asset_count": 1,
        "is_complete": True,
        "upstream_asset_count": 1,
    }
    assert output["decision"]["mode"] == "BLOCK"
    assert output["decision"]["block_reasons"] == ["BACKEND_VERIFICATION_UNAVAILABLE"]


def test_doctor_reports_keylineage_runtime() -> None:
    result = runner.invoke(app, ["doctor"])

    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["product"] == "KeyLineage"
    assert report["package"] == "keylineage"
