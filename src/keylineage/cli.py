"""Command-line interface for deterministic KeyLineage planning."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, TypeVar, cast

import typer
import yaml
from pydantic import BaseModel, SecretStr, ValidationError

from keylineage import __version__
from keylineage.application import (
    ExecutionApproval,
    OffboardingRunRequest,
    RecipientTransition,
    RemediationApplicationError,
    RemediationRunResult,
    RemediationService,
)
from keylineage.backends import BackendError, BackendTarget
from keylineage.datahub import (
    DataHubAssetSnapshot,
    DataHubConnectionSettings,
    DataHubContextAdapter,
    DataHubContextError,
    DataHubQueryLimits,
    DataHubWritebackAdapter,
    DataHubWritebackError,
    merge_datahub_snapshot,
)
from keylineage.demo_runtime import DemoRuntimeError, load_demo_runtime
from keylineage.domain.context import (
    AssetContext,
    BackendTrustEvidence,
    ContextSource,
)
from keylineage.domain.events import CryptoEvent
from keylineage.policy.engine import POLICY_VERSION, choose_mode

_MAX_INPUT_BYTES = 1024 * 1024
_INPUT_READ_CHUNK_BYTES = 64 * 1024
_MAX_DOCUMENT_DEPTH = 32
_MAX_DOCUMENT_NODES = 10_000

app = typer.Typer(
    name="keylineage",
    help="Plan and verify lineage-aware cryptographic key remediation.",
    no_args_is_help=True,
)
event_app = typer.Typer(help="Validate typed cryptographic events.")
app.add_typer(event_app, name="event")
datahub_app = typer.Typer(help="Plan with bounded, live DataHub catalog context.")
app.add_typer(datahub_app, name="datahub")
demo_app = typer.Typer(help="Run the complete local DataHub offboarding story.")
app.add_typer(demo_app, name="demo")

ModelT = TypeVar("ModelT", bound=BaseModel)


class _StrictSafeLoader(yaml.SafeLoader):  # type: ignore[misc]
    """Safe YAML loader that rejects aliases and duplicate mapping keys."""

    def compose_node(self, parent: object, index: object) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not allowed")
        return super().compose_node(parent, index)

    def construct_mapping(
        self,
        node: yaml.MappingNode,
        deep: bool = False,
    ) -> dict[object, object]:
        seen: set[object] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=False)
            try:
                duplicate = key in seen
            except TypeError as exc:
                raise yaml.YAMLError("YAML mapping keys must be scalar") from exc
            if duplicate:
                raise yaml.YAMLError(f"duplicate YAML key: {key!s}")
            seen.add(key)
        return cast(
            dict[object, object],
            super().construct_mapping(node, deep=deep),
        )


def _load_yaml_model(path: Path, model_type: type[ModelT]) -> ModelT:
    """Load YAML through Pydantic's strict JSON validation semantics."""

    try:
        raw = _read_bounded_regular_file(path)
        document = yaml.load(raw.decode("utf-8"), Loader=_StrictSafeLoader)
        _validate_document_shape(document)
    except OSError as exc:
        typer.echo(f"error: cannot read {path}: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    except (RecursionError, UnicodeError, ValueError, yaml.YAMLError) as exc:
        typer.echo(f"error: invalid YAML in {path}", err=True)
        raise typer.Exit(code=2) from exc

    if not isinstance(document, dict):
        typer.echo(f"error: {path} must contain one YAML mapping", err=True)
        raise typer.Exit(code=2)

    try:
        payload = json.dumps(document, separators=(",", ":"))
        return model_type.model_validate_json(payload)
    except TypeError as exc:
        typer.echo(f"error: {path} contains unsupported YAML values", err=True)
        raise typer.Exit(code=2) from exc
    except ValidationError as exc:
        failures = ", ".join(
            ".".join(str(part) for part in error["loc"])
            for error in exc.errors(include_input=False, include_url=False)
        )
        typer.echo(
            f"error: {path} failed schema validation at: {failures}",
            err=True,
        )
        raise typer.Exit(code=2) from exc


def _read_bounded_regular_file(path: Path) -> bytes:
    """Read one stable regular file without an unbounded allocation."""

    preflight = path.lstat()
    if not stat.S_ISREG(preflight.st_mode):
        raise ValueError("input must be a regular file")
    if preflight.st_size > _MAX_INPUT_BYTES:
        raise ValueError("input exceeds the 1 MiB safety limit")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError("input must be a regular file")
            if _file_state(preflight) != _file_state(opened):
                raise ValueError("input changed before it could be read")

            chunks: list[bytes] = []
            remaining = _MAX_INPUT_BYTES + 1
            while remaining:
                chunk = stream.read(min(_INPUT_READ_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            after = os.fstat(descriptor)
    finally:
        os.close(descriptor)

    if len(raw) > _MAX_INPUT_BYTES:
        raise ValueError("input exceeds the 1 MiB safety limit")
    if _file_state(opened) != _file_state(after) or len(raw) != after.st_size:
        raise ValueError("input changed while it was being read")
    return raw


def _file_state(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _validate_document_shape(document: object) -> None:
    nodes = 0
    stack: list[tuple[object, int]] = [(document, 0)]
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_DOCUMENT_NODES:
            raise ValueError("YAML document contains too many values")
        if depth > _MAX_DOCUMENT_DEPTH:
            raise ValueError("YAML document nesting is too deep")
        if isinstance(value, dict):
            stack.extend((key, depth + 1) for key in value)
            stack.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)


def _offline_context(context: AssetContext) -> AssetContext:
    payload = context.model_dump(exclude={"context_snapshot_hash"})
    payload.update(
        {
            "context_source": ContextSource.OFFLINE_FIXTURE,
            "catalog_collected_at": None,
            "lineage_is_complete": False,
        }
    )
    return AssetContext.model_validate(payload)


def _collect_datahub_snapshot(
    context: AssetContext,
    *,
    server: str,
    request_timeout_seconds: float,
    retry_max_times: int,
) -> DataHubAssetSnapshot:
    connection = _datahub_connection(
        server=server,
        request_timeout_seconds=request_timeout_seconds,
        retry_max_times=retry_max_times,
    )
    adapter = DataHubContextAdapter.from_connection(
        connection,
        limits=DataHubQueryLimits(max_hops=2, max_results_per_direction=100),
    )
    return adapter.collect_asset(context.asset_urn)


def _datahub_connection(
    *,
    server: str,
    request_timeout_seconds: float,
    retry_max_times: int,
) -> DataHubConnectionSettings:
    token_value = os.environ.get("DATAHUB_TOKEN")
    return DataHubConnectionSettings(
        server=server,
        token=SecretStr(token_value) if token_value else None,
        request_timeout_seconds=request_timeout_seconds,
        retry_max_times=retry_max_times,
    )


@event_app.command("validate")
def validate_event(
    event_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            resolve_path=False,
            help="YAML file containing one CryptoEvent.",
        ),
    ],
) -> None:
    """Validate and print a normalized cryptographic event."""

    event = _load_yaml_model(event_file, CryptoEvent)
    normalized = event.model_dump(mode="json", exclude={"free_text"})
    normalized["free_text_redacted"] = True
    typer.echo(json.dumps(normalized, indent=2, sort_keys=True))


@app.command()
def plan(
    event_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            resolve_path=False,
            help="YAML file containing one CryptoEvent.",
        ),
    ],
    context_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            resolve_path=False,
            help="YAML file containing one immutable AssetContext snapshot.",
        ),
    ],
) -> None:
    """Evaluate an offline fixture; it cannot authorize remediation."""

    event = _load_yaml_model(event_file, CryptoEvent)
    context = _offline_context(_load_yaml_model(context_file, AssetContext))
    decision = choose_mode(event, context)
    typer.echo(decision.model_dump_json(indent=2))


@datahub_app.command("plan")
def plan_with_datahub(
    event_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            resolve_path=False,
            help="YAML file containing one CryptoEvent.",
        ),
    ],
    context_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            resolve_path=False,
            help="YAML file containing non-catalog cryptographic context.",
        ),
    ],
    server: Annotated[
        str,
        typer.Option(
            "--server",
            envvar="DATAHUB_SERVER",
            help="DataHub GMS URL. DATAHUB_TOKEN is read only from the environment.",
        ),
    ] = "http://localhost:8080",
    request_timeout_seconds: Annotated[
        float,
        typer.Option("--request-timeout", min=1.0, max=60.0),
    ] = 15.0,
    retry_max_times: Annotated[
        int,
        typer.Option("--retries", min=0, max=3),
    ] = 1,
) -> None:
    """Collect live DataHub context and return a fail-closed policy decision."""

    event = _load_yaml_model(event_file, CryptoEvent)
    base = _offline_context(_load_yaml_model(context_file, AssetContext))
    try:
        snapshot = _collect_datahub_snapshot(
            base,
            server=server,
            request_timeout_seconds=request_timeout_seconds,
            retry_max_times=retry_max_times,
        )
        context = merge_datahub_snapshot(base, snapshot)
    except (DataHubContextError, ValueError):
        typer.echo(
            "error: bounded DataHub context collection failed; "
            "inspect secured service logs",
            err=True,
        )
        raise typer.Exit(code=3) from None

    decision = choose_mode(event, context)
    output = {
        "context_source": context.context_source.value,
        "catalog_collected_at": (
            context.catalog_collected_at.isoformat()
            if context.catalog_collected_at is not None
            else None
        ),
        "lineage": {
            "upstream_asset_count": len(context.upstream),
            "downstream_asset_count": len(context.downstream),
            "is_complete": context.lineage_is_complete,
        },
        "decision": decision.model_dump(mode="json"),
    }
    typer.echo(json.dumps(output, indent=2, sort_keys=True))


@demo_app.command("offboarding")
def run_demo_offboarding(
    approve: Annotated[
        bool,
        typer.Option(
            "--approve",
            help="Approve and execute the frozen plan; otherwise stop after planning.",
        ),
    ] = False,
    approved_by: Annotated[
        str,
        typer.Option(
            "--approved-by",
            help="DataHub actor URN recorded as the approving operator.",
        ),
    ] = "urn:li:corpuser:customer-data-owner",
    server: Annotated[
        str,
        typer.Option(
            "--server",
            envvar="DATAHUB_SERVER",
            help="DataHub GMS URL. DATAHUB_TOKEN is read from the environment.",
        ),
    ] = "http://localhost:8080",
    project_root: Annotated[
        Path,
        typer.Option(
            "--project-root",
            exists=True,
            file_okay=False,
            resolve_path=True,
            help="KeyLineage checkout containing the generated demo runtime.",
        ),
    ] = Path("."),
) -> None:
    """Run the judge-facing DataHub read, approved action, proof, and writeback."""

    root = project_root.resolve()
    event = _load_yaml_model(root / "demo/events/offboarding.yaml", CryptoEvent)
    base = _offline_context(
        _load_yaml_model(root / "demo/context/customer-orders.yaml", AssetContext)
    )
    connection = _datahub_connection(
        server=server,
        request_timeout_seconds=30.0,
        retry_max_times=2,
    )
    try:
        bundle = load_demo_runtime(root)
        if bundle.manifest.asset_urn != base.asset_urn:
            raise DemoRuntimeError("demo runtime asset does not match the context")
        read_adapter = DataHubContextAdapter.from_connection(
            connection,
            limits=DataHubQueryLimits(max_hops=2, max_results_per_direction=100),
        )
        snapshot = read_adapter.collect_asset(base.asset_urn)
        context = merge_datahub_snapshot(base, snapshot)
        target = BackendTarget(
            target_id=bundle.manifest.target_id,
            expected_generation=bundle.manifest.current_generation,
        )
        inspection = asyncio.run(bundle.backend.inspect(target))
        evidence = BackendTrustEvidence(
            backend=bundle.backend.name,
            asset_urn=context.asset_urn,
            target_id=bundle.manifest.target_id,
            executable_sha256=bundle.manifest.sindook.sha256,
            inspection_succeeded=(
                inspection.target_id == bundle.manifest.target_id
                and not inspection.armored
                and inspection.plaintext_size is not None
            ),
            verify_authorized_decrypt=True,
            verify_removed_recipient_failure=True,
            verify_payload_identity=True,
        )
        approval = (
            ExecutionApproval(
                approved_by=approved_by,
                approved_at=datetime.now(UTC),
            )
            if approve
            else None
        )
        request = OffboardingRunRequest(
            event=event,
            context=context,
            backend_evidence=evidence,
            transition=RecipientTransition(
                desired_recipients=bundle.manifest.desired_recipients,
                removed_recipients=bundle.manifest.removed_recipients,
            ),
            approval=approval,
        )
        writer = DataHubWritebackAdapter.from_connection(connection)
        result = asyncio.run(
            RemediationService(bundle.backend, writer).run_offboarding(request)
        )
        post_write_snapshot = (
            read_adapter.collect_asset(context.asset_urn)
            if result.writeback is not None
            else None
        )
    except DataHubContextError:
        typer.echo(
            "error: live DataHub context could not be collected",
            err=True,
        )
        raise typer.Exit(code=3) from None
    except (
        BackendError,
        DataHubWritebackError,
        DemoRuntimeError,
        RemediationApplicationError,
        ValueError,
    ) as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=4) from None

    typer.echo(
        json.dumps(
            _display_demo_run(result, post_write_snapshot),
            indent=2,
            sort_keys=True,
        )
    )


def _display_demo_run(
    result: RemediationRunResult,
    post_write_snapshot: DataHubAssetSnapshot | None,
) -> dict[str, object]:
    """Return a compact result whose evidence is legible in a short demo."""

    plan = result.backend_plan
    backend_result = result.backend_result
    verification = result.verification
    writeback = result.writeback
    reread_tags = (
        sorted(reference.urn for reference in post_write_snapshot.tags)
        if post_write_snapshot is not None
        else []
    )
    return {
        "product": "KeyLineage",
        "status": result.status.value,
        "run_id": result.run_id,
        "asset_urn": result.decision.asset_urn,
        "decision": {
            "mode": result.decision.mode.value,
            "rule": result.decision.matched_rule.value,
            "reason": result.decision.reason,
        },
        "blast_radius": {
            "upstream_assets": result.decision.evidence.upstream_asset_count,
            "downstream_assets": result.decision.evidence.downstream_asset_count,
            "owners": result.decision.evidence.owner_count,
        },
        "plan": (
            {
                "target_id": plan.target.target_id,
                "plan_digest": plan.plan_digest,
                "current_generation": plan.current_generation,
                "target_generation": plan.target_generation,
            }
            if plan is not None
            else None
        ),
        "approval": (
            {
                "approved_by": result.approval.approved_by,
                "approved_at": result.approval.approved_at.isoformat(),
            }
            if result.approval is not None
            else None
        ),
        "execution": (
            {
                "bytes_written": backend_result.bytes_written,
                "previous_generation": backend_result.previous_generation,
                "new_generation": backend_result.new_generation,
            }
            if backend_result is not None
            else None
        ),
        "verification": (
            {
                "passed": verification.passed,
                "assertions": {
                    assertion.value: passed
                    for assertion, passed in verification.assertions.items()
                },
            }
            if verification is not None
            else None
        ),
        "datahub_writeback": (
            {
                "document_urn": writeback.document_urn,
                "operations": [item.operation.value for item in writeback.evidence],
                "re_read_verified_tag": (
                    "urn:li:tag:keylineage-verified" in reread_tags
                ),
                "re_read_tags": reread_tags,
            }
            if writeback is not None
            else None
        ),
        "timeline": [
            {
                "stage": entry.stage.value,
                "status": entry.status.value,
                "headline": entry.headline,
                "detail": entry.detail,
            }
            for entry in result.timeline
        ],
    }


@app.command()
def doctor() -> None:
    """Report the local KeyLineage policy runtime."""

    report = {
        "product": "KeyLineage",
        "package": "keylineage",
        "version": __version__,
        "policy_version": POLICY_VERSION,
        "python": platform.python_version(),
    }
    typer.echo(json.dumps(report, indent=2, sort_keys=True))
