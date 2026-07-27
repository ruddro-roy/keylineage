"""Command-line product surface for Rehearsal."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated

import typer
from pydantic import SecretStr

from rehearsal.context import (
    ConnectionSettings,
    DataHubContextError,
    FixtureContextProvider,
)
from rehearsal.context import DataHubContextProvider as DataHubContextProvider
from rehearsal.service import RehearsalService, load_request
from rehearsal.writeback import DataHubProofWriter

app = typer.Typer(
    no_args_is_help=True,
    help=(
        "Compile DataHub context into additive compatibility views, "
        "verification evidence, and blocked contract gates."
    ),
)


@app.command()
def demo(
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Packet directory.",
        ),
    ] = Path("examples/customer-id-rename"),
    approve: Annotated[
        str,
        typer.Option(help="Attributable owner approval for the high-risk demo."),
    ] = "urn:li:corpuser:customer-data-owner",
) -> None:
    """Run the packaged fixture demo without pretending it is live DataHub."""

    resources = Path(__file__).resolve().parent / "resources"
    request = load_request(resources / "change-request.yaml")
    provider = FixtureContextProvider(resources / "context.json")
    result = RehearsalService(provider).execute(request, output, approved_by=approve)
    _print_result(result.model_dump(mode="json"), output)


@app.command()
def serve(
    mode: Annotated[
        str,
        typer.Option(help="Evidence source: fixture or live."),
    ] = "fixture",
    host: Annotated[
        str,
        typer.Option(help="Local bind host."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option(help="Local bind port.", min=1, max=65535),
    ] = 8787,
) -> None:
    """Serve the real run, approval, verification, and proof client."""

    if host not in {"127.0.0.1", "localhost"}:
        raise typer.BadParameter(
            "The bundled client binds to loopback only; deploy behind authentication."
        )
    normalized_mode = mode.strip().lower()
    if normalized_mode not in {"fixture", "live"}:
        raise typer.BadParameter("mode must be fixture or live")
    os.environ["REHEARSAL_MODE"] = normalized_mode
    try:
        import uvicorn

        from rehearsal.api import create_app
    except ImportError as exc:
        typer.echo("Install rehearsal-data[api] to run the client.", err=True)
        raise typer.Exit(2) from exc
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


@app.command("compile")
def compile_live(
    request_file: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, help="YAML change request."),
    ],
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Packet directory."),
    ] = Path("rehearsal-output"),
    server: Annotated[
        str,
        typer.Option(help="DataHub GMS URL."),
    ] = "http://localhost:8080",
    approve: Annotated[
        str | None,
        typer.Option(help="Approver DataHub URN. Omit to stop at approval."),
    ] = None,
    write_back: Annotated[
        bool,
        typer.Option("--write-back/--no-write-back", help="Persist proof to DataHub."),
    ] = True,
) -> None:
    """Compile against live DataHub. Missing live context always blocks."""

    request = load_request(request_file)
    settings = ConnectionSettings(
        server=server,
        token=(
            SecretStr(token) if (token := os.environ.get("DATAHUB_TOKEN")) else None
        ),
    )
    try:
        provider = DataHubContextProvider.from_connection(settings)
        writer = DataHubProofWriter(settings) if write_back else None
        result = RehearsalService(provider, proof_writer=writer).execute(
            request, output, approved_by=approve
        )
    except DataHubContextError as exc:
        typer.echo(f"BLOCKED: {exc}", err=True)
        raise typer.Exit(2) from exc
    _print_result(result.model_dump(mode="json"), output)
    if result.status == "BLOCKED":
        raise typer.Exit(2)
    if result.status == "PLANNED":
        raise typer.Exit(3)


def _print_result(payload: dict[str, object], output: Path) -> None:
    summary = {
        "status": payload["status"],
        "risk": payload["decision"]["risk"],  # type: ignore[index]
        "score": payload["decision"]["score"],  # type: ignore[index]
        "context_digest": payload["context_digest"],
        "packet_digest": payload["packet_digest"],
        "packet": str(output.resolve()),
        "fresh_datahub_read": payload["datahub_re_read_verified"],
    }
    typer.echo(json.dumps(summary, indent=2))
