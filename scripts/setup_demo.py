"""Create the reproducible local KeyLineage cryptographic demo fixture."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

SINDOOK_COMMIT = "4eea7d5e86bf54afe3390d91bf74d23622fc7371"
SINDOOK_REPOSITORY = "https://github.com/ruddro-roy/sindook.git"
SINDOOK_VERSION = "0.4.0"


def _run(*argv: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=cwd,
        check=True,
        text=True,
        capture_output=True,
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _ensure_tool(root: Path) -> tuple[Path, str]:
    tools = root / ".tools"
    source = tools / "sindook-src"
    binary = tools / "sindook"
    tools.mkdir(mode=0o700, exist_ok=True)

    if not source.exists():
        _run("git", "clone", "--quiet", SINDOOK_REPOSITORY, str(source))
    head = _run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()
    if head != SINDOOK_COMMIT:
        _run("git", "checkout", "--quiet", SINDOOK_COMMIT, cwd=source)
    if _run("git", "status", "--porcelain", cwd=source).stdout:
        raise RuntimeError("the pinned Sindook source cache is not clean")

    _run(
        "go",
        "build",
        "-trimpath",
        "-o",
        str(binary),
        "./cmd/sindook",
        cwd=source,
    )
    binary.chmod(0o700)
    version = _run(str(binary), "version").stdout.strip()
    expected_prefix = f"sindook {SINDOOK_VERSION} ({SINDOOK_COMMIT[:12]}"
    if not version.startswith(expected_prefix) or "-dirty" in version:
        raise RuntimeError("the demo Sindook binary has unexpected provenance")
    return binary, _sha256(binary)


def _create_fixture(root: Path, binary: Path, binary_sha256: str) -> Path:
    state_root = root / ".keylineage"
    state_root.mkdir(mode=0o700, exist_ok=True)
    state_root.chmod(0o700)
    runtime_root = state_root / "demo"
    if runtime_root.exists():
        shutil.rmtree(runtime_root)
    credentials = runtime_root / "credentials"
    targets = runtime_root / "targets"
    work = runtime_root / "work"
    for path in (runtime_root, credentials, targets, work):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.chmod(0o700)

    identities = {
        "departing": credentials / "departing.key",
        "active": credentials / "active.key",
        "recovery": credentials / "recovery.key",
    }
    for identity in identities.values():
        _run(str(binary), "keygen", "-o", str(identity))
        identity.chmod(0o600)
        identity.with_suffix(".key.pub").chmod(0o644)

    plaintext = runtime_root / "customer-orders.synthetic"
    record = (
        b"keylineage synthetic customer export\n"
        b"customer_id,segment,total_orders\n"
        b"10001,loyal,42\n"
    )
    plaintext.write_bytes(record * 64)
    plaintext.chmod(0o600)

    target = targets / "customer-orders.sindook"
    _run(
        str(binary),
        "seal",
        "-r",
        str(identities["departing"].with_suffix(".key.pub")),
        "-r",
        str(identities["recovery"].with_suffix(".key.pub")),
        "-o",
        str(target),
        str(plaintext),
    )
    target.chmod(0o600)

    verifier_key = credentials / "verification-hmac.key"
    verifier_key.write_bytes(os.urandom(32))
    verifier_key.chmod(0o600)

    runtime = {
        "schema_version": 1,
        "sindook": {
            "binary": str(binary.relative_to(root)),
            "version": SINDOOK_VERSION,
            "commit": SINDOOK_COMMIT,
            "sha256": binary_sha256,
        },
        "asset_urn": (
            "urn:li:dataset:(urn:li:dataPlatform:keylineage,customer_orders,PROD)"
        ),
        "target_id": "demo-customer-orders-v1",
        "target": str(target.relative_to(root)),
        "current_generation": 7,
        "unlock_recipient": (
            "age1departingoperator000000000000000000000000000000000000"
        ),
        "desired_recipients": [
            "age1activeoperator0000000000000000000000000000000000000",
            "age1recovery00000000000000000000000000000000000000000",
        ],
        "removed_recipients": [
            "age1departingoperator000000000000000000000000000000000000"
        ],
        "credentials": {
            "departing": str(identities["departing"].relative_to(root)),
            "active": str(identities["active"].relative_to(root)),
            "recovery": str(identities["recovery"].relative_to(root)),
            "verification_hmac": str(verifier_key.relative_to(root)),
        },
    }
    runtime_file = runtime_root / "runtime.json"
    runtime_file.write_text(
        json.dumps(runtime, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    runtime_file.chmod(0o600)
    return runtime_file


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--project-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
    )
    args = parser.parse_args()
    root = args.project_root.resolve()
    binary, binary_sha256 = _ensure_tool(root)
    runtime = _create_fixture(root, binary, binary_sha256)
    print(
        json.dumps(
            {
                "status": "ready",
                "runtime": str(runtime),
                "backend": "sindook",
                "target": "demo-customer-orders-v1",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
