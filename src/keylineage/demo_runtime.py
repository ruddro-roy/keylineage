"""Load the reproducible local backend manifest used by the judge demo."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Self

from pydantic import Field, model_validator

from keylineage.backends.sindook import (
    SindookBackend,
    SindookConfig,
    SindookPin,
    SindookRecipient,
    SindookTargetConfig,
)
from keylineage.domain._base import NonEmptyString, Sha256Digest, StrictFrozenModel


class DemoRuntimeError(RuntimeError):
    """The local demo manifest is missing or inconsistent."""


class DemoSindookPin(StrictFrozenModel):
    binary: NonEmptyString
    version: NonEmptyString
    commit: NonEmptyString
    sha256: Sha256Digest


class DemoCredentials(StrictFrozenModel):
    departing: NonEmptyString
    active: NonEmptyString
    recovery: NonEmptyString
    verification_hmac: NonEmptyString


class DemoRuntime(StrictFrozenModel):
    schema_version: int = Field(ge=1, le=1)
    sindook: DemoSindookPin
    asset_urn: NonEmptyString
    target_id: NonEmptyString
    target: NonEmptyString
    current_generation: int = Field(ge=0)
    unlock_recipient: NonEmptyString
    desired_recipients: tuple[NonEmptyString, NonEmptyString]
    removed_recipients: tuple[NonEmptyString]
    credentials: DemoCredentials

    @model_validator(mode="after")
    def transition_matches_fixture(self) -> Self:
        if self.removed_recipients != (self.unlock_recipient,):
            raise ValueError("the demo unlock recipient must be the removed recipient")
        if self.unlock_recipient in self.desired_recipients:
            raise ValueError("the departing recipient cannot remain desired")
        if len(set(self.desired_recipients)) != 2:
            raise ValueError("the demo requires two distinct desired recipients")
        return self


@dataclass(frozen=True, slots=True)
class DemoRuntimeBundle:
    manifest: DemoRuntime
    backend: SindookBackend


def load_demo_runtime(project_root: Path) -> DemoRuntimeBundle:
    """Build a Sindook adapter only from the generated local demo manifest."""

    root = project_root.resolve()
    runtime_file = root / ".keylineage" / "demo" / "runtime.json"
    try:
        manifest = DemoRuntime.model_validate_json(runtime_file.read_bytes())
        binary = _project_file(root, manifest.sindook.binary)
        target = _project_file(root, manifest.target)
        departing = _project_file(root, manifest.credentials.departing)
        active = _project_file(root, manifest.credentials.active)
        recovery = _project_file(root, manifest.credentials.recovery)
        verification_hmac = _project_file(
            root,
            manifest.credentials.verification_hmac,
        )
        work_root = root / ".keylineage" / "demo" / "work"
        backend = SindookBackend(
            SindookConfig(
                binary_path=binary,
                pin=SindookPin(
                    expected_version=manifest.sindook.version,
                    expected_commit=manifest.sindook.commit,
                    expected_sha256=manifest.sindook.sha256,
                ),
                target_root=target.parent,
                credential_root=departing.parent,
                work_root=work_root,
                verification_hmac_key_file=verification_hmac,
                targets={
                    manifest.target_id: SindookTargetConfig(
                        path=target,
                        unlock_identity_id=manifest.unlock_recipient,
                    )
                },
                recipients={
                    manifest.unlock_recipient: _recipient(departing),
                    manifest.desired_recipients[0]: _recipient(active),
                    manifest.desired_recipients[1]: _recipient(recovery),
                },
            )
        )
    except (OSError, ValueError) as error:
        raise DemoRuntimeError(
            "demo runtime is unavailable; run `make demo-setup` first"
        ) from error
    return DemoRuntimeBundle(manifest=manifest, backend=backend)


def _project_file(root: Path, relative: str) -> Path:
    candidate = (root / relative).resolve(strict=True)
    if not candidate.is_relative_to(root):
        raise ValueError("demo manifest paths must remain inside the project")
    return candidate


def _recipient(identity: Path) -> SindookRecipient:
    return SindookRecipient(
        public_key_file=identity.with_suffix(".key.pub"),
        identity_file=identity,
    )
