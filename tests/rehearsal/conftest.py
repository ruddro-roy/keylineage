from __future__ import annotations

import json
from pathlib import Path

import pytest

from rehearsal.domain import ChangeRequest, DataHubChangeContext


@pytest.fixture
def repository_root() -> Path:
    return Path(__file__).resolve().parents[2]


@pytest.fixture
def change_request(repository_root: Path) -> ChangeRequest:
    import yaml

    payload = yaml.safe_load(
        (repository_root / "demo/rehearsal/change-request.yaml").read_text()
    )
    return ChangeRequest.model_validate_json(json.dumps(payload))


@pytest.fixture
def context(repository_root: Path) -> DataHubChangeContext:
    return DataHubChangeContext.model_validate_json(
        (repository_root / "demo/rehearsal/context.json").read_text()
    )
