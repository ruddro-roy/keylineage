"""Tests for the Agent Context remediation writeback boundary."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

import keylineage.datahub.writeback as writeback_module
from keylineage.datahub import (
    DataHubConnectionSettings,
    DataHubWritebackAdapter,
    DataHubWritebackError,
    DataHubWritebackRequest,
    DataHubWriteOperation,
)

ASSET_URN = "urn:li:dataset:(urn:li:dataPlatform:keylineage,orders,PROD)"
DOCUMENT_URN = "urn:li:document:shared-keylineage-run-001"
STATE_TAG = "urn:li:tag:keylineage-verified"
GENERATION_PROPERTY = "urn:li:structuredProperty:keylineage.keyGeneration"
STATUS_PROPERTY = "urn:li:structuredProperty:keylineage.status"


def _request() -> DataHubWritebackRequest:
    return DataHubWritebackRequest(
        asset_urn=ASSET_URN,
        state_tag_urns=(STATE_TAG,),
        structured_properties={
            STATUS_PROPERTY: ("VERIFIED",),
            GENERATION_PROPERTY: (8,),
        },
        description="KeyLineage verified generation 8 after FAST_REWRAP.",
        document_urn=DOCUMENT_URN,
        document_title="KeyLineage remediation run 001",
        document_content="## Result\n\nVerified FAST_REWRAP for generation 8.",
        document_topics=("keylineage", "remediation"),
    )


class FakeWriteTools:
    def __init__(self) -> None:
        self.entered = 0
        self.exited = 0
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.responses: dict[str, dict[str, object]] = {}

    @contextmanager
    def context(self, client: object) -> Iterator[object]:
        self.entered += 1
        try:
            yield client
        finally:
            self.exited += 1

    def add_tags(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str | None] | None = None,
    ) -> dict[str, object]:
        self.calls.append(
            (
                "add_tags",
                {
                    "tag_urns": tag_urns,
                    "entity_urns": entity_urns,
                    "column_paths": column_paths,
                },
            )
        )
        return self.responses.get(
            "add_tags",
            {"success": True, "message": "tags applied"},
        )

    def add_structured_properties(
        self,
        property_values: dict[str, list[str | float | int]],
        entity_urns: list[str],
    ) -> dict[str, object]:
        self.calls.append(
            (
                "add_structured_properties",
                {
                    "property_values": property_values,
                    "entity_urns": entity_urns,
                },
            )
        )
        return self.responses.get(
            "add_structured_properties",
            {"success": True, "message": "properties upserted"},
        )

    def update_description(
        self,
        entity_urn: str,
        operation: str = "replace",
        description: str | None = None,
        column_path: str | None = None,
    ) -> dict[str, object]:
        self.calls.append(
            (
                "update_description",
                {
                    "entity_urn": entity_urn,
                    "operation": operation,
                    "description": description,
                    "column_path": column_path,
                },
            )
        )
        return self.responses.get(
            "update_description",
            {
                "success": True,
                "urn": entity_urn,
                "message": "description replaced",
            },
        )

    def save_document(
        self,
        document_type: str,
        title: str,
        content: str,
        urn: str | None = None,
        topics: list[str] | None = None,
        related_documents: list[str] | None = None,
        related_assets: list[str] | None = None,
    ) -> dict[str, object]:
        self.calls.append(
            (
                "save_document",
                {
                    "document_type": document_type,
                    "title": title,
                    "content": content,
                    "urn": urn,
                    "topics": topics,
                    "related_documents": related_documents,
                    "related_assets": related_assets,
                },
            )
        )
        return self.responses.get(
            "save_document",
            {"success": True, "urn": urn, "message": "document upserted"},
        )


def test_apply_uses_replay_safe_mutations_and_returns_display_evidence() -> None:
    tools = FakeWriteTools()
    adapter = DataHubWritebackAdapter(object(), tools=tools)

    first = adapter.apply(_request())
    second = adapter.apply(_request())

    assert first == second
    assert first.succeeded is True
    assert first.asset_urn == ASSET_URN
    assert first.document_urn == DOCUMENT_URN
    assert first.state_tag_urns == (STATE_TAG,)
    assert first.structured_property_urns == (
        GENERATION_PROPERTY,
        STATUS_PROPERTY,
    )
    assert [item.operation for item in first.evidence] == list(DataHubWriteOperation)
    assert [item.message for item in first.evidence] == [
        "tags applied",
        "properties upserted",
        "description replaced",
        "document upserted",
    ]

    assert tools.entered == 2
    assert tools.exited == 2
    expected_calls = [
        (
            "add_tags",
            {
                "tag_urns": [STATE_TAG],
                "entity_urns": [ASSET_URN],
                "column_paths": None,
            },
        ),
        (
            "add_structured_properties",
            {
                "property_values": {
                    GENERATION_PROPERTY: [8],
                    STATUS_PROPERTY: ["VERIFIED"],
                },
                "entity_urns": [ASSET_URN],
            },
        ),
        (
            "update_description",
            {
                "entity_urn": ASSET_URN,
                "operation": "replace",
                "description": ("KeyLineage verified generation 8 after FAST_REWRAP."),
                "column_path": None,
            },
        ),
        (
            "save_document",
            {
                "document_type": "Decision",
                "title": "KeyLineage remediation run 001",
                "content": "## Result\n\nVerified FAST_REWRAP for generation 8.",
                "urn": DOCUMENT_URN,
                "topics": ["keylineage", "remediation"],
                "related_documents": None,
                "related_assets": [ASSET_URN],
            },
        ),
    ]
    assert tools.calls == [*expected_calls, *expected_calls]


@pytest.mark.parametrize(
    ("response_name", "response", "match"),
    [
        ("add_tags", {"success": False, "message": "no"}, "not confirmed"),
        (
            "add_structured_properties",
            {"success": True},
            "omitted a success message",
        ),
        (
            "update_description",
            {
                "success": True,
                "urn": "urn:li:dataset:(different)",
                "message": "updated",
            },
            "different resource",
        ),
        (
            "save_document",
            {
                "success": True,
                "urn": "urn:li:document:different",
                "message": "saved",
            },
            "different resource",
        ),
    ],
)
def test_apply_rejects_unconfirmed_or_malformed_tool_responses(
    response_name: str,
    response: dict[str, object],
    match: str,
) -> None:
    tools = FakeWriteTools()
    tools.responses[response_name] = response
    adapter = DataHubWritebackAdapter(object(), tools=tools)

    with pytest.raises(DataHubWritebackError, match=match):
        adapter.apply(_request())

    assert tools.entered == 1
    assert tools.exited == 1


def test_apply_maps_tool_failure_to_one_writeback_error() -> None:
    class FailingTools(FakeWriteTools):
        def add_tags(
            self,
            tag_urns: list[str],
            entity_urns: list[str],
            column_paths: list[str | None] | None = None,
        ) -> dict[str, object]:
            raise RuntimeError("transport failed")

    with pytest.raises(
        DataHubWritebackError,
        match="DataHub remediation writeback failed",
    ):
        DataHubWritebackAdapter(object(), tools=FailingTools()).apply(_request())


def test_missing_optional_dependency_has_typed_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_import(name: str) -> Any:
        raise ImportError(name)

    monkeypatch.setattr(writeback_module, "_import_module", missing_import)

    with pytest.raises(DataHubWritebackError, match="dependency set"):
        DataHubWritebackAdapter(object())


def test_from_connection_uses_pinned_agent_context_surface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: dict[str, object] = {}

    class FakeConfig:
        def __init__(self, **kwargs: object) -> None:
            calls["config"] = kwargs

    class FakeClient:
        def __init__(self, *, config: object) -> None:
            calls["client_config"] = config

    @contextmanager
    def fake_context(client: object) -> Iterator[object]:
        yield client

    def fake_mutation(*args: object, **kwargs: object) -> dict[str, object]:
        return {"success": True, "message": "ok"}

    modules = {
        "datahub_agent_context": SimpleNamespace(DataHubContext=fake_context),
        "datahub_agent_context.mcp_tools": SimpleNamespace(
            add_tags=fake_mutation,
            add_structured_properties=fake_mutation,
            update_description=fake_mutation,
            save_document=fake_mutation,
        ),
        "datahub.sdk.main_client": SimpleNamespace(DataHubClient=FakeClient),
        "datahub.ingestion.graph.config": SimpleNamespace(
            DatahubClientConfig=FakeConfig
        ),
    }
    monkeypatch.setattr(writeback_module, "_import_module", modules.__getitem__)
    settings = DataHubConnectionSettings(
        server="http://localhost:8080",
        token=SecretStr("test-token"),
        request_timeout_seconds=8.0,
        retry_max_times=2,
    )

    adapter = DataHubWritebackAdapter.from_connection(settings)

    assert isinstance(adapter, DataHubWritebackAdapter)
    assert calls["config"] == {
        "server": "http://localhost:8080",
        "token": "test-token",
        "timeout_sec": 8.0,
        "retry_max_times": 2,
    }
    assert calls["client_config"] is not None


def test_installed_agent_context_exposes_required_write_tools() -> None:
    api = writeback_module._load_datahub_write_api()

    assert callable(api.client_factory)
    assert callable(api.config_factory)
    assert callable(api.tools.add_tags)
    assert callable(api.tools.add_structured_properties)
    assert callable(api.tools.update_description)
    assert callable(api.tools.save_document)


@pytest.mark.parametrize(
    "update",
    [
        {"asset_urn": "orders"},
        {"document_urn": "urn:li:dataset:not-a-document"},
        {"state_tag_urns": (STATE_TAG, STATE_TAG)},
        {"document_topics": ("keylineage", "keylineage")},
        {"structured_properties": {STATUS_PROPERTY: ()}},
        {"structured_properties": {"status": ("VERIFIED",)}},
        {"structured_properties": {STATUS_PROPERTY: (True,)}},
        {"structured_properties": {STATUS_PROPERTY: (" ",)}},
        {"structured_properties": {STATUS_PROPERTY: (float("inf"),)}},
        {"description": "x" * 513},
    ],
)
def test_request_rejects_non_replayable_or_invalid_values(
    update: dict[str, object],
) -> None:
    payload = _request().model_dump()
    payload.update(update)

    with pytest.raises(ValidationError):
        DataHubWritebackRequest.model_validate(payload)
