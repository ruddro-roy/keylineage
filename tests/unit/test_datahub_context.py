"""Tests for the read-only DataHub Agent Context boundary."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from importlib.metadata import version
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

import keylineage.datahub.adapter as adapter_module
from keylineage.datahub import (
    DataHubConnectionSettings,
    DataHubContextAdapter,
    DataHubDependencyUnavailableError,
    DataHubEntityUnavailableError,
    DataHubLineageNode,
    DataHubLineageSlice,
    DataHubQueryLimits,
    DataHubReadError,
    DataHubResponseError,
    merge_datahub_snapshot,
)
from keylineage.domain import (
    AssetContext,
    BackendTrustEvidence,
    BlockReason,
    ContextSource,
    CryptoContext,
    CryptoEvent,
    CryptoEvidence,
    CryptoState,
    EventKind,
    EventSubject,
    Evidence,
    ExposurePossibility,
    LegalHoldStatus,
    Owner,
    OwnerType,
    RemediationMode,
    RetainedVersionsStatus,
    ScopeHint,
    SubjectType,
    UsageContext,
)
from keylineage.policy import choose_mode

ASSET_URN = "urn:li:dataset:(urn:li:dataPlatform:snowflake,prod.orders,PROD)"
UPSTREAM_URN = "urn:li:dataset:(urn:li:dataPlatform:kafka,orders,PROD)"
DOWNSTREAM_URN = "urn:li:dashboard:(looker,executive-orders)"


def _entity_payload() -> dict[str, object]:
    return {
        "urn": ASSET_URN,
        "type": "DATASET",
        "name": "orders_fallback",
        "editableProperties": {"name": "Orders"},
        "properties": {"name": "orders_raw", "description": "not copied"},
        "platform": {
            "urn": "urn:li:dataPlatform:snowflake",
            "name": "snowflake",
        },
        "ownership": {
            "owners": [
                {
                    "owner": {
                        "urn": "urn:li:corpuser:alice",
                        "properties": {"email": "alice@example.invalid"},
                    },
                    "type": "DATAOWNER",
                    "ownershipType": {"urn": "urn:li:ownershipType:data_owner"},
                }
            ]
        },
        "domain": {
            "domain": {
                "urn": "urn:li:domain:commerce",
                "properties": {"name": "Commerce"},
            }
        },
        "tags": {
            "tags": [
                {
                    "tag": {
                        "urn": "urn:li:tag:PII",
                        "properties": {"name": "PII"},
                    }
                },
                {
                    "tag": {
                        "urn": "urn:li:tag:PII",
                        "properties": {"name": "duplicate"},
                    }
                },
            ]
        },
        "glossaryTerms": {
            "terms": [
                {
                    "term": {
                        "urn": "urn:li:glossaryTerm:CustomerOrder",
                        "properties": {"name": "Customer Order"},
                    }
                }
            ]
        },
    }


def _lineage_payload(
    direction: str,
    urn: str,
    *,
    total: int = 1,
    has_more: bool = False,
) -> dict[str, object]:
    return {
        direction: {
            "total": total,
            "hasMore": has_more,
            "searchResults": [
                {
                    "degree": 1,
                    "entity": {
                        "urn": urn,
                        "type": "DATASET",
                        "properties": {"name": "Related Asset"},
                    },
                }
            ],
        }
    }


class FakeTools:
    def __init__(self) -> None:
        self.entered = 0
        self.exited = 0
        self.entity_calls: list[list[str]] = []
        self.lineage_calls: list[dict[str, object]] = []
        self.entities: list[dict[str, object]] = [_entity_payload()]
        self.upstream_payload = _lineage_payload(
            "upstreams", UPSTREAM_URN, total=7, has_more=True
        )
        self.downstream_payload = _lineage_payload("downstreams", DOWNSTREAM_URN)

    @contextmanager
    def context(self, client: object) -> Iterator[object]:
        self.entered += 1
        try:
            yield client
        finally:
            self.exited += 1

    def get_entities(self, urns: list[str]) -> list[dict[str, object]]:
        self.entity_calls.append(urns)
        return self.entities

    def get_lineage(
        self,
        *,
        urn: str,
        upstream: bool,
        max_hops: int,
        max_results: int,
        offset: int,
    ) -> dict[str, object]:
        self.lineage_calls.append(
            {
                "urn": urn,
                "upstream": upstream,
                "max_hops": max_hops,
                "max_results": max_results,
                "offset": offset,
            }
        )
        return self.upstream_payload if upstream else self.downstream_payload


def test_collect_asset_normalizes_only_catalog_metadata_and_caps_lineage() -> None:
    tools = FakeTools()
    limits = DataHubQueryLimits(max_hops=2, max_results_per_direction=12)
    adapter = DataHubContextAdapter(object(), limits=limits, tools=tools)

    snapshot = adapter.collect_asset(ASSET_URN)

    assert snapshot.urn == ASSET_URN
    assert snapshot.name == "Orders"
    assert snapshot.entity_type == "DATASET"
    assert snapshot.platform is not None
    assert snapshot.platform.urn == "urn:li:dataPlatform:snowflake"
    assert snapshot.owners[0].urn == "urn:li:corpuser:alice"
    assert snapshot.owners[0].ownership_type == "DATAOWNER"
    assert snapshot.domain is not None
    assert snapshot.domain.name == "Commerce"
    assert [tag.urn for tag in snapshot.tags] == ["urn:li:tag:PII"]
    assert snapshot.glossary_terms[0].name == "Customer Order"
    assert snapshot.upstream.nodes[0].urn == UPSTREAM_URN
    assert snapshot.upstream.reported_total == 7
    assert snapshot.upstream.is_truncated is True
    assert snapshot.downstream.nodes[0].urn == DOWNSTREAM_URN
    assert snapshot.downstream.is_truncated is False
    assert "description" not in snapshot.model_dump()
    assert "email" not in snapshot.model_dump_json()

    assert tools.entered == 1
    assert tools.exited == 1
    assert tools.entity_calls == [[ASSET_URN]]
    assert tools.lineage_calls == [
        {
            "urn": ASSET_URN,
            "upstream": True,
            "max_hops": 2,
            "max_results": 12,
            "offset": 0,
        },
        {
            "urn": ASSET_URN,
            "upstream": False,
            "max_hops": 2,
            "max_results": 12,
            "offset": 0,
        },
    ]


def test_duplicate_lineage_urns_are_rejected() -> None:
    tools = FakeTools()
    tools.upstream_payload = {
        "upstreams": {
            "total": 2,
            "searchResults": [
                {
                    "degree": 2,
                    "entity": {"urn": UPSTREAM_URN, "name": "First"},
                },
                {
                    "degree": 1,
                    "entity": {"urn": UPSTREAM_URN, "name": "Duplicate"},
                },
            ],
            "truncatedDueToTokenBudget": True,
        }
    }

    with pytest.raises(DataHubResponseError, match="duplicate URN"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)


def test_lineage_model_rejects_duplicate_urns() -> None:
    duplicate = DataHubLineageNode(urn=UPSTREAM_URN, degree=1)

    with pytest.raises(ValidationError, match="unique URNs"):
        DataHubLineageSlice(
            nodes=(duplicate, duplicate),
            reported_total=2,
            source_result_count=2,
            max_hops=2,
            requested_limit=2,
            is_truncated=False,
        )


def test_entity_tool_error_becomes_typed_unavailable_error() -> None:
    tools = FakeTools()
    tools.entities = [{"urn": ASSET_URN, "error": "permission denied"}]

    with pytest.raises(DataHubEntityUnavailableError):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)

    assert tools.lineage_calls == []


def test_malformed_authoritative_metadata_fails_closed() -> None:
    tools = FakeTools()
    entity = _entity_payload()
    entity["ownership"] = {"owners": [{"owner": {"urn": 17}}]}
    tools.entities = [entity]

    with pytest.raises(DataHubResponseError, match=r"owner\.urn"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)


def test_transport_error_is_sanitized_and_context_is_closed() -> None:
    class FailingTools(FakeTools):
        def get_entities(self, urns: list[str]) -> list[dict[str, object]]:
            raise RuntimeError("Authorization: Bearer should-never-escape")

    tools = FailingTools()
    with pytest.raises(DataHubReadError) as captured:
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)

    assert "should-never-escape" not in str(captured.value)
    assert captured.value.__cause__ is None
    assert tools.exited == 1


@pytest.mark.parametrize("urn", ["", "   ", "dataset:orders", "urn:li:"])
def test_invalid_urn_is_rejected_before_any_read(urn: str) -> None:
    tools = FakeTools()

    with pytest.raises(ValueError, match="DataHub URN"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(urn)

    assert tools.entered == 0


def test_query_limits_reject_unbounded_lineage() -> None:
    with pytest.raises(ValidationError):
        DataHubQueryLimits(max_hops=3)
    with pytest.raises(ValidationError):
        DataHubQueryLimits(max_results_per_direction=101)


def test_missing_optional_dependency_has_clear_typed_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_import(name: str) -> Any:
        raise ImportError(name)

    monkeypatch.setattr(adapter_module, "_import_module", missing_import)

    with pytest.raises(
        DataHubDependencyUnavailableError, match="uv sync --extra datahub"
    ):
        DataHubContextAdapter(object())


def test_from_connection_configures_timeout_retries_and_redacts_token(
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

    def fake_get_entities(urns: list[str]) -> list[dict[str, object]]:
        return []

    def fake_get_lineage(**kwargs: object) -> dict[str, object]:
        return {}

    modules = {
        "datahub_agent_context": SimpleNamespace(DataHubContext=fake_context),
        "datahub_agent_context.mcp_tools": SimpleNamespace(
            get_entities=fake_get_entities,
            get_lineage=fake_get_lineage,
        ),
        "datahub.sdk.main_client": SimpleNamespace(DataHubClient=FakeClient),
        "datahub.ingestion.graph.config": SimpleNamespace(
            DatahubClientConfig=FakeConfig
        ),
    }
    monkeypatch.setattr(adapter_module, "_import_module", modules.__getitem__)
    settings = DataHubConnectionSettings(
        server="http://localhost:8080",
        token=SecretStr("top-secret"),
        request_timeout_seconds=7.5,
        retry_max_times=2,
    )

    adapter = DataHubContextAdapter.from_connection(settings)

    assert isinstance(adapter, DataHubContextAdapter)
    assert calls["config"] == {
        "server": "http://localhost:8080",
        "token": "top-secret",
        "timeout_sec": 7.5,
        "retry_max_times": 2,
    }
    assert "top-secret" not in repr(settings)


@pytest.mark.parametrize(
    "server",
    [
        "https://datahub.example.test",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ],
)
def test_connection_settings_accept_secure_and_loopback_urls(server: str) -> None:
    assert DataHubConnectionSettings(server=server).server == server


@pytest.mark.parametrize(
    "server",
    [
        "http://datahub.example.test",
        "ftp://datahub.example.test",
        "https://user:datahub-secret@datahub.example.test",
        "https://datahub.example.test/#fragment",
        "https://datahub.example.test/#",
        "https:///missing-host",
    ],
)
def test_connection_settings_reject_unsafe_server_urls(server: str) -> None:
    with pytest.raises(ValidationError):
        DataHubConnectionSettings(server=server)


def test_wrong_entity_urn_and_wrong_response_types_are_rejected() -> None:
    tools = FakeTools()
    tools.entities = [{"urn": "urn:li:dataset:other"}]
    with pytest.raises(DataHubResponseError, match="different asset URN"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)

    tools = FakeTools()
    tools.upstream_payload = {"upstreams": {"searchResults": "not-a-list"}}
    with pytest.raises(DataHubResponseError, match="must be a list"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)


def test_lineage_requires_explicit_bounded_results_and_completeness() -> None:
    tools = FakeTools()
    tools.upstream_payload = {"upstreams": {"total": 0}}
    with pytest.raises(DataHubResponseError, match="searchResults is required"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)

    tools = FakeTools()
    tools.upstream_payload = {
        "upstreams": {
            "searchResults": [
                {"degree": 1, "entity": {"urn": f"urn:li:dataset:{index}"}}
                for index in range(3)
            ],
            "total": 3,
        }
    }
    with pytest.raises(DataHubResponseError, match="exceeded the requested limit"):
        DataHubContextAdapter(
            object(),
            tools=tools,
            limits=DataHubQueryLimits(max_results_per_direction=2),
        ).collect_asset(ASSET_URN)

    tools = FakeTools()
    tools.upstream_payload = {
        "upstreams": {
            "searchResults": [
                {"degree": 1, "entity": {"urn": f"urn:li:dataset:{index}"}}
                for index in range(2)
            ]
        }
    }
    snapshot = DataHubContextAdapter(
        object(),
        tools=tools,
        limits=DataHubQueryLimits(max_results_per_direction=2),
    ).collect_asset(ASSET_URN)
    assert snapshot.upstream.is_truncated is True


def test_lineage_rejects_impossible_total_and_out_of_bound_degree() -> None:
    tools = FakeTools()
    tools.upstream_payload = {
        "upstreams": {
            "searchResults": [
                {"degree": 1, "entity": {"urn": UPSTREAM_URN}},
                {"degree": 1, "entity": {"urn": "urn:li:dataset:second"}},
            ],
            "total": 1,
        }
    }
    with pytest.raises(DataHubResponseError, match="cannot be smaller"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)

    tools = FakeTools()
    tools.upstream_payload = _lineage_payload(
        "upstreams",
        UPSTREAM_URN,
    )
    search_results = tools.upstream_payload["upstreams"]["searchResults"]  # type: ignore[index]
    search_results[0]["degree"] = 3
    with pytest.raises(DataHubResponseError, match="lineage depth"):
        DataHubContextAdapter(
            object(),
            tools=tools,
            limits=DataHubQueryLimits(max_hops=2),
        ).collect_asset(ASSET_URN)

    tools = FakeTools()
    tools.upstream_payload = {
        "upstreams": {
            "searchResults": [{"entity": {"urn": UPSTREAM_URN}}],
            "total": 1,
        }
    }
    with pytest.raises(DataHubResponseError, match="degree must be a positive"):
        DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)


def _base_policy_context() -> AssetContext:
    return AssetContext(
        asset_urn=ASSET_URN,
        name="caller-name",
        owners=(
            Owner(
                urn="urn:li:corpuser:caller",
                type=OwnerType.DATA_OWNER,
            ),
        ),
        domain="Caller domain",
        upstream=(),
        downstream=(),
        usage=UsageContext(query_count_30d=0, critical_consumers=0),
        crypto=CryptoContext(
            state=CryptoState.COMPLIANT,
            backend="sindook",
            target_id="orders",
            profile="age-envelope-v1",
            key_generation=1,
            policy_digest="sha256:policy",
            recipients=("active", "recovery"),
            last_rotated_at=datetime(2026, 7, 1, tzinfo=UTC),
            retained_versions=RetainedVersionsStatus.NONE,
            recovery_route_present=True,
        ),
        legal_hold_status=LegalHoldStatus.NONE,
    )


def _policy_event() -> CryptoEvent:
    return CryptoEvent(
        event_id="evt-live-datahub",
        kind=EventKind.ROUTINE_OFFBOARDING,
        reported_at=datetime(2026, 7, 26, tzinfo=UTC),
        subject=EventSubject(type=SubjectType.ASSET, asset_urn=ASSET_URN),
        evidence=CryptoEvidence(
            data_key_compromise=Evidence.NONE,
            recipient_private_key_compromise=Evidence.NONE,
            wrapping_key_compromise=Evidence.NONE,
            old_ciphertext_access_possible=ExposurePossibility.NO,
        ),
        scope_hint=ScopeHint(dataset_urns=(ASSET_URN,)),
        requested_by="security",
        source="test",
        free_text="Synthetic event",
    )


def _trusted_backend() -> BackendTrustEvidence:
    return BackendTrustEvidence(
        backend="sindook",
        asset_urn=ASSET_URN,
        target_id="orders",
        executable_sha256=f"sha256:{'c' * 64}",
        inspection_succeeded=True,
        verify_authorized_decrypt=True,
        verify_removed_recipient_failure=True,
        verify_payload_identity=True,
    )


def test_live_datahub_bridge_controls_lineage_and_policy_evidence() -> None:
    tools = FakeTools()
    incomplete = DataHubContextAdapter(object(), tools=tools).collect_asset(ASSET_URN)

    context = merge_datahub_snapshot(_base_policy_context(), incomplete)
    decision = choose_mode(
        _policy_event(),
        context,
        backend_evidence=_trusted_backend(),
    )

    assert context.context_source is ContextSource.DATAHUB
    assert context.name == "Orders"
    assert context.domain == "Commerce"
    assert context.owners[0].urn == "urn:li:corpuser:alice"
    assert context.upstream == (UPSTREAM_URN,)
    assert context.downstream == (DOWNSTREAM_URN,)
    assert context.lineage_is_complete is False
    assert decision.mode is RemediationMode.BLOCK
    assert BlockReason.INCOMPLETE_LINEAGE in decision.block_reasons
    assert decision.evidence.upstream_asset_count == 1
    assert decision.evidence.downstream_asset_count == 1


def test_pinned_datahub_import_contract_is_installed() -> None:
    assert version("datahub-agent-context") == "1.6.0.15"
    assert version("acryl-datahub") == "1.6.0.6"
    api = adapter_module._load_datahub_api()
    assert callable(api.client_factory)
    assert callable(api.config_factory)
