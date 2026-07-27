from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, cast

import pytest
from datahub.emitter.mcp import MetadataChangeProposalWrapper
from datahub.metadata.schema_classes import (
    AssertionInfoClass,
    EditableSchemaMetadataClass,
    QueryPropertiesClass,
    QuerySubjectsClass,
    SchemaMetadataClass,
)
from datahub.sdk.dataset import Dataset
from datahub.sdk.glossary_term import GlossaryTerm
from datahub.sdk.tag import Tag
from pydantic import ValidationError


def _load_demo_module() -> Any:
    path = Path(__file__).parents[2] / "scripts" / "load_rehearsal_demo.py"
    spec = importlib.util.spec_from_file_location("load_rehearsal_demo", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


demo = _load_demo_module()


class _FakeEmitter:
    def __init__(self) -> None:
        self.connected = False
        self.emitted: list[MetadataChangeProposalWrapper] = []

    def test_connection(self) -> None:
        self.connected = True

    def emit(self, proposal: MetadataChangeProposalWrapper) -> None:
        self.emitted.append(proposal)


class _FakeEntities:
    def __init__(self) -> None:
        self.upserts: list[object] = []

    def upsert(self, entity: object) -> None:
        self.upserts.append(entity)


class _FakeLineage:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def add_lineage(
        self,
        *,
        upstream: str,
        downstream: str,
        column_lineage: dict[str, list[str]],
    ) -> None:
        self.calls.append(
            {
                "upstream": upstream,
                "downstream": downstream,
                "column_lineage": column_lineage,
            }
        )


class _FakeClient:
    def __init__(self) -> None:
        self.entities = _FakeEntities()
        self.lineage = _FakeLineage()


def test_demo_datasets_expose_governance_and_key_metadata() -> None:
    datasets = demo._build_datasets()
    source = datasets[0]

    assert len(datasets) == 4
    assert str(source.urn) == demo.ASSET_URN
    assert str(source.domain) == demo.DOMAIN_URN
    assert {tag.tag for tag in source.tags or []} == {
        "urn:li:tag:PII",
        "urn:li:tag:Tier-0",
    }
    assert {term.urn for term in source.terms or []} == {
        demo.CUSTOMER_IDENTIFIER_TERM_URN
    }

    customer_id = next(
        field for field in source.schema if field.field_path == "customer_id"
    )
    assert {tag.tag for tag in customer_id.tags or []} == {"urn:li:tag:PII"}
    assert {term.urn for term in customer_id.terms or []} == {
        demo.CUSTOMER_IDENTIFIER_TERM_URN
    }

    schema = source._get_aspect(SchemaMetadataClass)
    assert schema is not None
    raw_customer_id = next(
        field for field in schema.fields if field.fieldPath == "customer_id"
    )
    assert raw_customer_id.nullable is False
    assert raw_customer_id.isPartOfKey is True

    editable = source._get_aspect(EditableSchemaMetadataClass)
    assert editable is not None
    assert editable.editableSchemaFieldInfo[0].fieldPath == "customer_id"


def test_load_creates_query_lineage_assertion_and_no_decision_placeholder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    emitter = _FakeEmitter()
    client = _FakeClient()

    def emitter_factory(**kwargs: object) -> _FakeEmitter:
        assert kwargs["gms_server"] == "https://datahub.test:8080"
        assert kwargs["token"] == "token"
        assert kwargs["timeout_sec"] == 30
        return emitter

    def client_factory(*, server: str, token: str | None) -> _FakeClient:
        assert server == "https://datahub.test:8080"
        assert token == "token"
        return client

    monkeypatch.setattr(demo, "DatahubRestEmitter", emitter_factory)
    monkeypatch.setattr(demo, "DataHubClient", client_factory)

    urns = demo.load("https://datahub.test:8080/", "token")

    assert emitter.connected
    assert len(urns) == 4
    assert len([item for item in client.entities.upserts if isinstance(item, Tag)]) == 6
    terms = [item for item in client.entities.upserts if isinstance(item, GlossaryTerm)]
    assert [str(term.urn) for term in terms] == [demo.CUSTOMER_IDENTIFIER_TERM_URN]
    datasets = [item for item in client.entities.upserts if isinstance(item, Dataset)]
    assert len(datasets) == 4
    assert len(client.entities.upserts) == 11

    assert len(client.lineage.calls) == len(demo.LINEAGE_PLANS)
    for call, (downstream, mapping, _) in zip(
        client.lineage.calls,
        demo.LINEAGE_PLANS,
        strict=True,
    ):
        assert call == {
            "upstream": demo.ASSET_URN,
            "downstream": downstream,
            "column_lineage": mapping,
        }

    query_properties = [
        proposal
        for proposal in emitter.emitted
        if isinstance(proposal.aspect, QueryPropertiesClass)
    ]
    query_subjects = [
        proposal
        for proposal in emitter.emitted
        if isinstance(proposal.aspect, QuerySubjectsClass)
    ]
    assert len(query_properties) == len(demo.LINEAGE_PLANS)
    assert len(query_subjects) == len(demo.LINEAGE_PLANS)
    assert {
        cast(QueryPropertiesClass, proposal.aspect).statement.value
        for proposal in query_properties
    } == {statement for _, _, statement in demo.LINEAGE_PLANS}
    for proposal in query_properties:
        properties = cast(QueryPropertiesClass, proposal.aspect)
        assert properties.source == "MANUAL"
        assert properties.customProperties["synthetic"] == "true"
        subjects_proposal = next(
            item for item in query_subjects if item.entityUrn == proposal.entityUrn
        )
        subject_entities = {
            subject.entity
            for subject in cast(QuerySubjectsClass, subjects_proposal.aspect).subjects
        }
        assert demo.ASSET_URN in subject_entities
        assert any(entity.endswith(",customer_id)") for entity in subject_entities)

    assertion = next(
        proposal
        for proposal in emitter.emitted
        if proposal.entityUrn == demo.ASSERTION_URN
    )
    assertion_info = cast(AssertionInfoClass, assertion.aspect)
    assert assertion_info.type == "FIELD"
    assert assertion_info.fieldAssertion is not None
    assert assertion_info.fieldAssertion.entity == demo.ASSET_URN
    assert assertion_info.fieldAssertion.fieldValuesAssertion is not None
    assert assertion_info.fieldAssertion.fieldValuesAssertion.operator == "NOT_NULL"
    assert len(emitter.emitted) == 10


def test_loader_reuses_live_connection_url_policy() -> None:
    with pytest.raises(ValidationError):
        demo.load("http://datahub.example.com:8080", None)
