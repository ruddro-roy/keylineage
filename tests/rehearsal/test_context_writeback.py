from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

import rehearsal.context as context_module
import rehearsal.writeback as writeback_module
from rehearsal.context import (
    ConnectionSettings,
    DataHubContextError,
    DataHubContextProvider,
)
from rehearsal.domain import ChangeRequest, DataHubChangeContext
from rehearsal.writeback import DataHubProofWriter, WritebackError


@pytest.mark.parametrize(
    ("server", "normalized"),
    [
        ("https://datahub.example.com/", "https://datahub.example.com"),
        (
            "https://datahub.example.com:8443/gms",
            "https://datahub.example.com:8443/gms",
        ),
        ("http://localhost:8080/", "http://localhost:8080"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("http://[::1]:8080/", "http://[::1]:8080"),
    ],
)
def test_connection_settings_accepts_https_and_exact_loopback_http(
    server: str, normalized: str
) -> None:
    assert ConnectionSettings(server=server).server == normalized


@pytest.mark.parametrize(
    "server",
    [
        "http://datahub.example.com",
        "http://localhost.evil.example",
        "http://127.0.0.1.evil.example",
        "http://localhost.",
        "http://localhost@evil.example",
        "http://localhost\\@evil.example",
        "https://user@datahub.example.com",
        "https://user:password@datahub.example.com",
        "https://datahub.example.com#credentials",
        "https://datahub.example.com#",
        "https:///missing-host",
        "ftp://datahub.example.com",
        "http://localhost:not-a-port",
        " https://datahub.example.com",
        "https://datahub.example.com\n",
    ],
)
def test_connection_settings_rejects_unsafe_or_ambiguous_urls(server: str) -> None:
    with pytest.raises(ValidationError):
        ConnectionSettings(server=server)


class FakeReadTools:
    def context(self, client: object):  # type: ignore[no-untyped-def]
        return nullcontext()

    def get_entities(self, urns: list[str]) -> list[dict[str, object]]:
        return [
            {
                "urn": urns[0],
                "properties": {"name": "analytics.customer_orders"},
                "platform": {"properties": {"name": "Postgres"}},
                "ownership": {
                    "owners": [
                        {
                            "owner": {"urn": "urn:li:corpuser:owner"},
                            "type": {"name": "DATAOWNER"},
                        }
                    ]
                },
                "tags": {"tags": [{"tag": {"properties": {"name": "PII"}}}]},
            }
        ]

    def list_schema_fields(self, *args: object, **kwargs: object) -> dict[str, object]:
        return {
            "fields": [
                {
                    "fieldPath": "customer_id",
                    "nativeDataType": "varchar",
                    "isPartOfKey": True,
                },
                {"fieldPath": "amount", "nativeDataType": "numeric"},
            ],
            "remainingCount": 0,
        }

    def get_lineage(self, *args: object, **kwargs: object) -> dict[str, object]:
        return {
            "downstreams": {
                "searchResults": [
                    {
                        "entity": {
                            "urn": "urn:li:dataset:downstream",
                            "properties": {"name": "downstream"},
                            "type": "DATASET",
                        },
                        "degree": 1,
                        "lineageColumns": [
                            "customer_id",
                            {"path": "customer_key"},
                        ],
                    }
                ],
                "start": 0,
                "count": 1,
                "total": 1,
                "offset": 0,
                "returned": 1,
                "hasMore": False,
            }
        }

    def get_dataset_assertions(
        self, *args: object, **kwargs: object
    ) -> dict[str, object]:
        return {
            "success": True,
            "data": {
                "start": 0,
                "count": 1,
                "total": 1,
                "assertions": [
                    {
                        "urn": "urn:li:assertion:one",
                        "type": "FIELD",
                        "latestResultType": "PASSING",
                        "column": "customer_id",
                    }
                ],
            },
        }

    def get_dataset_queries(self, *args: object, **kwargs: object) -> dict[str, object]:
        return {
            "queries": [
                {
                    "properties": {
                        "source": "SYSTEM",
                        "statement": {"value": "SELECT customer_id FROM orders"},
                    }
                }
            ]
        }


def test_live_context_normalization(change_request: ChangeRequest) -> None:
    context = DataHubContextProvider(object(), FakeReadTools()).collect(
        change_request.asset_urn, change_request.source_column
    )
    assert context.asset_name == "analytics.customer_orders"
    assert context.source_field is not None and context.source_field.is_key
    assert context.lineage_complete
    assert context.downstream[0].impacted_columns == (
        "customer_id",
        "customer_key",
    )
    assert context.assertions[0].status == "PASSING"
    assert context.query_examples[0].source == "SYSTEM"


class _IncompleteLineageTools(FakeReadTools):
    def get_lineage(self, *args: object, **kwargs: object) -> dict[str, object]:
        payload = super().get_lineage(*args, **kwargs)
        downstreams = payload["downstreams"]
        assert isinstance(downstreams, dict)
        downstreams.pop("returned")
        return payload


def test_live_context_blocks_when_lineage_pagination_is_missing(
    change_request: ChangeRequest,
) -> None:
    context = DataHubContextProvider(object(), _IncompleteLineageTools()).collect(
        change_request.asset_urn, change_request.source_column
    )

    assert not context.lineage_complete


class _PaginatedAssertionTools(FakeReadTools):
    def __init__(self) -> None:
        self.starts: list[int] = []

    def get_dataset_assertions(
        self, *args: object, **kwargs: object
    ) -> dict[str, object]:
        start = kwargs.get("start")
        assert isinstance(start, int)
        self.starts.append(start)
        total = 21
        page_size = min(20, total - start)
        return {
            "success": True,
            "data": {
                "start": start,
                "count": page_size,
                "total": total,
                "assertions": [
                    {
                        "urn": f"urn:li:assertion:{index}",
                        "type": "FIELD",
                        "latestResultType": (
                            "FAILURE" if index == total - 1 else "SUCCESS"
                        ),
                        "column": "customer_id",
                    }
                    for index in range(start, start + page_size)
                ],
            },
        }


def test_live_context_collects_every_assertion_page_and_normalizes_results(
    change_request: ChangeRequest,
) -> None:
    tools = _PaginatedAssertionTools()
    context = DataHubContextProvider(object(), tools).collect(
        change_request.asset_urn, change_request.source_column
    )

    assert tools.starts == [0, 20]
    assert len(context.assertions) == 21
    assert context.assertions[0].status == "PASSING"
    assert context.assertions[-1].status == "FAILING"


class _NeverRunAssertionTools(FakeReadTools):
    def get_dataset_assertions(
        self, *args: object, **kwargs: object
    ) -> dict[str, object]:
        return {
            "success": True,
            "data": {
                "start": 0,
                "count": 1,
                "total": 1,
                "assertions": [
                    {
                        "urn": "urn:li:assertion:not-run",
                        "type": "FIELD",
                        "column": "customer_id",
                        "runSummary": {"total": 0, "succeeded": 0, "failed": 0},
                    }
                ],
            },
        }


def test_live_context_preserves_agent_context_never_run_status_as_unknown(
    change_request: ChangeRequest,
) -> None:
    context = DataHubContextProvider(object(), _NeverRunAssertionTools()).collect(
        change_request.asset_urn, change_request.source_column
    )

    assert context.assertions[0].status is None


class _EmptyAssertionTools(FakeReadTools):
    def get_dataset_assertions(
        self, *args: object, **kwargs: object
    ) -> dict[str, object]:
        return {
            "success": True,
            "data": {
                "start": 0,
                "count": 0,
                "total": 0,
                "assertions": [],
            },
        }


class _FakeAssertionGraph:
    def __init__(self) -> None:
        self.starts: list[int] = []

    def execute_graphql(
        self,
        query: str,
        variables: dict[str, object] | None = None,
        operation_name: str | None = None,
    ) -> dict[str, object]:
        assert "includeSoftDeleted: false" in query
        assert operation_name == "RehearsalDatasetAssertions"
        assert variables is not None
        start = variables["start"]
        assert isinstance(start, int)
        self.starts.append(start)
        items: list[dict[str, object]] = [
            {
                "urn": "urn:li:assertion:success",
                "info": {
                    "type": "FIELD",
                    "fieldAssertion": {
                        "fieldValuesAssertion": {"field": {"path": "customer_id"}}
                    },
                },
                "runEvents": {"runEvents": [{"result": {"type": "SUCCESS"}}]},
            },
            {
                "urn": "urn:li:assertion:error",
                "info": {"type": "SQL"},
                "runEvents": {"runEvents": [{"result": {"type": "ERROR"}}]},
            },
            {
                "urn": "urn:li:assertion:not-run",
                "info": {"type": "FIELD"},
                "runEvents": {"runEvents": []},
            },
        ]
        items.extend(
            {
                "urn": f"urn:li:assertion:not-run-{index}",
                "info": {"type": "FIELD"},
                "runEvents": {"runEvents": []},
            }
            for index in range(18)
        )
        page = items[start : start + 20]
        return {
            "dataset": {
                "assertions": {
                    "start": start,
                    "count": len(page),
                    "total": len(items),
                    "assertions": page,
                }
            }
        }


def test_live_context_falls_back_to_dataset_assertion_graphql_without_faking_status(
    change_request: ChangeRequest,
) -> None:
    graph = _FakeAssertionGraph()
    context = DataHubContextProvider(
        object(),
        _EmptyAssertionTools(),
        graph_getter=lambda: graph,
    ).collect(change_request.asset_urn, change_request.source_column)

    assert graph.starts == [0, 20]
    assert [signal.status for signal in context.assertions[:3]] == [
        "PASSING",
        "ERROR",
        None,
    ]
    assert len(context.assertions) == 21
    assert context.assertions[0].column == "customer_id"


class _TruncatedAssertionTools(FakeReadTools):
    def get_dataset_assertions(
        self, *args: object, **kwargs: object
    ) -> dict[str, object]:
        return {
            "success": True,
            "data": {
                "start": 0,
                "count": 0,
                "total": 1,
                "assertions": [],
                "truncatedDueToTokenBudget": True,
            },
        }


def test_live_context_fails_closed_when_assertion_pagination_stalls(
    change_request: ChangeRequest,
) -> None:
    with pytest.raises(DataHubContextError):
        DataHubContextProvider(object(), _TruncatedAssertionTools()).collect(
            change_request.asset_urn, change_request.source_column
        )


class FakeWriteTools:
    def __init__(
        self,
        *,
        success: bool = True,
        wrong_document: bool = False,
        omit_tag: bool = False,
        raise_on_add: bool = False,
        omit_document: bool = False,
        expose_document_content: bool = True,
        document_content_override: object = None,
        tamper_after_tag: bool = False,
        missing_content_component: str | None = None,
        missing_after_tag_component: str | None = None,
        raise_on_remove: bool = False,
        remove_success: bool = True,
        leave_tag_after_remove: bool = False,
        mutate_before_add_error: bool = False,
        add_success: bool = True,
        mutate_on_unconfirmed_add: bool = False,
        preexisting_tag: bool = False,
        omit_asset: bool = False,
        raise_on_save: bool = False,
        raise_on_get: bool = False,
    ) -> None:
        self.success = success
        self.wrong_document = wrong_document
        self.omit_tag = omit_tag
        self.raise_on_add = raise_on_add
        self.omit_document = omit_document
        self.expose_document_content = expose_document_content
        self.document_content_override = document_content_override
        self.tamper_after_tag = tamper_after_tag
        self.missing_content_component = missing_content_component
        self.missing_after_tag_component = missing_after_tag_component
        self.raise_on_remove = raise_on_remove
        self.remove_success = remove_success
        self.leave_tag_after_remove = leave_tag_after_remove
        self.mutate_before_add_error = mutate_before_add_error
        self.add_success = add_success
        self.mutate_on_unconfirmed_add = mutate_on_unconfirmed_add
        self.omit_asset = omit_asset
        self.raise_on_save = raise_on_save
        self.raise_on_get = raise_on_get
        self.asset_urn = ""
        self.document_urn: str | None = None
        self.saved_content = ""
        self.tag_applied = preexisting_tag
        self.add_attempted = False
        self.calls: list[str] = []

    def context(self, client: object) -> nullcontext[None]:
        return nullcontext()

    def add_tags(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str] | None = None,
    ) -> dict[str, object]:
        self.calls.append("add_tags")
        self.add_attempted = True
        if self.raise_on_add:
            self.asset_urn = entity_urns[0]
            if self.mutate_before_add_error:
                self.tag_applied = True
            raise RuntimeError("transport")
        self.asset_urn = entity_urns[0]
        if self.add_success or self.mutate_on_unconfirmed_add:
            self.tag_applied = True
        return {"success": self.add_success, "message": "ok"}

    def remove_tags(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str] | None = None,
    ) -> dict[str, object]:
        self.calls.append("remove_tags")
        if self.raise_on_remove:
            raise RuntimeError("rollback transport")
        if self.remove_success and not self.leave_tag_after_remove:
            self.tag_applied = False
        return {"success": self.remove_success, "message": "ok"}

    def save_document(
        self,
        document_type: str,
        title: str,
        content: str,
        urn: str | None = None,
        **kwargs: object,
    ) -> dict[str, object]:
        self.calls.append("save_document")
        if self.raise_on_save:
            raise RuntimeError("document transport")
        self.document_urn = urn
        self.saved_content = content
        related_assets = kwargs.get("related_assets")
        if isinstance(related_assets, list) and related_assets:
            self.asset_urn = str(related_assets[0])
        returned_urn = "urn:li:document:wrong" if self.wrong_document else urn
        return {"success": self.success, "message": "ok", "urn": returned_urn}

    def get_entities(self, urns: list[str]) -> list[dict[str, object]]:
        self.calls.append("get_entities")
        if self.raise_on_get:
            raise RuntimeError("read transport")
        tags = (
            []
            if self.omit_tag or not self.tag_applied
            else [{"tag": {"urn": DataHubProofWriter.VERIFIED_TAG_URN}}]
        )
        entities: list[dict[str, object]] = []
        for urn in urns:
            if urn == self.asset_urn and not self.omit_asset:
                entities.append({"urn": urn, "tags": {"tags": tags}})
            elif urn == self.document_urn and not self.omit_document:
                document: dict[str, object] = {"urn": urn}
                if self.expose_document_content:
                    missing_component = (
                        self.missing_after_tag_component
                        if self.add_attempted
                        else self.missing_content_component
                    )
                    content = (
                        "tampered after verification tag"
                        if self.tamper_after_tag and self.add_attempted
                        else (
                            self.saved_content
                            if self.document_content_override is None
                            else self.document_content_override
                        )
                    )
                    if missing_component != "info":
                        info: dict[str, object] = {}
                        if missing_component != "contents":
                            contents: dict[str, object] = {}
                            if missing_component != "text":
                                contents["text"] = content
                            info["contents"] = contents
                        document["info"] = info
                entities.append(document)
        return entities


class _FakeSdkDocumentEntities:
    def __init__(
        self,
        tools: FakeWriteTools,
        *,
        expose_content: bool,
        gets: list[str],
    ) -> None:
        self._tools = tools
        self._expose_content = expose_content
        self._gets = gets

    def get(self, urn: str) -> SimpleNamespace:
        self._gets.append(urn)
        if urn != self._tools.document_urn:
            return SimpleNamespace(_aspects={})
        contents = (
            SimpleNamespace(text=self._tools.saved_content)
            if self._expose_content
            else SimpleNamespace()
        )
        return SimpleNamespace(
            _aspects={
                "documentInfo": SimpleNamespace(contents=contents),
            }
        )


class _FakeSdkDocumentClient:
    def __init__(
        self,
        tools: FakeWriteTools,
        *,
        expose_content: bool,
        gets: list[str],
    ) -> None:
        self.entities = _FakeSdkDocumentEntities(
            tools,
            expose_content=expose_content,
            gets=gets,
        )


def test_writeback_uses_fresh_read(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools()
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )
    result = writer.write(change_request, context, "{}")
    assert result.fresh_read_verified
    assert result.operations == (
        "save_document",
        "fresh_get_document_and_asset",
        "add_tags",
        "fresh_get_entities",
    )
    assert tools.calls == [
        "save_document",
        "get_entities",
        "add_tags",
        "get_entities",
    ]


def test_writeback_uses_fresh_sdk_document_content_when_agent_context_omits_it(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(expose_document_content=False)
    sdk_gets: list[str] = []
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: _FakeSdkDocumentClient(
            tools,
            expose_content=True,
            gets=sdk_gets,
        ),
        tools=tools,  # type: ignore[arg-type]
    )

    result = writer.write(change_request, context, "exact proof")

    assert result.fresh_read_verified
    assert sdk_gets == [result.document_urn, result.document_urn]


def test_writeback_rejects_document_when_agent_and_sdk_both_omit_content(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(expose_document_content=False)
    sdk_gets: list[str] = []
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: _FakeSdkDocumentClient(
            tools,
            expose_content=False,
            gets=sdk_gets,
        ),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="did not expose proof document content"):
        writer.write(change_request, context, "exact proof")

    assert sdk_gets == [writer.expected_result(change_request).document_urn]
    assert "add_tags" not in tools.calls


def test_writeback_rejects_unconfirmed_mutation(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(success=False)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )
    with pytest.raises(WritebackError):
        writer.write(change_request, context, "{}")
    assert tools.calls == ["save_document"]


@pytest.mark.parametrize("wrong_document", [False, True])
def test_writeback_never_tags_before_document_is_durable(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
    wrong_document: bool,
) -> None:
    tools = FakeWriteTools(
        wrong_document=wrong_document,
        omit_document=not wrong_document,
    )
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError):
        writer.write(change_request, context, "proof")

    assert "add_tags" not in tools.calls


def test_writeback_rejects_mismatched_fresh_document_content_before_tagging(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(document_content_override="tampered proof")
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="content"):
        writer.write(change_request, context, "expected proof")

    assert tools.calls == ["save_document", "get_entities"]


def test_writeback_requires_fresh_asset_state_before_tagging(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(omit_asset=True)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="source asset"):
        writer.write(change_request, context, "proof")

    assert "add_tags" not in tools.calls


@pytest.mark.parametrize("missing_component", ["info", "contents", "text"])
def test_writeback_rejects_document_without_complete_content_before_tagging(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
    missing_component: str,
) -> None:
    tools = FakeWriteTools(missing_content_component=missing_component)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="content"):
        writer.write(change_request, context, "proof")

    assert tools.calls == ["save_document", "get_entities"]


@pytest.mark.parametrize("missing_component", ["info", "contents", "text"])
def test_writeback_rejects_document_without_complete_content_after_tagging(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
    missing_component: str,
) -> None:
    tools = FakeWriteTools(missing_after_tag_component=missing_component)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="content"):
        writer.write(change_request, context, "proof")

    assert not tools.tag_applied
    assert tools.calls == [
        "save_document",
        "get_entities",
        "add_tags",
        "get_entities",
        "remove_tags",
        "get_entities",
    ]


def test_writeback_final_fresh_read_rejects_content_changed_after_tagging(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(tamper_after_tag=True)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="content"):
        writer.write(change_request, context, "expected proof")

    assert tools.calls == [
        "save_document",
        "get_entities",
        "add_tags",
        "get_entities",
        "remove_tags",
        "get_entities",
    ]
    assert not tools.tag_applied


def test_writeback_compensates_ambiguous_tag_transport_failure(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(raise_on_add=True, mutate_before_add_error=True)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="tag write failed"):
        writer.write(change_request, context, "proof")

    assert not tools.tag_applied
    assert tools.calls[-2:] == ["remove_tags", "get_entities"]


def test_writeback_compensates_unconfirmed_tag_response(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(
        add_success=False,
        mutate_on_unconfirmed_add=True,
    )
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="did not confirm add_tags"):
        writer.write(change_request, context, "proof")

    assert not tools.tag_applied
    assert tools.calls[-2:] == ["remove_tags", "get_entities"]


def test_writeback_reports_original_and_compensation_failures(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(tamper_after_tag=True, raise_on_remove=True)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError) as error:
        writer.write(change_request, context, "expected proof")

    assert "different proof document content" in str(error.value)
    assert "compensation failed" in str(error.value)
    assert "rollback transport" in str(error.value)


def test_writeback_requires_fresh_confirmation_of_tag_compensation(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(
        tamper_after_tag=True,
        leave_tag_after_remove=True,
    )
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError) as error:
        writer.write(change_request, context, "expected proof")

    assert "different proof document content" in str(error.value)
    assert "compensation failed" in str(error.value)
    assert "still returned verified tag" in str(error.value)


def test_writeback_failure_preserves_tag_that_preexisted_this_run(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools(preexisting_tag=True, tamper_after_tag=True)
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match="different proof document content"):
        writer.write(change_request, context, "expected proof")

    assert tools.tag_applied
    assert "remove_tags" not in tools.calls


def test_writeback_repeated_success_is_idempotent(
    change_request: ChangeRequest, context: DataHubChangeContext
) -> None:
    tools = FakeWriteTools()
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    first = writer.write(change_request, context, "proof")
    second = writer.write(change_request, context, "proof")

    assert first == second == writer.expected_result(change_request)
    assert tools.tag_applied
    assert "remove_tags" not in tools.calls


def test_expected_result_binds_document_to_full_request(
    change_request: ChangeRequest,
) -> None:
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=FakeWriteTools(),  # type: ignore[arg-type]
    )

    first = writer.expected_result(change_request)
    repeated = writer.expected_result(change_request)
    changed_request = change_request.model_copy(
        update={
            "asset_urn": (
                "urn:li:dataset:(urn:li:dataPlatform:postgres,"
                "analytics.customer_orders_archive,PROD)"
            )
        }
    )
    changed = writer.expected_result(changed_request)
    changed_reason = writer.expected_result(
        change_request.model_copy(update={"reason": "A distinct governed change."})
    )

    assert first == repeated
    assert first.document_urn == (
        "urn:li:document:rehearsal-customer-id-to-account-id-ae9ff1f5ac05533cb4e31eb7"
    )
    assert len(first.document_urn.rsplit("-", maxsplit=1)[1]) == 24
    assert changed.document_urn != first.document_urn
    assert changed_reason.document_urn != first.document_urn


@pytest.mark.parametrize(
    "tools",
    [
        FakeWriteTools(wrong_document=True),
        FakeWriteTools(omit_tag=True),
        FakeWriteTools(raise_on_add=True),
    ],
)
def test_writeback_rejects_unverifiable_proof(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
    tools: FakeWriteTools,
) -> None:
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )
    with pytest.raises(WritebackError):
        writer.write(change_request, context, "{}")


def _settings() -> ConnectionSettings:
    return ConnectionSettings(server="http://localhost:8080")


def test_from_connection_wires_the_installed_datahub_adapter(
    monkeypatch: pytest.MonkeyPatch,
    change_request: ChangeRequest,
) -> None:
    tools = FakeReadTools()
    client = object()
    client_arguments: dict[str, object] = {}

    def client_factory(**kwargs: object) -> object:
        client_arguments.update(kwargs)
        return client

    imported_modules = {
        "datahub_agent_context": SimpleNamespace(
            DataHubContext=tools.context,
            get_graph=lambda: object(),
        ),
        "datahub_agent_context.mcp_tools": SimpleNamespace(
            get_entities=tools.get_entities,
            list_schema_fields=tools.list_schema_fields,
            get_lineage=tools.get_lineage,
            get_dataset_assertions=tools.get_dataset_assertions,
            get_dataset_queries=tools.get_dataset_queries,
        ),
        "datahub.sdk.main_client": SimpleNamespace(DataHubClient=client_factory),
    }
    monkeypatch.setattr(
        context_module,
        "import_module",
        imported_modules.__getitem__,
    )

    provider = DataHubContextProvider.from_connection(
        ConnectionSettings(server="https://datahub.example.com", token="secret")
    )
    live_context = provider.collect(
        change_request.asset_urn,
        change_request.source_column,
    )

    assert client_arguments == {
        "server": "https://datahub.example.com",
        "token": "secret",
    }
    assert live_context.asset_urn == change_request.asset_urn
    assert live_context.source_field is not None


def test_from_connection_explains_when_live_dependencies_are_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_import(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr(context_module, "import_module", missing_import)

    with pytest.raises(DataHubContextError, match="Install the 'datahub' extra"):
        DataHubContextProvider.from_connection(_settings())


def _lineage_payload(results: list[object]) -> dict[str, object]:
    return {
        "downstreams": {
            "searchResults": results,
            "start": 0,
            "count": len(results),
            "total": len(results),
            "offset": 0,
            "returned": len(results),
            "hasMore": False,
        }
    }


def _lineage_result(**overrides: object) -> dict[str, object]:
    result: dict[str, object] = {
        "entity": {
            "urn": "urn:li:dataset:consumer",
            "properties": {"name": "consumer"},
            "type": "DATASET",
        },
        "degree": 1,
        "lineageColumns": ["customer_id"],
    }
    result.update(overrides)
    return result


@pytest.mark.parametrize(
    ("result", "expected_consumers"),
    [
        (42, 0),
        (_lineage_result(entity=42), 0),
        (_lineage_result(entity={"type": "DATASET"}), 0),
        (_lineage_result(degree=0), 1),
        (_lineage_result(lineageColumns="customer_id"), 1),
        (_lineage_result(lineageColumns=[object()]), 1),
        (_lineage_result(lineageColumns=[], schemaField="customer_id"), 1),
        (_lineage_result(lineageColumns=[], schemaField={}), 1),
    ],
)
def test_lineage_is_incomplete_for_malformed_consumer_or_column_shapes(
    result: object,
    expected_consumers: int,
) -> None:
    consumers, complete = context_module._lineage(_lineage_payload([result]))

    assert len(consumers) == expected_consumers
    assert not complete
    if expected_consumers and isinstance(result, dict) and result.get("degree") == 0:
        assert consumers[0].degree == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("hasMore", "false"),
        ("truncatedDueToTokenBudget", "false"),
        ("start", 1),
        ("count", 0),
        ("total", 2),
        ("offset", 1),
        ("returned", 0),
        ("hasMore", True),
        ("truncatedDueToTokenBudget", True),
    ],
)
def test_lineage_requires_complete_non_truncated_pagination(
    field: str,
    value: object,
) -> None:
    payload = _lineage_payload([_lineage_result()])
    downstreams = payload["downstreams"]
    assert isinstance(downstreams, dict)
    downstreams[field] = value

    _, complete = context_module._lineage(payload)

    assert not complete


def test_lineage_accepts_offset_only_agent_context_pagination() -> None:
    payload = _lineage_payload([_lineage_result()])
    downstreams = payload["downstreams"]
    assert isinstance(downstreams, dict)
    downstreams.pop("start")
    downstreams.pop("count")

    consumers, complete = context_module._lineage(payload)

    assert len(consumers) == 1
    assert complete


@pytest.mark.parametrize("missing", ["start", "count"])
def test_lineage_rejects_partial_graphql_pagination_aliases(missing: str) -> None:
    payload = _lineage_payload([_lineage_result()])
    downstreams = payload["downstreams"]
    assert isinstance(downstreams, dict)
    downstreams.pop(missing)

    _, complete = context_module._lineage(payload)

    assert not complete


def _tool_page(
    *,
    start: object = 0,
    count: object = 1,
    total: object = 1,
    assertions: object = None,
    success: object = True,
    truncated: object = False,
) -> dict[str, object]:
    items = (
        [{"urn": "urn:li:assertion:one", "type": "FIELD"}]
        if assertions is None
        else assertions
    )
    return {
        "success": success,
        "data": {
            "start": start,
            "count": count,
            "total": total,
            "assertions": items,
            "truncatedDueToTokenBudget": truncated,
        },
    }


@pytest.mark.parametrize(
    "payload",
    [
        _tool_page(success=False),
        {"success": True, "data": []},
        _tool_page(start=True),
        _tool_page(assertions={}),
        _tool_page(truncated="false"),
        _tool_page(count=2),
        _tool_page(start=1),
        _tool_page(assertions=[42]),
    ],
)
def test_assertion_tool_pages_fail_closed_on_malformed_metadata(
    payload: dict[str, object],
) -> None:
    with pytest.raises(DataHubContextError):
        context_module._tool_assertion_page(payload, 0)


class _SequencedAssertionTools(FakeReadTools):
    def __init__(self, pages: list[dict[str, object]]) -> None:
        self.pages = iter(pages)

    def get_dataset_assertions(
        self, *args: object, **kwargs: object
    ) -> dict[str, object]:
        return next(self.pages)


@pytest.mark.parametrize(
    "second_page",
    [
        _tool_page(start=20, count=1, total=22),
        _tool_page(start=20, count=0, total=21, assertions=[]),
    ],
)
def test_assertion_tool_pagination_rejects_drift_or_stalls(
    second_page: dict[str, object],
) -> None:
    first_items = [
        {"urn": f"urn:li:assertion:{index}", "type": "FIELD"} for index in range(20)
    ]
    first_page = _tool_page(count=20, total=21, assertions=first_items)
    provider = DataHubContextProvider(
        object(),
        _SequencedAssertionTools([first_page, second_page]),
    )

    with pytest.raises(DataHubContextError):
        provider._collect_tool_assertion_items("urn:li:dataset:test")


def test_assertion_collection_rejects_duplicate_urns() -> None:
    duplicate = {"urn": "urn:li:assertion:duplicate", "type": "FIELD"}
    provider = DataHubContextProvider(
        object(),
        _SequencedAssertionTools(
            [_tool_page(count=2, total=2, assertions=[duplicate, duplicate])]
        ),
    )

    with pytest.raises(DataHubContextError, match="duplicate URNs"):
        provider._collect_tool_assertion_items("urn:li:dataset:test")


def test_graphql_assertion_pagination_accepts_a_truthful_empty_collection() -> None:
    graph = _FakeAssertionGraph()
    graph.execute_graphql = lambda *args, **kwargs: {  # type: ignore[method-assign]
        "dataset": {
            "assertions": {
                "start": 0,
                "count": 0,
                "total": 0,
                "assertions": [],
            }
        }
    }

    assert (
        DataHubContextProvider._collect_graph_assertion_items(
            graph,
            "urn:li:dataset:test",
        )
        == []
    )


def test_assertion_normalization_handles_all_supported_column_shapes() -> None:
    signals = context_module._assertions(
        [
            {
                "urn": "urn:li:assertion:metric",
                "info": {
                    "type": "FIELD",
                    "fieldAssertion": {
                        "fieldMetricAssertion": {"field": {"path": "customer_id"}}
                    },
                },
                "runEvents": {"runEvents": [{"result": None}]},
            },
            {
                "urn": "urn:li:assertion:dataset",
                "info": {
                    "type": "DATASET",
                    "datasetAssertion": {"fields": [{"path": "amount"}]},
                },
                "runEvents": {"runEvents": []},
            },
            {
                "urn": "urn:li:assertion:custom",
                "info": {
                    "type": "CUSTOM",
                    "customAssertion": {"field": {"path": "region"}},
                },
                "runEvents": {"runEvents": []},
            },
        ]
    )

    assert [signal.column for signal in signals] == [
        "customer_id",
        "amount",
        "region",
    ]
    assert all(signal.status is None for signal in signals)


@pytest.mark.parametrize("status", [object(), "UNRECOGNIZED"])
def test_assertion_normalization_rejects_untrusted_result_types(status: object) -> None:
    item = {
        "urn": "urn:li:assertion:test",
        "type": "FIELD",
        "latestResultType": status,
    }

    with pytest.raises(DataHubContextError):
        context_module._assertions([item])


def test_assertion_normalization_rejects_missing_identity() -> None:
    with pytest.raises(DataHubContextError, match="incomplete assertion"):
        context_module._assertions([{"urn": "urn:li:assertion:test"}])


@pytest.mark.parametrize(
    ("tools", "message"),
    [
        (FakeWriteTools(raise_on_save=True), "proof document write failed"),
        (FakeWriteTools(raise_on_get=True), "Fresh DataHub read failed"),
    ],
)
def test_writeback_wraps_transport_failures_without_leaking_details(
    change_request: ChangeRequest,
    context: DataHubChangeContext,
    tools: FakeWriteTools,
    message: str,
) -> None:
    writer = DataHubProofWriter(
        _settings(),
        client_factory=lambda: object(),
        tools=tools,  # type: ignore[arg-type]
    )

    with pytest.raises(WritebackError, match=message):
        writer.write(change_request, context, "proof")


def test_writeback_optional_dependency_errors_are_actionable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_import(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr(writeback_module, "import_module", missing_import)

    with pytest.raises(WritebackError, match="Install the 'datahub' extra"):
        DataHubProofWriter._load_client_factory(_settings())
    with pytest.raises(WritebackError, match="do not expose required"):
        DataHubProofWriter._load_tools()


@pytest.mark.parametrize(
    "entity",
    [
        {},
        {"tags": {}},
        {"tags": {"tags": [42, {"tag": "not-a-reference"}]}},
    ],
)
def test_verified_tag_detection_ignores_malformed_catalog_shapes(
    entity: dict[str, object],
) -> None:
    assert not writeback_module._has_tag(
        entity,
        DataHubProofWriter.VERIFIED_TAG_URN,
    )
