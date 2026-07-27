"""Replay-safe DataHub proof writeback with a fresh read-only session check."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from hashlib import sha256
from importlib import import_module
from typing import Protocol, cast

from rehearsal.context import ConnectionSettings
from rehearsal.domain import ChangeRequest, DataHubChangeContext


class WritebackError(RuntimeError):
    """DataHub did not confirm durable proof."""


@dataclass(frozen=True)
class WritebackResult:
    document_urn: str
    operations: tuple[str, ...]
    fresh_read_verified: bool


class ProofWriter(Protocol):
    def expected_result(self, request: ChangeRequest) -> WritebackResult: ...

    def write(
        self,
        request: ChangeRequest,
        context: DataHubChangeContext,
        proof: str,
    ) -> WritebackResult: ...


class _Tools(Protocol):
    def context(self, client: object) -> AbstractContextManager[object]: ...

    def add_tags(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str | None] | None = None,
    ) -> dict[str, object]: ...

    def remove_tags(
        self,
        tag_urns: list[str],
        entity_urns: list[str],
        column_paths: list[str | None] | None = None,
    ) -> dict[str, object]: ...

    def save_document(
        self,
        document_type: str,
        title: str,
        content: str,
        urn: str | None = None,
        topics: list[str] | None = None,
        related_documents: list[str] | None = None,
        related_assets: list[str] | None = None,
    ) -> dict[str, object]: ...

    def get_entities(self, urns: list[str]) -> list[dict[str, object]]: ...


class DataHubProofWriter:
    """Write a stable Decision document and verified-state tag."""

    VERIFIED_TAG_URN = "urn:li:tag:rehearsal-verified"

    def __init__(
        self,
        settings: ConnectionSettings,
        *,
        client_factory: Callable[[], object] | None = None,
        tools: _Tools | None = None,
    ) -> None:
        self._settings = settings
        self._client_factory = client_factory or self._load_client_factory(settings)
        self._tools = tools or self._load_tools()

    def write(
        self,
        request: ChangeRequest,
        context: DataHubChangeContext,
        proof: str,
    ) -> WritebackResult:
        document_urn = self.expected_result(request).document_urn
        document_client = self._client_factory()
        try:
            with self._tools.context(document_client):
                document_response = self._tools.save_document(
                    document_type="Decision",
                    title=f"Rehearsal proof: {request.change_id}",
                    content=proof,
                    urn=document_urn,
                    topics=["schema change", "migration", "rollback"],
                    related_assets=[request.asset_urn],
                )
        except Exception as exc:
            raise WritebackError(
                f"DataHub proof document write failed: {type(exc).__name__}"
            ) from exc
        _require_success(document_response, "save_document")
        if document_response.get("urn") not in (None, document_urn):
            raise WritebackError("DataHub returned a different proof document URN")

        # The asset cannot become verified until a read-only client observes the
        # Decision document as durable catalog state.
        durable_state = self._fresh_entities([document_urn, request.asset_urn])
        durable_document = durable_state.get(document_urn)
        if durable_document is None:
            raise WritebackError("Fresh DataHub read did not return proof document")
        _require_matching_document_content(durable_document, proof)
        durable_asset = durable_state.get(request.asset_urn)
        if durable_asset is None:
            raise WritebackError("Fresh DataHub read did not return source asset")
        tag_preexisted = _has_tag(durable_asset, self.VERIFIED_TAG_URN)

        tag_attempted = False
        try:
            try:
                tag_client = self._client_factory()
                with self._tools.context(tag_client):
                    tag_attempted = True
                    tag_response = self._tools.add_tags(
                        tag_urns=[self.VERIFIED_TAG_URN],
                        entity_urns=[request.asset_urn],
                    )
            except Exception as exc:
                raise WritebackError(
                    f"DataHub verified tag write failed: {type(exc).__name__}"
                ) from exc
            _require_success(tag_response, "add_tags")

            by_urn = self._fresh_entities([request.asset_urn, document_urn])
            if request.asset_urn not in by_urn or document_urn not in by_urn:
                raise WritebackError("Fresh DataHub read did not return written proof")
            if not _has_tag(by_urn[request.asset_urn], self.VERIFIED_TAG_URN):
                raise WritebackError("Fresh DataHub read did not return verified tag")
            _require_matching_document_content(by_urn[document_urn], proof)
        except Exception as original_error:
            if tag_attempted and not tag_preexisted:
                try:
                    self._remove_verified_tag(request.asset_urn)
                except Exception as compensation_error:
                    raise WritebackError(
                        f"{original_error}; verified tag compensation failed: "
                        f"{compensation_error}"
                    ) from original_error
            raise
        return WritebackResult(
            document_urn=document_urn,
            operations=(
                "save_document",
                "fresh_get_document_and_asset",
                "add_tags",
                "fresh_get_entities",
            ),
            fresh_read_verified=True,
        )

    def expected_result(self, request: ChangeRequest) -> WritebackResult:
        """Return the deterministic result the exact proof must declare."""

        return WritebackResult(
            document_urn=_proof_document_urn(request),
            operations=(
                "save_document",
                "fresh_get_document_and_asset",
                "add_tags",
                "fresh_get_entities",
            ),
            fresh_read_verified=True,
        )

    def _remove_verified_tag(self, asset_urn: str) -> None:
        compensation_client = self._client_factory()
        try:
            with self._tools.context(compensation_client):
                response = self._tools.remove_tags(
                    tag_urns=[self.VERIFIED_TAG_URN],
                    entity_urns=[asset_urn],
                )
        except Exception as exc:
            raise WritebackError(
                "DataHub verified tag compensation mutation failed: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        _require_success(response, "remove_tags")

        asset = self._fresh_entities([asset_urn]).get(asset_urn)
        if asset is None:
            raise WritebackError("Fresh DataHub read could not verify tag compensation")
        if _has_tag(asset, self.VERIFIED_TAG_URN):
            raise WritebackError(
                "Fresh DataHub read still returned verified tag after compensation"
            )

    def _fresh_entities(self, urns: list[str]) -> dict[str, Mapping[str, object]]:
        fresh_client = self._client_factory()
        try:
            with self._tools.context(fresh_client):
                entities = self._tools.get_entities(urns)
                by_urn: dict[str, Mapping[str, object]] = {
                    str(entity.get("urn")): entity
                    for entity in entities
                    if isinstance(entity, Mapping) and "error" not in entity
                }
                for urn, entity in tuple(by_urn.items()):
                    if not urn.startswith("urn:li:document:"):
                        continue
                    if _document_content(entity) is not None:
                        continue
                    sdk_content = _sdk_document_content(fresh_client, urn)
                    if sdk_content is not None:
                        by_urn[urn] = _with_document_content(entity, sdk_content)
        except Exception as exc:
            raise WritebackError(
                f"Fresh DataHub read failed: {type(exc).__name__}"
            ) from exc
        return by_urn

    @staticmethod
    def _load_client_factory(settings: ConnectionSettings) -> Callable[[], object]:
        try:
            module = import_module("datahub.sdk.main_client")
            factory = cast(Callable[..., object], module.DataHubClient)
        except (ImportError, AttributeError) as exc:
            raise WritebackError(
                "Install the 'datahub' extra to use proof writeback"
            ) from exc
        token = (
            settings.token.get_secret_value() if settings.token is not None else None
        )
        return lambda: factory(server=settings.server, token=token)

    @staticmethod
    def _load_tools() -> _Tools:
        try:
            context_module = import_module("datahub_agent_context")
            tools_module = import_module("datahub_agent_context.mcp_tools")
            return cast(
                _Tools,
                type(
                    "AgentContextTools",
                    (),
                    {
                        "context": staticmethod(context_module.DataHubContext),
                        "add_tags": staticmethod(tools_module.add_tags),
                        "remove_tags": staticmethod(tools_module.remove_tags),
                        "save_document": staticmethod(tools_module.save_document),
                        "get_entities": staticmethod(tools_module.get_entities),
                    },
                )(),
            )
        except (ImportError, AttributeError) as exc:
            raise WritebackError(
                "Installed DataHub packages do not expose required Agent Context tools"
            ) from exc


def _require_success(response: Mapping[str, object], operation: str) -> None:
    if response.get("success") is not True:
        raise WritebackError(f"DataHub did not confirm {operation}")


def _proof_document_urn(request: ChangeRequest) -> str:
    canonical_request = json.dumps(
        request.model_dump(mode="json"),
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    request_digest = sha256(canonical_request).hexdigest()[:24]
    return f"urn:li:document:rehearsal-{request.change_id}-{request_digest}"


def _has_tag(entity: Mapping[str, object], tag_urn: str) -> bool:
    tags_root = entity.get("tags")
    if not isinstance(tags_root, Mapping):
        return False
    raw_tags = tags_root.get("tags")
    if not isinstance(raw_tags, list):
        return False
    for item in raw_tags:
        if not isinstance(item, Mapping):
            continue
        tag = item.get("tag")
        if isinstance(tag, Mapping) and tag.get("urn") == tag_urn:
            return True
    return False


def _require_matching_document_content(
    entity: Mapping[str, object], expected: str
) -> None:
    content = _document_content(entity)
    if content is None:
        raise WritebackError("Fresh DataHub read did not expose proof document content")
    if content != expected:
        raise WritebackError(
            "Fresh DataHub read returned different proof document content"
        )


def _document_content(entity: Mapping[str, object]) -> str | None:
    info = entity.get("info")
    if not isinstance(info, Mapping):
        return None
    contents = info.get("contents")
    if not isinstance(contents, Mapping):
        return None
    text = contents.get("text")
    return text if isinstance(text, str) else None


def _sdk_document_content(client: object, urn: str) -> str | None:
    entities_client = getattr(client, "entities", None)
    get_entity = getattr(entities_client, "get", None)
    if not callable(get_entity):
        return None
    sdk_entity = cast(Callable[[str], object], get_entity)(urn)
    aspects = getattr(sdk_entity, "_aspects", None)
    document_info = _member(aspects, "documentInfo")
    contents = _member(document_info, "contents")
    text = _member(contents, "text")
    return text if isinstance(text, str) else None


def _member(value: object, name: str) -> object | None:
    if isinstance(value, Mapping):
        return value.get(name)
    return getattr(value, name, None)


def _with_document_content(
    entity: Mapping[str, object], content: str
) -> Mapping[str, object]:
    supplemented = dict(entity)
    raw_info = entity.get("info")
    info = dict(raw_info) if isinstance(raw_info, Mapping) else {}
    raw_contents = info.get("contents")
    contents = dict(raw_contents) if isinstance(raw_contents, Mapping) else {}
    contents["text"] = content
    info["contents"] = contents
    supplemented["info"] = info
    return supplemented
