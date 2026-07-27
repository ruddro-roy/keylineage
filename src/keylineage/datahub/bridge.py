"""Convert a live DataHub snapshot into policy context without inventing facts."""

from __future__ import annotations

from keylineage.datahub.models import (
    DataHubAssetSnapshot,
    DataHubNamedReference,
    DataHubOwnerReference,
)
from keylineage.domain.context import (
    AssetContext,
    ContextSource,
    Owner,
    OwnerType,
)

_OWNER_TYPE_ALIASES = {
    "DATAOWNER": OwnerType.DATA_OWNER,
    "DATA_OWNER": OwnerType.DATA_OWNER,
    "TECHNICAL_OWNER": OwnerType.TECHNICAL_OWNER,
    "PLATFORM_OWNER": OwnerType.PLATFORM_OWNER,
    "SECURITY_OWNER": OwnerType.SECURITY_OWNER,
}


def merge_datahub_snapshot(
    base: AssetContext,
    snapshot: DataHubAssetSnapshot,
) -> AssetContext:
    """Replace catalog-controlled fields with one bounded live snapshot.

    ``base`` supplies non-catalog facts such as cryptographic state and legal-hold
    evidence. DataHub remains authoritative for identity, ownership, taxonomy,
    domain, and lineage. Unknown catalog values become conflicts or safety gates.
    """

    if snapshot.urn != base.asset_urn:
        raise ValueError("DataHub snapshot URN does not match the policy context")

    owners, owner_conflicts = _owners(snapshot.owners)
    conflicts = [*base.context_conflicts, *owner_conflicts]
    name = snapshot.name
    if name is None:
        name = base.name
        conflicts.append("DataHub asset name is missing")

    payload = base.model_dump(exclude={"context_snapshot_hash"})
    payload.update(
        {
            "name": name,
            "context_source": ContextSource.DATAHUB,
            "catalog_collected_at": snapshot.collected_at,
            "owners": owners,
            "domain": _reference_value(snapshot.domain),
            "tags": tuple(_reference_value(item) for item in snapshot.tags),
            "glossary_terms": tuple(
                _reference_value(item) for item in snapshot.glossary_terms
            ),
            "upstream": tuple(node.urn for node in snapshot.upstream.nodes),
            "downstream": tuple(node.urn for node in snapshot.downstream.nodes),
            "lineage_is_complete": (
                not snapshot.upstream.is_truncated
                and not snapshot.downstream.is_truncated
            ),
            "context_conflicts": tuple(dict.fromkeys(conflicts)),
        }
    )
    return AssetContext.model_validate(payload)


def _owners(
    references: tuple[DataHubOwnerReference, ...],
) -> tuple[tuple[Owner, ...], tuple[str, ...]]:
    owners: dict[tuple[str, OwnerType], Owner] = {}
    conflicts: list[str] = []
    for reference in references:
        owner_type = _owner_type(reference)
        if owner_type is None:
            conflicts.append(f"Unsupported DataHub owner type for {reference.urn}")
            continue
        owners[(reference.urn, owner_type)] = Owner(
            urn=reference.urn,
            type=owner_type,
        )
    return (
        tuple(owners[key] for key in sorted(owners, key=lambda item: item[0])),
        tuple(conflicts),
    )


def _owner_type(reference: DataHubOwnerReference) -> OwnerType | None:
    for raw_value in (reference.ownership_type, reference.ownership_type_urn):
        if raw_value is None:
            continue
        normalized = raw_value.rsplit(":", maxsplit=1)[-1].upper().replace("-", "_")
        if normalized in _OWNER_TYPE_ALIASES:
            return _OWNER_TYPE_ALIASES[normalized]
    return None


def _reference_value(reference: DataHubNamedReference | None) -> str | None:
    if reference is None:
        return None
    return reference.name or reference.urn
