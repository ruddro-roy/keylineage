"""Load the small, replay-safe KeyLineage demonstration graph into DataHub OSS."""

from __future__ import annotations

import argparse
import hashlib
import json
import os

from datahub.emitter.mcp import MetadataChangeProposalWrapper
from datahub.emitter.rest_emitter import DatahubRestEmitter
from datahub.metadata.schema_classes import (
    CorpUserInfoClass,
    DataPlatformInfoClass,
    DomainPropertiesClass,
    PlatformTypeClass,
    PropertyCardinalityClass,
    StructuredPropertyDefinitionClass,
)
from datahub.sdk.dataset import Dataset
from datahub.sdk.document import Document
from datahub.sdk.main_client import DataHubClient
from datahub.sdk.tag import Tag

ASSET_URN = "urn:li:dataset:(urn:li:dataPlatform:keylineage,customer_orders,PROD)"
DOMAIN_URN = "urn:li:domain:customer-operations"
ENTITY_TYPE_DATASET = "urn:li:entityType:datahub.dataset"
EVENT_ID = "incident-offboarding-001"
TARGET_ID = "demo-customer-orders-v1"
DESIRED_RECIPIENTS = (
    "age1activeoperator0000000000000000000000000000000000000",
    "age1recovery00000000000000000000000000000000000000000",
)
REMOVED_RECIPIENTS = ("age1departingoperator000000000000000000000000000000000000",)


def _stable_demo_run_id() -> str:
    payload = {
        "asset_urn": ASSET_URN,
        "event_id": EVENT_ID,
        "target_id": TARGET_ID,
        "desired_recipients": sorted(DESIRED_RECIPIENTS),
        "removed_recipients": sorted(REMOVED_RECIPIENTS),
    }
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    return f"keylineage-run-{hashlib.sha256(canonical).hexdigest()[:24]}"


def _emit_foundations(emitter: DatahubRestEmitter) -> None:
    aspects: tuple[tuple[str, object], ...] = (
        (
            "urn:li:dataPlatform:keylineage",
            DataPlatformInfoClass(
                name="keylineage",
                displayName="KeyLineage controlled artifacts",
                type=PlatformTypeClass.OTHERS,
                datasetNameDelimiter=".",
            ),
        ),
        (
            DOMAIN_URN,
            DomainPropertiesClass(
                name="Customer Operations",
                description="Customer data products and controlled exports.",
            ),
        ),
        (
            "urn:li:corpuser:customer-data-owner",
            CorpUserInfoClass(
                active=True,
                displayName="Customer Data Owner",
                title="Data Product Owner",
            ),
        ),
        (
            "urn:li:corpuser:platform-security",
            CorpUserInfoClass(
                active=True,
                displayName="Platform Security",
                title="Platform Engineer",
            ),
        ),
    )
    for urn, aspect in aspects:
        emitter.emit(MetadataChangeProposalWrapper(entityUrn=urn, aspect=aspect))

    property_definitions = {
        "keylineage.runId": ("KeyLineage run ID", "string"),
        "keylineage.status": ("KeyLineage status", "string"),
        "keylineage.keyGeneration": ("Key generation", "number"),
        "keylineage.mode": ("Remediation mode", "string"),
        "keylineage.planDigest": ("Plan digest", "string"),
    }
    for qualified_name, (display_name, value_type) in property_definitions.items():
        emitter.emit(
            MetadataChangeProposalWrapper(
                entityUrn=f"urn:li:structuredProperty:{qualified_name}",
                aspect=StructuredPropertyDefinitionClass(
                    qualifiedName=qualified_name,
                    displayName=display_name,
                    description="Managed by the KeyLineage demonstration.",
                    valueType=f"urn:li:dataType:datahub.{value_type}",
                    entityTypes=[ENTITY_TYPE_DATASET],
                    cardinality=PropertyCardinalityClass.SINGLE,
                ),
            )
        )


def _upsert_graph(client: DataHubClient) -> tuple[str, ...]:
    for name, display_name, description in (
        ("PII", "PII", "Personally identifiable information."),
        ("encrypted", "Encrypted", "Content is stored as an encrypted artifact."),
        (
            "keylineage-verified",
            "KeyLineage verified",
            "Latest KeyLineage remediation completed and was verified.",
        ),
        (
            "keylineage-remediated",
            "KeyLineage remediated",
            "A KeyLineage remediation result is recorded for this asset.",
        ),
        ("keylineage", "KeyLineage", "Managed by KeyLineage."),
        (
            "lineage-aware-remediation",
            "Lineage-aware remediation",
            "Operational remediation evidence informed by data lineage.",
        ),
    ):
        client.entities.upsert(
            Tag(name=name, display_name=display_name, description=description)
        )

    owner = "urn:li:corpuser:customer-data-owner"
    platform_owner = "urn:li:corpuser:platform-security"
    datasets = (
        Dataset(
            platform="keylineage",
            name="checkout_events",
            display_name="Checkout events",
            description="Synthetic checkout events feeding the customer export.",
            owners=[(owner, "DATAOWNER")],
            domain=DOMAIN_URN,
            tags=["urn:li:tag:PII"],
            schema=[
                ("customer_id", "string", "Synthetic customer identifier"),
                ("order_total", "number", "Synthetic order total"),
            ],
        ),
        Dataset(
            platform="keylineage",
            name="customer_profiles",
            display_name="Customer profiles",
            description="Synthetic customer profile source.",
            owners=[(owner, "DATAOWNER")],
            domain=DOMAIN_URN,
            tags=["urn:li:tag:PII"],
            schema=[
                ("customer_id", "string", "Synthetic customer identifier"),
                ("segment", "string", "Synthetic customer segment"),
            ],
        ),
        Dataset(
            platform="keylineage",
            name="customer_orders",
            display_name="Encrypted customer orders export",
            description=(
                "Controlled synthetic customer export awaiting an offboarding "
                "remediation run."
            ),
            owners=[
                (owner, "DATAOWNER"),
                (platform_owner, "TECHNICAL_OWNER"),
            ],
            domain=DOMAIN_URN,
            tags=["urn:li:tag:PII", "urn:li:tag:encrypted"],
            schema=[
                ("customer_id", "string", "Synthetic customer identifier"),
                ("segment", "string", "Synthetic customer segment"),
                ("total_orders", "number", "Synthetic lifetime order count"),
            ],
        ),
        Dataset(
            platform="keylineage",
            name="customer_lifetime_value",
            display_name="Customer lifetime value",
            description="Synthetic model input derived from the controlled export.",
            owners=[(owner, "DATAOWNER")],
            domain=DOMAIN_URN,
            tags=["urn:li:tag:PII"],
        ),
        Dataset(
            platform="keylineage",
            name="marketing_activation_bundle",
            display_name="Marketing activation bundle",
            description="Synthetic downstream activation dataset.",
            owners=[(owner, "DATAOWNER")],
            domain=DOMAIN_URN,
            tags=["urn:li:tag:PII"],
        ),
    )
    urns: list[str] = []
    for dataset in datasets:
        client.entities.upsert(dataset)
        urns.append(str(dataset.urn))

    upstreams = (
        "urn:li:dataset:(urn:li:dataPlatform:keylineage,checkout_events,PROD)",
        "urn:li:dataset:(urn:li:dataPlatform:keylineage,customer_profiles,PROD)",
    )
    downstreams = (
        "urn:li:dataset:(urn:li:dataPlatform:keylineage,customer_lifetime_value,PROD)",
        "urn:li:dataset:(urn:li:dataPlatform:keylineage,marketing_activation_bundle,PROD)",
    )
    for upstream in upstreams:
        client.lineage.add_lineage(upstream=upstream, downstream=ASSET_URN)
    for downstream in downstreams:
        client.lineage.add_lineage(upstream=ASSET_URN, downstream=downstream)

    shared = Document.create_document(
        id="__system_shared_documents",
        title="Shared",
        text="Shared documents created through DataHub agents.",
        subtype="Folder",
        show_in_global_context=True,
    )
    client.entities.upsert(shared)
    run_id = _stable_demo_run_id()
    pending_run = Document.create_document(
        id=run_id,
        title=f"KeyLineage offboarding {run_id}",
        text="KeyLineage remediation is ready for explicit approval.",
        subtype="Decision",
        parent_document=str(shared.urn),
        related_assets=[ASSET_URN],
        tags=["urn:li:tag:keylineage", "urn:li:tag:lineage-aware-remediation"],
        show_in_global_context=True,
    )
    client.entities.upsert(pending_run)
    return tuple(urns)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--server",
        default=os.environ.get("DATAHUB_SERVER", "http://localhost:8080"),
    )
    args = parser.parse_args()
    token = os.environ.get("DATAHUB_TOKEN")
    emitter = DatahubRestEmitter(
        gms_server=args.server,
        token=token,
        timeout_sec=30,
        retry_max_times=3,
    )
    emitter.test_connection()
    _emit_foundations(emitter)
    client = DataHubClient(server=args.server, token=token)
    urns = _upsert_graph(client)
    print(
        json.dumps(
            {
                "status": "ready",
                "asset_urn": ASSET_URN,
                "entities_upserted": len(urns),
                "run_document_urn": f"urn:li:document:{_stable_demo_run_id()}",
                "upstream_count": 2,
                "downstream_count": 2,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
