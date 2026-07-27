"""Load a replay-safe, synthetic schema-change graph into DataHub OSS."""

from __future__ import annotations

import argparse
import hashlib
import os

from datahub.emitter import mce_builder
from datahub.emitter.mcp import MetadataChangeProposalWrapper
from datahub.emitter.rest_emitter import DatahubRestEmitter
from datahub.metadata.schema_classes import (
    AssertionInfoClass,
    AssertionStdOperatorClass,
    AssertionTypeClass,
    AuditStampClass,
    CorpUserInfoClass,
    DataPlatformInfoClass,
    DomainPropertiesClass,
    FieldAssertionInfoClass,
    FieldAssertionTypeClass,
    FieldValuesAssertionClass,
    FieldValuesFailThresholdClass,
    FieldValuesFailThresholdTypeClass,
    NumberTypeClass,
    PlatformTypeClass,
    QueryLanguageClass,
    QueryPropertiesClass,
    QuerySourceClass,
    QueryStatementClass,
    QuerySubjectClass,
    QuerySubjectsClass,
    SchemaFieldClass,
    SchemaFieldDataTypeClass,
    SchemaFieldSpecClass,
    StringTypeClass,
    TimeTypeClass,
)
from datahub.metadata.urns import QueryUrn
from datahub.sdk.dataset import Dataset
from datahub.sdk.glossary_term import GlossaryTerm
from datahub.sdk.main_client import DataHubClient
from datahub.sdk.tag import Tag
from pydantic import SecretStr

from rehearsal.context import ConnectionSettings

ASSET_URN = (
    "urn:li:dataset:(urn:li:dataPlatform:postgres,analytics.customer_orders,PROD)"
)
OWNER_URN = "urn:li:corpuser:customer-data-owner"
DOMAIN_URN = "urn:li:domain:customer-operations"
CUSTOMER_IDENTIFIER_TERM_URN = "urn:li:glossaryTerm:CustomerIdentifier"
ASSERTION_URN = "urn:li:assertion:rehearsal-customer-orders-customer-id-not-null"
SYSTEM_ACTOR_URN = "urn:li:corpuser:__datahub_system"

LINEAGE_PLANS: tuple[
    tuple[str, dict[str, list[str]], str],
    ...,
] = (
    (
        "urn:li:dataset:(urn:li:dataPlatform:postgres,"
        "analytics.customer_lifetime_value,PROD)",
        {"customer_id": ["customer_id"]},
        """SELECT
  customer_id,
  SUM(order_total) AS lifetime_value
FROM analytics.customer_orders
GROUP BY customer_id""",
    ),
    (
        "urn:li:dataset:(urn:li:dataPlatform:postgres,analytics.customer_360,PROD)",
        {"customer_id": ["customer_id"]},
        """SELECT
  customer_id,
  COUNT(*) AS order_count
FROM analytics.customer_orders
GROUP BY customer_id""",
    ),
    (
        "urn:li:dataset:(urn:li:dataPlatform:postgres,"
        "analytics.customer_features,PROD)",
        {"entity_id": ["customer_id"]},
        """SELECT
  customer_id AS entity_id,
  SUM(
    CASE
      WHEN created_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'
      THEN order_total
      ELSE 0
    END
  ) AS order_total_30d
FROM analytics.customer_orders
GROUP BY customer_id""",
    ),
)


def _schema_field(
    field_path: str,
    native_type: str,
    description: str,
    *,
    nullable: bool,
    is_part_of_key: bool = False,
) -> SchemaFieldClass:
    if native_type in {"varchar", "text"}:
        logical_type = StringTypeClass()
    elif native_type in {"bigint", "numeric"}:
        logical_type = NumberTypeClass()
    elif native_type == "timestamp":
        logical_type = TimeTypeClass()
    else:  # pragma: no cover - keep additions explicit instead of guessing a type.
        raise ValueError(f"Unsupported demo schema type: {native_type}")
    return SchemaFieldClass(
        fieldPath=field_path,
        nativeDataType=native_type,
        type=SchemaFieldDataTypeClass(type=logical_type),
        nullable=nullable,
        description=description,
        isPartOfKey=is_part_of_key,
    )


def _build_datasets() -> tuple[Dataset, ...]:
    datasets = (
        Dataset(
            platform="postgres",
            name="analytics.customer_orders",
            display_name="Customer orders",
            description="Shared governed orders model used by multiple consumers.",
            owners=[(OWNER_URN, "DATAOWNER")],
            domain=DOMAIN_URN,
            tags=["urn:li:tag:PII", "urn:li:tag:Tier-0"],
            terms=[CUSTOMER_IDENTIFIER_TERM_URN],
            schema=[
                _schema_field(
                    "customer_id",
                    "varchar",
                    "Stable customer identifier and join key.",
                    nullable=False,
                    is_part_of_key=True,
                ),
                _schema_field(
                    "order_total",
                    "numeric",
                    "Order amount.",
                    nullable=False,
                ),
                _schema_field(
                    "created_at",
                    "timestamp",
                    "Order creation time.",
                    nullable=False,
                ),
            ],
        ),
        Dataset(
            platform="postgres",
            name="analytics.customer_lifetime_value",
            display_name="Customer lifetime value",
            description="Aggregate customer value derived from governed orders.",
            owners=[(OWNER_URN, "DATAOWNER")],
            domain=DOMAIN_URN,
            schema=[
                _schema_field(
                    "customer_id",
                    "varchar",
                    "Customer identifier.",
                    nullable=False,
                    is_part_of_key=True,
                ),
                _schema_field(
                    "lifetime_value",
                    "numeric",
                    "Lifetime value.",
                    nullable=False,
                ),
            ],
        ),
        Dataset(
            platform="postgres",
            name="analytics.customer_360",
            display_name="Customer 360 mart",
            description="Customer-level order summary used by operations.",
            owners=[(OWNER_URN, "DATAOWNER")],
            domain=DOMAIN_URN,
            schema=[
                _schema_field(
                    "customer_id",
                    "varchar",
                    "Customer identifier.",
                    nullable=False,
                    is_part_of_key=True,
                ),
                _schema_field(
                    "order_count",
                    "bigint",
                    "Customer order count.",
                    nullable=False,
                ),
            ],
        ),
        Dataset(
            platform="postgres",
            name="analytics.customer_features",
            display_name="Customer feature table",
            description="Customer features consumed by production scoring jobs.",
            owners=[(OWNER_URN, "DATAOWNER")],
            domain=DOMAIN_URN,
            schema=[
                _schema_field(
                    "entity_id",
                    "varchar",
                    "Feature entity identifier mapped from customer_id.",
                    nullable=False,
                    is_part_of_key=True,
                ),
                _schema_field(
                    "order_total_30d",
                    "numeric",
                    "Rolling order total.",
                    nullable=False,
                ),
            ],
        ),
    )
    for dataset, identifier_field in zip(
        datasets,
        ("customer_id", "customer_id", "customer_id", "entity_id"),
        strict=True,
    ):
        field = next(
            item for item in dataset.schema if item.field_path == identifier_field
        )
        field.set_tags(["urn:li:tag:PII"])
        field.set_terms([CUSTOMER_IDENTIFIER_TERM_URN])
    return datasets


def _assertion() -> MetadataChangeProposalWrapper:
    """Define a real catalog assertion without fabricating an execution result."""
    return MetadataChangeProposalWrapper(
        entityUrn=ASSERTION_URN,
        aspect=AssertionInfoClass(
            type=AssertionTypeClass.FIELD,
            description="customer_id must never be null in customer_orders.",
            customProperties={
                "managed_by": "Rehearsal demo loader",
                "execution_status": "Definition only; no warehouse run was fabricated",
            },
            source=mce_builder.make_assertion_source(),
            fieldAssertion=FieldAssertionInfoClass(
                type=FieldAssertionTypeClass.FIELD_VALUES,
                entity=ASSET_URN,
                fieldValuesAssertion=FieldValuesAssertionClass(
                    field=SchemaFieldSpecClass(
                        path="customer_id",
                        type="STRING",
                        nativeType="varchar",
                    ),
                    operator=AssertionStdOperatorClass.NOT_NULL,
                    failThreshold=FieldValuesFailThresholdClass(
                        type=FieldValuesFailThresholdTypeClass.COUNT,
                        value=0,
                    ),
                    excludeNulls=False,
                ),
            ),
        ),
    )


def _query_metadata(
    downstream: str,
    mapping: dict[str, list[str]],
    statement: str,
) -> tuple[MetadataChangeProposalWrapper, MetadataChangeProposalWrapper]:
    """Create query examples without DataHub's optional SQL parser dependency."""
    query_id = hashlib.sha256(statement.encode("utf-8")).hexdigest()
    query_urn = QueryUrn(query_id).urn()
    subject_urns = [ASSET_URN, downstream]
    for downstream_field, upstream_fields in mapping.items():
        subject_urns.extend(
            mce_builder.make_schema_field_urn(ASSET_URN, field)
            for field in upstream_fields
        )
        subject_urns.append(
            mce_builder.make_schema_field_urn(downstream, downstream_field)
        )
    subjects = [QuerySubjectClass(entity=urn) for urn in dict.fromkeys(subject_urns)]
    audit_stamp = AuditStampClass(time=0, actor=SYSTEM_ACTOR_URN)
    return (
        MetadataChangeProposalWrapper(
            entityUrn=query_urn,
            aspect=QueryPropertiesClass(
                statement=QueryStatementClass(
                    value=statement,
                    language=QueryLanguageClass.SQL,
                ),
                source=QuerySourceClass.MANUAL,
                created=audit_stamp,
                lastModified=audit_stamp,
                name="Synthetic Rehearsal consumer query",
                description=(
                    "Replayable demo query associated with the governed source and "
                    "its downstream consumer."
                ),
                customProperties={
                    "managed_by": "Rehearsal demo loader",
                    "synthetic": "true",
                },
            ),
        ),
        MetadataChangeProposalWrapper(
            entityUrn=query_urn,
            aspect=QuerySubjectsClass(subjects=subjects),
        ),
    )


def load(server: str, token: str | None) -> tuple[str, ...]:
    settings = ConnectionSettings(
        server=server,
        token=SecretStr(token) if token is not None else None,
        timeout_seconds=30,
    )
    normalized_token = (
        settings.token.get_secret_value() if settings.token is not None else None
    )
    emitter = DatahubRestEmitter(
        gms_server=settings.server,
        token=normalized_token,
        timeout_sec=settings.timeout_seconds,
        retry_max_times=3,
    )
    emitter.test_connection()
    foundations: tuple[tuple[str, object], ...] = (
        (
            "urn:li:dataPlatform:postgres",
            DataPlatformInfoClass(
                name="postgres",
                displayName="Postgres",
                type=PlatformTypeClass.RELATIONAL_DB,
                datasetNameDelimiter=".",
            ),
        ),
        (
            DOMAIN_URN,
            DomainPropertiesClass(
                name="Customer Operations",
                description="Tier-0 customer analytics data products.",
            ),
        ),
        (
            OWNER_URN,
            CorpUserInfoClass(
                active=True,
                displayName="Customer Data Owner",
                title="Data Product Owner",
            ),
        ),
    )
    for urn, aspect in foundations:
        emitter.emit(MetadataChangeProposalWrapper(entityUrn=urn, aspect=aspect))

    client = DataHubClient(server=settings.server, token=normalized_token)
    for name, description in (
        ("PII", "Personally identifiable information."),
        ("Tier-0", "Business-critical data product."),
        ("rehearsal-verified", "Latest Rehearsal migration proof was verified."),
        ("schema change", "Schema-change decision documents."),
        ("migration", "Migration planning and execution evidence."),
        ("rollback", "Rollback plans and executed rollback evidence."),
    ):
        client.entities.upsert(
            Tag(name=name, display_name=name, description=description)
        )
    client.entities.upsert(
        GlossaryTerm(
            id="CustomerIdentifier",
            display_name="Customer Identifier",
            definition=(
                "Stable identifier used to join customer records across governed "
                "data products."
            ),
            owners=[(OWNER_URN, "DATAOWNER")],
            domain=DOMAIN_URN,
        )
    )
    datasets = _build_datasets()
    urns: list[str] = []
    for dataset in datasets:
        client.entities.upsert(dataset)
        urns.append(str(dataset.urn))

    for downstream, mapping, transformation_sql in LINEAGE_PLANS:
        client.lineage.add_lineage(
            upstream=ASSET_URN,
            downstream=downstream,
            column_lineage=mapping,
        )
        for proposal in _query_metadata(downstream, mapping, transformation_sql):
            emitter.emit(proposal)
    emitter.emit(_assertion())
    return tuple(urns)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--server",
        default=os.environ.get("DATAHUB_SERVER", "http://localhost:8080"),
    )
    args = parser.parse_args()
    urns = load(args.server, os.environ.get("DATAHUB_TOKEN"))
    print(f"Loaded {len(urns)} replay-safe Rehearsal datasets into {args.server}.")


if __name__ == "__main__":
    main()
