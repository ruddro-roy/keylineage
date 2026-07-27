# Rehearsal: `customer_id` to `account_id`

DataHub context: `sha256:6135feca62b53ae22b3a934fc43f4ed1cb6b3eebdf6b745bcab4d7fa543bd98e`
Change ID: `customer-id-to-account-id`
Risk: **HIGH (99/100)**
Approval required: **yes**
Governed source: `analytics.customer_orders`
Compatibility view: `analytics.customer_orders__rehearsal_account_id_9a884383`

## Why this plan

- Source column is marked as a key
- DataHub governance marks the change as sensitive
- DataHub domain or governance marks the asset as critical
- Column lineage identifies 3 downstream consumers
- Known queries reference the source column

## Deployment

1. Create the additive view with `01-expand.sql`.
2. Review or deploy the equivalent `model.sql` and `schema.yml` path.
3. Complete `02-consumer-migration.md`.
4. Keep the destructive contract blocked by `03-contract-gate.md`.

## Required proof

- All DataHub-returned columns are created in a bounded SQLite semantic model.
- Rehearsal must replay 1 DataHub query example(s) against both the governed source and compatibility view.
- A new source row must become visible through the live compatibility view.
- `rollback.sql` must remove only that view and preserve the source table.
- `proof.json` records artifact hashes, query count, structural-probe use, and
  explicitly records that contract execution was false.
