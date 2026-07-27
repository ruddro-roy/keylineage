# Consumer migration

Context: `sha256:6135feca62b53ae22b3a934fc43f4ed1cb6b3eebdf6b745bcab4d7fa543bd98e`
Compatibility view: `analytics.customer_orders__rehearsal_account_id_9a884383`

The governed source is unchanged. The compatibility view exposes every existing
column plus `customer_id AS account_id` and therefore reflects ongoing source writes.

- [ ] `customer_lifetime_value` (`urn:li:dataset:(urn:li:dataPlatform:dbt,analytics.customer_lifetime_value,PROD)`), impacted columns `customer_id`: migrate `customer_id` reads to `account_id`.
- [ ] `Customer 360` (`urn:li:dashboard:(looker,customer_360)`), impacted columns `customer_id`: migrate `customer_id` reads to `account_id`.
- [ ] `customer_features` (`urn:li:dataset:(urn:li:dataPlatform:feast,customer_features,PROD)`), impacted columns `entity_id`: validate the mapped dependency on `customer_id` before changing `entity_id`.

- [ ] Known queries updated and validated.
- [ ] Every writer prerequisite in `03-contract-gate.md` is proven.
- [ ] A separate owner approval is bound to a fresh DataHub context.
