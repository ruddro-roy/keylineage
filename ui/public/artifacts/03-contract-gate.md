# Contract gate: BLOCKED

Context: `sha256:6135feca62b53ae22b3a934fc43f4ed1cb6b3eebdf6b745bcab4d7fa543bd98e`

Rehearsal did **not** execute or emit destructive contract SQL. The governed
source `analytics.customer_orders` still contains `customer_id`.

Do not remove or rename `customer_id` until a separate deployment proves all of:

- [ ] every writer emits `account_id` or writes through an approved compatibility layer;
- [ ] target nullability, uniqueness, key, and foreign-key constraints match;
- [ ] required indexes and access paths exist and have workload evidence;
- [ ] every impacted consumer below has migrated and passed its own tests;
- [ ] the compatibility view has no remaining readers;
- [ ] a rollback that preserves post-migration writes has been rehearsed; and
- [ ] the accountable owner approves a fresh request, context digest, and plan.

Impacted consumers:

- [ ] `customer_lifetime_value` (`urn:li:dataset:(urn:li:dataPlatform:dbt,analytics.customer_lifetime_value,PROD)`), impacted columns `customer_id`: migrate `customer_id` reads to `account_id`.
- [ ] `Customer 360` (`urn:li:dashboard:(looker,customer_360)`), impacted columns `customer_id`: migrate `customer_id` reads to `account_id`.
- [ ] `customer_features` (`urn:li:dataset:(urn:li:dataPlatform:feast,customer_features,PROD)`), impacted columns `entity_id`: validate the mapped dependency on `customer_id` before changing `entity_id`.
