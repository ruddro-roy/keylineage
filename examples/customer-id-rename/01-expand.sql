-- Rehearsal context: sha256:6135feca62b53ae22b3a934fc43f4ed1cb6b3eebdf6b745bcab4d7fa543bd98e
-- Change: customer-id-to-account-id (customer_id -> account_id)
-- Additive only: the governed source relation is never altered.
CREATE OR REPLACE VIEW "analytics"."customer_orders__rehearsal_account_id_9a884383" AS
SELECT
    "customer_id",
    "order_total",
    "created_at",
    "customer_id" AS "account_id"
FROM "analytics"."customer_orders";
