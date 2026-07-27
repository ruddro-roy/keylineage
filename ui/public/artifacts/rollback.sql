-- Rehearsal context: sha256:6135feca62b53ae22b3a934fc43f4ed1cb6b3eebdf6b745bcab4d7fa543bd98e
-- Change: customer-id-to-account-id (customer_id -> account_id)
-- Removes only the additive compatibility view.
DROP VIEW IF EXISTS "analytics"."customer_orders__rehearsal_account_id_9a884383";
