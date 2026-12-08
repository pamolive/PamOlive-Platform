-- Explicit, idempotent upgrade for an existing isolated W database.
-- Pre-provision usage_anchor_observer as a separate restricted LOGIN role.
-- Revoke PUBLIC TEMP/CREATE on the database and PUBLIC CREATE on schemas
-- through the installation procedure before enabling cold-history recovery.
BEGIN;
SET LOCAL ROLE usage_anchor_owner;
GRANT USAGE ON SCHEMA pam_usage_anchor TO usage_anchor_observer;
GRANT SELECT ON pam_usage_anchor.contexts,pam_usage_anchor.quotas,
 pam_usage_anchor.leases,pam_usage_anchor.operations,
 pam_usage_anchor.audit_heads,pam_usage_anchor.audit_events TO usage_anchor_observer;
COMMIT;
