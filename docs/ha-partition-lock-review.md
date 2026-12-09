# HA PostgreSQL partition: retained transaction locks

## Evidence and execution path

On Platform main `4beb2fa`, run `48358992265`, the surviving node B's
`POST /api/v1/events/` timed out after **15.016 s** during the synthetic
database-route partition. Bounded PostgreSQL activity showed two
`idle in transaction` clients and two `transactionid` lock waiters blocked
by those clients. A later doc-only PR #147 run crossed the same step on the
same product code, so the failure is intermittent; it is not evidence that
the retained-lock failure is harmless.

The ingestion path is `platform_modules.access.ui.api_events` →
`platform_modules.connectors.services.source_from_token` →
`platform_modules.access.services.ingest_event` →
`_charge_ingestion_attempt` / `_ingest_event_locked` →
`_lock_ingestion_authority`. Both transaction phases lock the organization
with `SELECT FOR UPDATE`; the second also locks the authenticated collector.
Audit recording locks the organization again. A client isolated after a
transaction starts can no longer guarantee a rollback packet reaches
PostgreSQL. The server may continue to hold its row locks while the client
appears `idle in transaction`; the healthy B then waits on `transactionid`.
The old bounded diagnostic did not identify each backend's client, so the
exact historical blocker statement cannot be reconstructed. New diagnostics
classify the address as survivor or another synthetic client without storing
SQL text, credentials, or raw addresses.

## Change and scope

`PAMOLIVE_HA_MODE=1` requires an explicit
`PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS` of 1000–5000. Django passes
`idle_in_transaction_session_timeout` in PostgreSQL connection startup
options for both web and task processes. The runtime fails before launching
children when this contract is incomplete. URL `options` and `PGOPTIONS`
overrides are rejected. The disposable two-node fixture chooses 3000 ms and
checks the effective PostgreSQL setting; the HTTP timeout stays at 15 s.
The server, rather than a disconnected client, closes idle transactions and
releases their locks. The setting is optional in existing single-node
installations; such installations are not thereby qualified for HA database
partitions. No schema migration or historical data rewrite is involved.

This timeout does not terminate a query still active on PostgreSQL, repair a
database-wide outage, or prove that every transaction in a deployment can
tolerate 3–5 seconds of inactivity. An operator must review long-running
transactions before enabling HA. The 15-second survivor limit must not be
relaxed to mask lock retention.

## Synthetic validation state

The new PostgreSQL regression uses two independent connections and an
`Organization` row: with idle expiry disabled, the survivor's row-lock
acquisition is refused by `lock_timeout`; with server expiry, it succeeds
inside the HTTP deadline. This test and a repeat of the full two-node
database-partition qualification **still require an isolated PostgreSQL
runner**. Local Docker Desktop had no Linux-engine socket, so they were not
executed locally. On local SQLite, the targeted suite ran **41 tests, 0
failures, 3 expected PostgreSQL skips**. Pure configuration tests ran 4/4;
Ruff and `git diff --check` passed. No NAS, production database,
real identity, secret, push, or deployment was used.

The first PR #152 CI reached the P0 trust ceremony unit gate before the
two-node partition step. It failed in `require_test_database`, before any
ceremony, because that P0 test uses the synthetic database qualification flag
without enabling partition mode. The effective GUC check now applies only
when `PAMOLIVE_HA_MODE=1`; the two-node Compose validator still requires that
mode and verifies 3000 ms. A separate local regression exercises the P0
trust fixture without the GUC. The security job found a test-only URL with
synthetic Basic Auth credentials; its URL now contains no credentials, and
the unchanged secret scanner reports no finding for that file. The later
public Engine metadata collector exited 42; its log does not distinguish an
incomplete prerequisite from the collector's bounded error path. This patch
does not change that independent gate.
