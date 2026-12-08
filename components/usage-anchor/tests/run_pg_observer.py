"""Synthetic PostgreSQL 17 observer grants and historical-upgrade smoke.

This program is restricted to the dedicated GitHub Actions service database.
It neither discovers targets nor accepts a DSN from the environment.
"""

import hashlib
import importlib
import json
import os
import secrets
import sys
from pathlib import Path
from types import SimpleNamespace

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parents[1]
DB = "usage_anchor_ci"
HOST = "127.0.0.1"
PORT = 5432
CONTEXT = "00000000-0000-4000-8000-000000000101"
INSTALLATION = "00000000-0000-4000-8000-000000000102"
ORGANIZATION = "00000000-0000-4000-8000-000000000103"
INCARNATION = "00000000-0000-4000-8000-000000000104"
LEDGER = "00000000-0000-4000-8000-000000000105"
VAULT_INSTANCE = "00000000-0000-4000-8000-000000000106"
OPERATION = "00000000-0000-4000-8000-000000000107"
RESERVATION = "00000000-0000-4000-8000-000000000108"
IDEMPOTENCY = "00000000-0000-4000-8000-000000000109"
SLOT_SHA = "a" * 64
VAULT_DER_SHA = "b" * 64
LEGACY_SCHEMA_SHA = "5a87319a26fe9db826cbc82130f3dff06e9a5e3749b67e5c09ab40cc969bf188"


class SyntheticSlot:
    context_id = CONTEXT
    witness_incarnation = INCARNATION
    source_sha256 = SLOT_SHA
    lease_epoch = 1
    purposes = (("vault-w1", "usage-anchor.vault/1"),)
    principals = (SimpleNamespace(service_id="vault-w1", certificate_sha256=(VAULT_DER_SHA,)),)

    def expected(self):
        return {
            "installation_id": INSTALLATION,
            "organization_id": ORGANIZATION,
            "ledger_incarnation": LEDGER,
        }


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def connect(user, password, *, autocommit=True):
    return psycopg.connect(
        host=HOST, port=PORT, dbname=DB, user=user, password=password,
        connect_timeout=3, autocommit=autocommit,
    )


def read_context(observer):
    with observer.cursor() as cursor:
        cursor.execute(
            "SELECT serving_state FROM pam_usage_anchor.contexts WHERE context_id=%s",
            (CONTEXT,),
        )
        require(cursor.fetchone() == ("closed",), "closed context changed")
        cursor.execute("SELECT count(*) FROM pam_usage_anchor.audit_events")
        require(cursor.fetchone() == (1,), "audit rows changed")


def deny(observer, statement):
    with observer.cursor() as cursor:
        try:
            cursor.execute(statement)
        except psycopg.Error as error:
            require(error.sqlstate == "42501", f"wrong SQL refusal for {statement}")
            return
    raise AssertionError(f"observer executed forbidden SQL: {statement}")


def verify_observer(observer):
    sys.path.insert(0, str(ROOT))
    role_guard = importlib.import_module("pamolive_usage_anchor.ledger").role_guard
    with observer.transaction(), observer.cursor(row_factory=dict_row) as cursor:
        role_guard(cursor, observer=True)
    with observer.cursor() as cursor:
        cursor.execute(
            """SELECT current_user=session_user AND current_user='usage_anchor_observer',
                      has_schema_privilege(current_user,'pam_usage_anchor','USAGE'),
                      has_table_privilege(current_user,'pam_usage_anchor.contexts','SELECT'),
                      has_table_privilege(current_user,'pam_usage_anchor.audit_events','SELECT'),
                      has_table_privilege(current_user,'pam_usage_anchor.activations','SELECT'),
                      has_table_privilege(current_user,'pam_usage_anchor.proof_uses','SELECT'),
                      has_database_privilege(current_user,current_database(),'TEMP'),
                      has_database_privilege(current_user,current_database(),'CREATE'),
                      has_schema_privilege(current_user,'pam_usage_anchor','CREATE'),
                      has_table_privilege(current_user,'pam_usage_anchor.contexts',
                                          'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
                      has_function_privilege(current_user,
                          'pam_usage_anchor.operation_transition()','EXECUTE'),
                      EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m
                             JOIN pg_catalog.pg_roles r ON r.oid=m.member
                             WHERE r.rolname=current_user)"""
        )
        require(
            cursor.fetchone()
            == (True, True, True, True, False, False, False, False, False, False, False, False),
            "observer privilege profile is not read-only",
        )
    read_context(observer)
    for statement in (
        "UPDATE pam_usage_anchor.contexts SET serving_state='open'",
        "DELETE FROM pam_usage_anchor.contexts",
        "INSERT INTO pam_usage_anchor.audit_events DEFAULT VALUES",
        "CREATE TEMP TABLE usage_anchor_forbidden (id integer)",
        "CREATE SCHEMA usage_anchor_forbidden",
        "SET ROLE usage_anchor_runtime",
        "SELECT count(*) FROM pam_usage_anchor.activations",
        "SELECT count(*) FROM pam_usage_anchor.proof_uses",
    ):
        deny(observer, statement)


def seed_closed_history(cursor):
    sys.path.insert(0, str(ROOT))
    codec = importlib.import_module("pamolive_usage_anchor.codec")
    archive = importlib.import_module("pamolive_usage_anchor.audit_archive")
    event = codec.encode(
        {"event": "closed_and_fenced", "operation_id": CONTEXT, "at": 1, "digest": ""},
        4096,
    )
    event_sha = hashlib.sha256(
        archive.AUDIT_DOMAIN + bytes.fromhex(archive.GENESIS_SHA256) + event
    ).hexdigest()
    cursor.execute(
        """INSERT INTO pam_usage_anchor.contexts
           (context_id,installation_id,tenant_id,witness_incarnation,
            slot_sha256,serving_state)
           VALUES (%s,%s,%s,%s,%s,'closed')""",
        (CONTEXT, INSTALLATION, ORGANIZATION, INCARNATION, SLOT_SHA),
    )
    cursor.execute(
        "INSERT INTO pam_usage_anchor.quotas(context_id,service_id) VALUES (%s,'vault-w1')",
        (CONTEXT,),
    )
    cursor.execute(
        """INSERT INTO pam_usage_anchor.leases
           (context_id,service_id,incarnation,owner_der,epoch,issued_at,
            expires_at,serving_state)
           VALUES (%s,'vault-w1',%s,%s,2,1,2,'closed')""",
        (CONTEXT, LEDGER, VAULT_DER_SHA),
    )
    cursor.execute(
        """INSERT INTO pam_usage_anchor.operations
           (operation_id,context_id,broker_service,operation,idempotency_key,
            vault_service,vault_instance,vault_der,reservation_id,lease_epoch,
            slot_sha256,binding,baseline,transcript,body_hash,bound_response,
            issued_at,expires_at,state,final_bundle,final_digest,terminal_response)
           VALUES (%(operation_id)s,%(context_id)s,'broker-w1',
                   'technical-credential.release.prepare',%(idempotency_key)s,
                   'vault-w1',%(vault_instance)s,%(vault_der)s,%(reservation_id)s,
                   1,%(slot_sha)s,%(binding)s,%(baseline)s,%(transcript)s,
                   %(body_hash)s,%(bound_response)s,1,2,'consumed_no_release',
                   %(final_bundle)s,%(final_digest)s,%(terminal_response)s)""",
        {
            "operation_id": OPERATION,
            "context_id": CONTEXT,
            "idempotency_key": IDEMPOTENCY,
            "vault_instance": VAULT_INSTANCE,
            "vault_der": VAULT_DER_SHA,
            "reservation_id": RESERVATION,
            "slot_sha": SLOT_SHA,
            "binding": b"synthetic binding",
            "baseline": b"synthetic baseline",
            "transcript": b"synthetic transcript",
            "body_hash": "c" * 64,
            "bound_response": b"synthetic bound response",
            "final_bundle": b"synthetic final bundle",
            "final_digest": "d" * 64,
            "terminal_response": b"synthetic terminal response",
        },
    )
    cursor.execute(
        "INSERT INTO pam_usage_anchor.audit_heads VALUES (%s,1,%s)",
        (CONTEXT, event_sha),
    )
    cursor.execute(
        "INSERT INTO pam_usage_anchor.audit_events VALUES (%s,1,%s,%s,%s)",
        (CONTEXT, event, archive.GENESIS_SHA256, event_sha),
    )
    return event_sha


def verify_history(observer_password, runtime_password, expected_head):
    sys.path.insert(0, str(ROOT))
    ledger = importlib.import_module("pamolive_usage_anchor.ledger")
    archive = importlib.import_module("pamolive_usage_anchor.audit_archive")
    codec = importlib.import_module("pamolive_usage_anchor.codec")
    slot = SyntheticSlot()
    history = ledger.PostgresHistory(lambda: connect("usage_anchor_observer", observer_password))
    history.startup(slot)
    checkpoint = history.capture_checkpoint(slot)
    require(
        checkpoint.last_seq == 1 and checkpoint.head_sha256 == expected_head,
        "closed checkpoint changed",
    )
    page = history.archive_page(slot, checkpoint, 0, limit=1)
    verifier = archive.ArchiveVerifier(checkpoint)
    verifier.accept(page)
    require(verifier.finish() == checkpoint, "historical archive verification failed")
    peer = SimpleNamespace(
        service_id="vault-w1",
        broker_instance_id=VAULT_INSTANCE,
        certificate_sha256=VAULT_DER_SHA,
    )
    terminal = history.read_terminal(slot, peer, OPERATION)
    require(
        terminal is not None
        and str(terminal["reservation_id"]) == RESERVATION
        and terminal["state"] == "consumed_no_release"
        and bytes(terminal["terminal_response"]) == b"synthetic terminal response",
        "closed terminal changed",
    )
    try:
        ledger.PostgresLedger(
            lambda: connect("usage_anchor_runtime", runtime_password, autocommit=False)
        ).startup(slot)
    except codec.Error as error:
        require((error.code, error.status) == ("context_refused", 403), "wrong runtime refusal")
    else:
        raise AssertionError("runtime accepted a closed context")


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true", "dedicated CI only")
    super_password = os.environ["USAGE_ANCHOR_TEST_PG_PASSWORD"]
    observer_password = secrets.token_urlsafe(24)
    runtime_password = secrets.token_urlsafe(24)
    with connect("postgres", super_password) as owner:
        with owner.cursor() as cursor:
            cursor.execute(
                """SELECT current_database(),current_user,session_user,
                          current_setting('server_version_num'),
                          EXISTS(SELECT 1 FROM pg_namespace
                                 WHERE nspname='pam_usage_anchor')"""
            )
            require(
                cursor.fetchone() == (DB, "postgres", "postgres", "170012", False),
                "not the fresh pinned PostgreSQL 17.12 fixture",
            )
            cursor.execute(
                "CREATE ROLE usage_anchor_owner NOLOGIN NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION NOBYPASSRLS"
            )
            for role, password in (
                ("usage_anchor_runtime", runtime_password),
                ("usage_anchor_observer", observer_password),
            ):
                cursor.execute(
                    sql.SQL(
                        "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                        "NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}"
                    ).format(sql.Identifier(role), sql.Literal(password))
                )
            cursor.execute("REVOKE ALL ON DATABASE usage_anchor_ci FROM PUBLIC")
            cursor.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            cursor.execute(
                "GRANT CONNECT ON DATABASE usage_anchor_ci "
                "TO usage_anchor_runtime,usage_anchor_observer"
            )
            cursor.execute((ROOT / "sql/schema.sql").read_text(encoding="utf-8"))
            expected_head = seed_closed_history(cursor)
        with connect("usage_anchor_observer", observer_password) as observer:
            verify_observer(observer)
            verify_history(observer_password, runtime_password, expected_head)
            fresh_ok = True
        legacy_schema = (ROOT / "tests/fixtures/schema-before-observer.sql").read_bytes()
        require(
            hashlib.sha256(legacy_schema).hexdigest() == LEGACY_SCHEMA_SHA,
            "legacy source changed",
        )
        with owner.cursor() as cursor:
            # This database was created solely for this CI job. The second fixture
            # reinstalls the exact schema from pre-port main, not a reconstructed SQL double.
            cursor.execute("DROP SCHEMA pam_usage_anchor CASCADE")
            cursor.execute(legacy_schema.decode("utf-8"))
            expected_head = seed_closed_history(cursor)
        with connect("usage_anchor_observer", observer_password) as observer:
            deny(observer, "SELECT count(*) FROM pam_usage_anchor.contexts")
            for _ in range(2):
                with owner.cursor() as cursor:
                    cursor.execute(
                        (ROOT / "sql/observer_grants.sql").read_text(encoding="utf-8")
                    )
                verify_observer(observer)
                verify_history(observer_password, runtime_password, expected_head)
    print(
        json.dumps(
            {
                "schema": "pamolive.usage-anchor-observer-pg/1",
                "postgres_version": "17.12",
                "fresh_read_only": fresh_ok,
                "historical_upgrade_applied_twice": True,
                "legacy_schema_sha256": LEGACY_SCHEMA_SHA,
                "closed_context_preserved": True,
                "checkpoint_archive_terminal_verified": True,
                "runtime_closed_context_refused": True,
                "denied_operations": 8,
                "target": "synthetic-loopback-ci-only",
                "ok": True,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
