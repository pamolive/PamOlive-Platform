"""Synthetic PostgreSQL reproduction of a partitioned node's orphan row lock."""

import time
import uuid
from unittest import skipUnless

import psycopg
from django.db import connection
from django.test import TransactionTestCase

from platform_core.models import Organization


@skipUnless(connection.vendor == "postgresql", "PostgreSQL row-lock contract")
class HADatabaseLockTests(TransactionTestCase):
    def setUp(self):
        self.organization = Organization.objects.create(
            key="ha-lock-" + uuid.uuid4().hex[:12], name="Synthetic HA lock holder"
        )

    def _connections(self, idle_timeout):
        parameters = dict(connection.get_connection_params())
        parameters.pop("options", None)
        holder = psycopg.connect(
            **parameters, options=f"-c idle_in_transaction_session_timeout={idle_timeout}"
        )
        survivor = psycopg.connect(
            **parameters, options="-c lock_timeout=1500 -c statement_timeout=5000"
        )
        return holder, survivor

    def _lock_organization(self, database):
        database.execute(
            "SELECT id FROM platform_core_organization WHERE id=%s FOR UPDATE",
            (self.organization.pk,),
        )

    def test_without_server_expiry_a_disconnected_client_can_block_survivor(self):
        holder, survivor = self._connections(0)
        try:
            self._lock_organization(holder)
            with self.assertRaises(psycopg.errors.LockNotAvailable):
                self._lock_organization(survivor)
        finally:
            survivor.close()
            holder.close()

    def test_server_expiry_releases_orphan_transaction_before_http_deadline(self):
        holder, survivor = self._connections(1000)
        try:
            self._lock_organization(holder)
            started = time.monotonic()
            self._lock_organization(survivor)
            self.assertLess(time.monotonic() - started, 5)
        finally:
            survivor.close()
            holder.close()
