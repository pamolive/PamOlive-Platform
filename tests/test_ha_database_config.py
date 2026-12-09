"""Pure configuration regression tests; never connect to a real database."""

import os
import runpy
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from deploy.ha_database import idle_transaction_timeout_ms

ROOT = Path(__file__).resolve().parents[1]
URL = "postgresql://127.0.0.1/test_pamolive_ha"


class HADatabaseConfigurationTests(TestCase):
    def test_existing_single_node_installations_remain_unchanged(self):
        self.assertIsNone(idle_transaction_timeout_ms({"DATABASE_URL": URL}))
        self.assertIsNone(
            idle_transaction_timeout_ms({"DATABASE_URL": URL, "PAMOLIVE_HA_MODE": "0"})
        )
        self.assertIsNone(idle_transaction_timeout_ms({
            "DATABASE_URL": URL, "PAMOLIVE_HA_QUALIFICATION": "1"
        }))

    def test_ha_mode_requires_a_bounded_server_timeout(self):
        for value in ("1000", "3000", "5000"):
            with self.subTest(value=value):
                self.assertEqual(idle_transaction_timeout_ms({
                    "DATABASE_URL": URL, "PAMOLIVE_HA_MODE": "1",
                    "PAMOLIVE_HA_QUALIFICATION": "1",
                    "PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": value,
                }), int(value))

    def test_ha_fails_closed_for_missing_invalid_or_overridden_timeout(self):
        valid = {"DATABASE_URL": URL, "PAMOLIVE_HA_MODE": "1",
                 "PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": "3000"}
        invalid = (
            {"PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": None},
            {"PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": ""},
            {"PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": "0"},
            {"PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": "999"},
            {"PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": "5001"},
            {"PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": "3000ms"},
            {"DATABASE_URL": "sqlite:///:memory:"},
            {"DATABASE_URL": URL + "?options=-c%20idle_in_transaction_session_timeout%3D0"},
            {"DATABASE_URL": URL + "?options="},
            {"PGOPTIONS": "-c idle_in_transaction_session_timeout=0"},
            {"PAMOLIVE_HA_MODE": "invalid"},
        )
        for mutation in invalid:
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                environment = {**valid, **mutation}
                if mutation.get("PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS", "present") is None:
                    del environment["PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS"]
                idle_transaction_timeout_ms(environment)
        with self.assertRaises(ValueError):
            idle_transaction_timeout_ms({"DATABASE_URL": URL,
                                         "PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS": "3000"})

    def test_runtime_rejects_missing_ha_timeout_before_any_child_starts(self):
        values = {"SECRET_KEY": "s" * 50, "DATABASE_URL": URL,
                  "PAMOLIVE_HA_MODE": "1"}
        with patch.dict(os.environ, values, clear=True), patch.object(
            os, "geteuid", return_value=0, create=True
        ), patch("subprocess.Popen") as launch, self.assertRaisesRegex(
            SystemExit, "HA database idle transaction timeout"
        ):
            runpy.run_path(str(ROOT / "deploy/runtime.py"))
        launch.assert_not_called()
