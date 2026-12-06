"""Closed control protocol for the disposable browser RDP peer sidecar."""

import asyncio
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from tests.fixtures.rdp_sidecar import RDPClient, _event, _request


class RDPSidecarProtocolTests(TestCase):
    def test_wait_contract_rejects_unbounded_or_ambiguous_requests(self):
        valid = {
            "op": "wait",
            "event": "authenticated",
            "after": 2,
            "connection": None,
            "timeout": 10,
        }
        self.assertEqual(_request(valid), valid)
        for change in (
            {"event": "password"},
            {"event": []},
            {"after": True},
            {"after": 4097},
            {"connection": False},
            {"timeout": 16},
            {"timeout": 0},
            {"unknown": "value"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                _request({**valid, **change})
        with self.assertRaises(ValueError):
            _request({"op": "info", "password": "browser-supplied"})

    def test_events_are_cursor_and_connection_bound(self):
        peer = SimpleNamespace(
            events=[
                {"event": "nla_verified", "connection": 11},
                {"event": "authenticated", "connection": 11},
                {"event": "authenticated", "connection": 22},
                {"event": "key_a", "connection": 22},
            ],
            process=SimpleNamespace(returncode=None),
        )
        request = _request(
            {"op": "wait", "event": "authenticated", "after": 2, "connection": 22, "timeout": 1}
        )
        self.assertEqual(
            asyncio.run(_event(peer, request)),
            {"event": "authenticated", "connection": 22, "cursor": 3},
        )
        request = _request(
            {"op": "wait", "event": "key_a", "after": 3, "connection": 22, "timeout": 1}
        )
        self.assertEqual(asyncio.run(_event(peer, request))["cursor"], 4)

    def test_client_refuses_malformed_secret_or_event_without_echoing_it(self):
        client = RDPClient("/synthetic/private/socket")
        with patch.object(client, "_call", return_value={"password": "fixture-private"}):
            with self.assertRaisesRegex(ValueError, "synthetic_rdp_info_shape") as error:
                client.info()
        self.assertNotIn("fixture-private", str(error.exception))
        with patch.object(
            client,
            "_call",
            return_value={"event": "key_a", "connection": 7, "cursor": 1},
        ):
            with self.assertRaisesRegex(ValueError, "synthetic_rdp_event_shape"):
                client.wait("key_a", after=1, connection=7)
