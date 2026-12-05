"""Pure TLS/wire tests for the disposable joiner peer; no Django database."""

import http.client
import json
import os
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from platform_modules.connectors import scim
from tests.fixtures.scim_browser_peer import BASE_PATH, MAX_BODY, _BoundedServer, _tls_files
from tests.fixtures.scim_joiner_peer import CREATED_ID, SyntheticScimJoinerPeer

EXTERNAL_ID = (
    "pamolive:00000000-0000-4000-8000-000000000001:"
    "00000000-0000-4000-8000-000000000002:"
    "00000000-0000-4000-8000-000000000003"
)


def _started_peer():
    peer = SyntheticScimJoinerPeer()
    if sys.platform == "linux" and os.getuid() != 0:
        return peer.__enter__()
    # Windows cannot validate POSIX 0700/0600. The bounded TLS service and
    # shutdown are identical here; CI Linux exercises the public entry point.
    peer._directory = tempfile.TemporaryDirectory(prefix="scim-joiner-test-")
    ca, cert, key = _tls_files(Path(peer._directory.name))
    peer.token = secrets.token_urlsafe(32)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server = peer._server = _BoundedServer(("127.0.0.1", 0), peer._handler(), context)
    peer.port = server.server_address[1]
    peer.url = f"https://127.0.0.1:{peer.port}{BASE_PATH}"
    peer.ca_file = str(ca)
    peer._thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1})
    peer._thread.start()
    if not server.ready.wait(2):
        peer.close()
        raise AssertionError("joiner_peer_thread_not_started")
    return peer


class ScimJoinerPeerTests(unittest.TestCase):
    def setUp(self):
        self.peer = _started_peer()
        self.addCleanup(self.peer.close)
        policy = SimpleNamespace(
            CONNECTOR_ALLOWED_HOSTS={f"127.0.0.1:{self.peer.port}"},
            CONNECTOR_ALLOWED_NETWORKS=("127.0.0.1/32",),
            CONNECTOR_CA_BUNDLE=self.peer.ca_file,
        )
        setting = patch.object(scim, "settings", policy)
        setting.start()
        self.addCleanup(setting.stop)
        self.adapter = scim.ScimAdapter(self.peer.url, self.peer.token)

    def call(self, method, path, body=None, *, auth=True):
        context = ssl.create_default_context(cafile=self.peer.ca_file)
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.peer.port, timeout=3, context=context
        )
        try:
            headers = {"Content-Type": "application/scim+json"}
            if auth:
                headers["Authorization"] = "Bearer " + self.peer.token
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            response.read()
            return status
        finally:
            connection.close()

    def test_create_inactive_readback_group_activate_and_withdraw(self):
        self.adapter.test()
        self.adapter.creation_capabilities()
        self.assertIsNone(self.adapter.find_user("userName", "joiner1"))
        observed = self.adapter.create_inactive_user("joiner1", EXTERNAL_ID)
        self.assertEqual(observed["remote_id"], CREATED_ID)
        self.assertIs(self.peer.user_active(), False)
        self.assertEqual(self.peer.post_count(), 1)
        self.assertEqual(self.peer.post_attempt_count(), 1)
        self.assertEqual(self.peer.members(), frozenset())
        self.adapter.membership(CREATED_ID, "group-1", present=True)
        self.assertEqual(self.peer.members(), {CREATED_ID})
        self.adapter.activate_created_user(CREATED_ID, "joiner1", EXTERNAL_ID, "group-1")
        self.assertIs(self.peer.user_active(), True)
        self.adapter.membership(CREATED_ID, "group-1", present=False)
        self.adapter.disable_account(CREATED_ID)
        self.assertEqual(self.peer.members(), frozenset())
        self.assertIs(self.peer.user_active(), False)
        self.assertEqual(self.peer.effects(), 5)
        self.assertEqual(self.peer.post_count(), 1)
        diagnostic = repr(self.peer.requests())
        self.assertNotIn(self.peer.token, diagnostic)
        self.assertNotIn(EXTERNAL_ID, diagnostic)
        self.assertIn("filter=<redacted>", diagnostic)

    def test_preexisting_homonym_is_never_adopted_or_posted(self):
        self.peer.seed_preexisting("joiner1")
        with self.assertRaises(scim.IntegrationFailure) as result:
            self.adapter.create_inactive_user("joiner1", EXTERNAL_ID)
        self.assertEqual(result.exception.code, "scim_creation_preexisting_user")
        self.assertEqual(self.peer.post_count(), 0)
        self.assertEqual(self.peer.post_attempt_count(), 0)
        self.assertIsNone(self.peer.created_user())

    def test_lost_post_response_is_readable_without_second_post(self):
        self.peer.lose_post_response(True)
        with self.assertRaises(scim.IntegrationFailure) as result:
            self.adapter.create_inactive_user("joiner1", EXTERNAL_ID)
        self.assertEqual(result.exception.code, "network_error")
        self.assertEqual(self.peer.post_count(), 1)
        self.assertEqual(self.peer.post_attempt_count(), 1)
        self.assertIs(self.peer.user_active(), False)
        reread = self.adapter.read_created_user("joiner1", EXTERNAL_ID)
        self.assertEqual(reread["remote_id"], CREATED_ID)
        self.assertEqual(self.peer.post_count(), 1)

    def test_ignored_patch_cannot_fake_membership_or_activation(self):
        self.adapter.create_inactive_user("joiner1", EXTERNAL_ID)
        self.peer.ignore_patch(True)
        with self.assertRaises(scim.IntegrationFailure) as result:
            self.adapter.membership(CREATED_ID, "group-1", present=True)
        self.assertEqual(result.exception.code, "write_not_confirmed")
        self.assertEqual(self.peer.members(), frozenset())
        self.assertIs(self.peer.user_active(), False)

    def test_refuses_wrong_route_token_and_post_body(self):
        valid = dict(
            schemas=[scim.USER_SCHEMA],
            userName="joiner1",
            externalId=EXTERNAL_ID,
            active=False,
        )
        self.assertEqual(self.call("POST", BASE_PATH + "/unknown", json.dumps(valid)), 404)
        self.assertEqual(
            self.call("POST", BASE_PATH + "/Users", json.dumps(valid), auth=False), 401
        )
        self.assertEqual(
            self.call("POST", BASE_PATH + "/Users", json.dumps(dict(valid, active=True))),
            400,
        )
        self.assertEqual(
            self.call("POST", BASE_PATH + "/Users", b'{"active":false,"active":false}'),
            400,
        )
        self.assertEqual(self.call("POST", BASE_PATH + "/Users", b"x" * (MAX_BODY + 1)), 413)
        self.assertEqual(self.peer.post_count(), 0)
        self.assertEqual(self.peer.post_attempt_count(), 5)
        self.assertIsNone(self.peer.created_user())

    def test_normal_shutdown_closes_socket_and_scrubs_token_reference(self):
        self.adapter.test()
        peer, server, thread, port = self.peer, self.peer._server, self.peer._thread, self.peer.port
        peer.close()
        self.assertFalse(thread.is_alive())
        self.assertEqual(server.socket.fileno(), -1)
        self.assertEqual(server.handler_threads(), ())
        self.assertEqual(peer.token, "")
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=0.5)


if __name__ == "__main__":
    unittest.main()
