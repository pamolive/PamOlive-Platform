"""Pure TLS/wire tests for the disposable two-group mobility peer."""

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
from tests.fixtures.scim_browser_peer import (
    BASE_PATH,
    MAX_BODY,
    USER_ID,
    _BoundedServer,
    _tls_files,
)
from tests.fixtures.scim_mover_peer import (
    NEW_GROUP_ID,
    OLD_GROUP_ID,
    SyntheticScimMoverPeer,
)


def _started_peer():
    peer = SyntheticScimMoverPeer()
    if sys.platform == "linux" and os.getuid() != 0:
        return peer.__enter__()
    # Windows cannot validate POSIX 0700/0600. The bounded TLS service and
    # shutdown are identical here; CI Linux exercises the public entry point.
    peer._directory = tempfile.TemporaryDirectory(prefix="scim-mover-test-")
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
        raise AssertionError("mover_peer_thread_not_started")
    return peer


class ScimMoverPeerTests(unittest.TestCase):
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

    def call(self, method, path, body=None, *, auth=True, content_type=True):
        context = ssl.create_default_context(cafile=self.peer.ca_file)
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.peer.port, timeout=3, context=context
        )
        try:
            headers = {}
            if content_type:
                headers["Content-Type"] = "application/scim+json"
            if auth:
                headers["Authorization"] = "Bearer " + self.peer.token
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            response.read()
            return status
        finally:
            connection.close()

    def test_old_membership_then_confirmed_removal_before_new_group(self):
        self.adapter.test()
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self.adapter.membership(USER_ID, OLD_GROUP_ID, present=True)
        self.assertEqual(self.peer.members(), {USER_ID})
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self.adapter.membership(USER_ID, OLD_GROUP_ID, present=False)
        self.assertEqual(self.peer.members(), frozenset())
        self.adapter.membership(USER_ID, NEW_GROUP_ID, present=True)
        self.assertEqual(self.peer.members(NEW_GROUP_ID), {USER_ID})
        self.assertEqual(
            self.peer.effect_events(),
            (
                (1, "add", OLD_GROUP_ID),
                (2, "remove", OLD_GROUP_ID),
                (3, "add", NEW_GROUP_ID),
            ),
        )
        self.assertEqual(self.peer.effects(), 3)
        self.assertEqual(self.peer.post_attempt_count(), 0)
        self.assertIs(self.peer.user_active(), True)
        diagnostic = repr(self.peer.requests())
        self.assertNotIn(self.peer.token, diagnostic)
        self.assertIn("/Groups/group-old?attributes=id,members", diagnostic)
        self.assertIn("/Groups/group-new?attributes=id,members", diagnostic)

    def test_idempotent_replays_do_not_invent_effect_events(self):
        self.adapter.membership(USER_ID, OLD_GROUP_ID, present=True)
        self.adapter.membership(USER_ID, OLD_GROUP_ID, present=True)
        self.adapter.membership(USER_ID, NEW_GROUP_ID, present=False)
        self.assertEqual(self.peer.effect_events(), ((1, "add", OLD_GROUP_ID),))
        self.assertEqual(self.peer.effects(), 1)

    def test_ignored_patch_cannot_fake_group_readback(self):
        self.peer.ignore_patch(True)
        with self.assertRaises(scim.IntegrationFailure) as result:
            self.adapter.membership(USER_ID, OLD_GROUP_ID, present=True)
        self.assertEqual(result.exception.code, "write_not_confirmed")
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.peer.effect_events(), ())

    def test_refuses_wrong_route_token_and_patch_body(self):
        operation = {
            "schemas": [scim.PATCH_SCHEMA],
            "Operations": [{"op": "add", "path": "members", "value": [{"value": USER_ID}]}],
        }
        path = BASE_PATH + "/Groups/" + OLD_GROUP_ID
        self.assertEqual(
            self.call("PATCH", BASE_PATH + "/Groups/other", json.dumps(operation)), 404
        )
        self.assertEqual(self.call("PATCH", path, json.dumps(operation), auth=False), 401)
        self.assertEqual(self.call("PATCH", path, json.dumps(operation), content_type=False), 415)
        self.assertEqual(
            self.call("PATCH", path, json.dumps({**operation, "unexpected": True})), 400
        )
        self.assertEqual(self.call("PATCH", path, b'{"schemas":[],"schemas":[]}'), 400)
        self.assertEqual(self.call("PATCH", path, b"x" * (MAX_BODY + 1)), 413)
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self.assertEqual(self.peer.effect_events(), ())

    def test_post_is_rejected_and_counted_without_payload_retention(self):
        self.assertEqual(self.call("POST", BASE_PATH + "/Users", b'{"opaque":"probe"}'), 405)
        self.assertEqual(self.peer.post_attempt_count(), 1)
        self.assertEqual(self.peer.requests(), (("POST", "<rejected>", 405),))
        self.assertEqual(self.peer.effect_events(), ())
        with self.assertRaises(ValueError):
            self.peer.members("unknown-group")

    def test_shutdown_closes_socket_and_scrubs_token_reference(self):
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
