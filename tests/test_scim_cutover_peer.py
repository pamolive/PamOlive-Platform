"""Pure wire checks for two colliding SCIM destinations and separate tokens."""

import http.client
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
    GROUP_ID,
    USER_ID,
    _BoundedServer,
)
from tests.fixtures.scim_cutover_peer import (
    SyntheticScimCutoverPair,
    SyntheticScimCutoverPeer,
    _tls_files_for_peer,
)


def _started_peer(label):
    peer = SyntheticScimCutoverPeer(label)
    if sys.platform == "linux" and os.getuid() != 0:
        return peer.__enter__()
    # Windows cannot validate POSIX private mode. The same bounded TLS handler
    # and shutdown are tested here; CI Linux exercises the public pair context.
    peer._directory = tempfile.TemporaryDirectory(prefix="scim-cutover-test-")
    ca, cert, key = _tls_files_for_peer(Path(peer._directory.name), label)
    peer.token = secrets.token_urlsafe(32)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert), str(key))
    server = peer._server = _BoundedServer(("127.0.0.1", 0), peer._handler(), context)
    peer.port = server.server_address[1]
    peer.url = f"https://127.0.0.1:{peer.port}{BASE_PATH}"
    peer.ca_file = str(ca)
    peer._thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1})
    peer._thread.start()
    if not server.ready.wait(2):
        peer.close()
        raise AssertionError("cutover_peer_thread_not_started")
    return peer


class ScimCutoverPeerTests(unittest.TestCase):
    def setUp(self):
        self.old = _started_peer("old")
        self.addCleanup(self.old.close)
        self.new = _started_peer("new")
        self.addCleanup(self.new.close)
        self.assertNotEqual(self.old.port, self.new.port)
        self.assertNotEqual(self.old.token, self.new.token)
        self.old.set_foreign_token(self.new.token)
        self.new.set_foreign_token(self.old.token)
        self.bundle_dir = tempfile.TemporaryDirectory(prefix="scim-cutover-ca-test-")
        self.addCleanup(self.bundle_dir.cleanup)
        bundle = Path(self.bundle_dir.name) / "combined-ca.pem"
        bundle.write_bytes(
            Path(self.old.ca_file).read_bytes() + Path(self.new.ca_file).read_bytes()
        )
        policy = SimpleNamespace(
            CONNECTOR_ALLOWED_HOSTS={
                f"127.0.0.1:{self.old.port}",
                f"127.0.0.1:{self.new.port}",
            },
            CONNECTOR_ALLOWED_NETWORKS=("127.0.0.1/32",),
            CONNECTOR_CA_BUNDLE=str(bundle),
        )
        setting = patch.object(scim, "settings", policy)
        setting.start()
        self.addCleanup(setting.stop)
        self.old_adapter = scim.ScimAdapter(self.old.url, self.old.token)
        self.new_adapter = scim.ScimAdapter(self.new.url, self.new.token)

    def _call(self, peer, token, *, method="GET"):
        context = ssl.create_default_context(cafile=str(peer.ca_file))
        connection = http.client.HTTPSConnection("127.0.0.1", peer.port, timeout=3, context=context)
        try:
            connection.request(
                method,
                BASE_PATH + "/Groups/" + GROUP_ID + "?attributes=id,members",
                headers={"Authorization": "Bearer " + token},
            )
            response = connection.getresponse()
            status = response.status
            response.read()
            return status
        finally:
            connection.close()

    def test_colliding_ids_are_isolated_by_destination_and_credential(self):
        self.old_adapter.test()
        self.new_adapter.test()
        self.old_adapter.membership(USER_ID, GROUP_ID, present=True)
        self.assertEqual(self.old.members(), {USER_ID})
        self.assertEqual(self.new.members(), frozenset())
        self.assertEqual(self.old.effects(), 1)
        self.assertEqual(self.new.effects(), 0)
        self.assertGreater(self.old.auth_counts()["expected"], 0)
        self.assertGreater(self.new.auth_counts()["expected"], 0)
        self.assertEqual(self.new.auth_counts()["foreign"], 0)
        self.assertEqual(self.new.auth_counts()["unknown"], 0)

    def test_old_credential_sent_to_new_destination_is_rejected_and_counted(self):
        self.assertEqual(self._call(self.new, self.old.token), 401)
        self.assertEqual(self._call(self.new, self.old.token, method="POST"), 401)
        self.assertEqual(self.new.auth_counts()["foreign"], 2)
        self.assertEqual(self.new.effects(), 0)
        self.assertEqual(self.new.members(), frozenset())
        self.assertEqual(self.new.requests(), ())
        self.assertNotIn(self.old.token, repr(self.new.auth_counts()))
        self.assertNotIn(self.old.token, repr(self.new.requests()))

    def test_duplicate_headers_with_old_credential_are_counted_as_foreign(self):
        context = ssl.create_default_context(cafile=str(self.new.ca_file))
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.new.port, timeout=3, context=context
        )
        try:
            connection.putrequest("GET", BASE_PATH + "/Groups/" + GROUP_ID)
            connection.putheader("Authorization", "Bearer " + self.new.token)
            connection.putheader("Authorization", "Bearer " + self.old.token)
            connection.endheaders()
            response = connection.getresponse()
            self.assertEqual(response.status, 401)
            response.read()
        finally:
            connection.close()
        self.assertEqual(self.new.auth_counts()["foreign"], 1)
        self.assertEqual(self.new.auth_counts()["expected"], 0)
        self.assertEqual(self.new.effects(), 0)

    def test_queued_old_withdrawal_only_changes_old_peer(self):
        self.old_adapter.membership(USER_ID, GROUP_ID, present=True)
        before_new = self.new.auth_counts()
        self.old_adapter.membership(USER_ID, GROUP_ID, present=False)
        self.assertEqual(self.old.members(), frozenset())
        self.assertEqual(self.old.effects(), 2)
        self.assertEqual(self.new.members(), frozenset())
        self.assertEqual(self.new.effects(), 0)
        self.assertEqual(self.new.auth_counts(), before_new)
        self.new_adapter.membership(USER_ID, GROUP_ID, present=True)
        self.assertEqual(self.new.members(), {USER_ID})
        self.assertEqual(self.old.members(), frozenset())

    def test_bad_credential_and_duplicate_foreign_configuration_fail_closed(self):
        self.assertEqual(self._call(self.new, secrets.token_urlsafe(32)), 401)
        self.assertEqual(self.new.auth_counts()["unknown"], 1)
        with self.assertRaises(ValueError):
            self.new.set_foreign_token(self.old.token)
        with self.assertRaises(ValueError):
            self.old.set_foreign_token(self.old.token)
        self.assertEqual(self.old.effects() + self.new.effects(), 0)

    def test_close_reaps_both_sockets_and_clears_credentials(self):
        old_port, new_port = self.old.port, self.new.port
        self.old.close()
        self.new.close()
        self.assertEqual((self.old.token, self.new.token), ("", ""))
        self.assertEqual((self.old._foreign_token, self.new._foreign_token), ("", ""))
        for port in (old_port, new_port):
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=0.5)

    @unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "Linux non-root only")
    def test_public_pair_context_combines_cas_and_closes(self):
        with SyntheticScimCutoverPair() as pair:
            self.assertTrue(Path(pair.ca_file).is_file())
            self.assertEqual(
                Path(pair.ca_file).read_bytes(),
                Path(pair.old.ca_file).read_bytes() + Path(pair.new.ca_file).read_bytes(),
            )
            old_port, new_port = pair.old.port, pair.new.port
            self.assertNotEqual(pair.old.token, pair.new.token)
        self.assertIsNone(pair.ca_file)
        self.assertEqual(pair.old.token, "")
        self.assertEqual(pair.new.token, "")
        for port in (old_port, new_port):
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=0.5)


if __name__ == "__main__":
    unittest.main()
