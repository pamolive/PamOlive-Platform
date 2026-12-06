"""Pure socket tests for the disposable SCIM peer's bounded shutdown."""

import json
import os
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from tests.fixtures.scim_browser_peer import (
    BASE_PATH,
    SyntheticScimPeer,
    _BoundedServer,
    _tls_files,
)


def _started_peer():
    peer = SyntheticScimPeer()
    if sys.platform == "linux" and os.getuid() != 0:
        return peer.__enter__()
    # Windows has no reliable POSIX mode check. Exercise the same server and
    # close() logic here; the public private-file gate runs in Linux CI.
    peer._directory = tempfile.TemporaryDirectory(prefix="scim-shutdown-test-")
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
        raise AssertionError("synthetic_scim_test_thread_not_started")
    return peer


class ScimBrowserPeerShutdownTests(unittest.TestCase):
    def setUp(self):
        self.peer = _started_peer()
        self.addCleanup(self.peer.close)

    def assert_stopped(self, server, thread, started):
        self.assertLess(time.monotonic() - started, 5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(server.socket.fileno(), -1)
        self.assertEqual(server.handler_threads(), ())
        with server.lifecycle_lock:
            self.assertEqual(server.clients, set())

    def test_normal_verified_https_and_shutdown(self):
        peer = self.peer
        context = ssl.create_default_context(cafile=peer.ca_file)
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        request = Request(
            peer.url + "/ServiceProviderConfig",
            headers={"Authorization": "Bearer " + peer.token},
        )
        with opener.open(request, timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(json.load(response)["patch"], {"supported": True})
        server, thread = peer._server, peer._thread
        started = time.monotonic()
        peer.close()
        self.assert_stopped(server, thread, started)

    def test_slow_partial_body_is_cut_and_handler_reaped(self):
        peer = self.peer
        context = ssl.create_default_context(cafile=peer.ca_file)
        client = context.wrap_socket(socket.socket(), server_hostname="127.0.0.1")
        client.settimeout(3)
        self.addCleanup(client.close)
        client.connect(("127.0.0.1", peer.port))
        client.sendall(
            b"PATCH /scim/v2/Groups/group-1 HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\nAuthorization: Bearer "
            + peer.token.encode()
            + b"\r\nContent-Length: 4096\r\n\r\n{"
        )
        server = peer._server
        deadline = time.monotonic() + 2
        while not server.handler_threads() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(server.handler_threads()), 1)
        thread = peer._thread
        started = time.monotonic()
        peer.close()
        self.assert_stopped(server, thread, started)
        try:
            self.assertEqual(client.recv(1), b"")
        except TimeoutError:
            self.fail("synthetic_scim_slow_client_not_cut")
        except (ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError):
            pass

    def test_handler_remains_tracked_until_thread_has_exited(self):
        peer = self.peer
        server = peer._server
        original = server.process_request_thread
        processed, release = threading.Event(), threading.Event()

        def held_after_handler(request, address):
            original(request, address)
            processed.set()
            release.wait(8)

        server.process_request_thread = held_after_handler
        context = ssl.create_default_context(cafile=peer.ca_file)
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        request = Request(
            peer.url + "/ServiceProviderConfig",
            headers={"Authorization": "Bearer " + peer.token},
        )
        with opener.open(request, timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(json.load(response)["patch"], {"supported": True})
        self.assertTrue(processed.wait(2))
        self.assertEqual(len(server.handler_threads()), 1)
        held_thread = server.handler_threads()[0]
        self.assertTrue(held_thread.is_alive())
        outcomes = []
        server_thread = peer._thread

        def close_peer():
            try:
                peer.close()
                outcomes.append("closed")
            except BaseException as error:
                outcomes.append(type(error).__name__)

        closer = threading.Thread(target=close_peer, daemon=True)
        closer.start()
        try:
            deadline = time.monotonic() + 3
            while (
                server.socket.fileno() != -1 or server_thread.is_alive()
            ) and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(server.socket.fileno(), -1)
            self.assertTrue(held_thread.is_alive())
            self.assertTrue(closer.is_alive(), "close_missed_live_handler_thread")
        finally:
            release.set()
            closer.join(timeout=5)
        self.assertFalse(closer.is_alive())
        self.assertEqual(outcomes, ["closed"])
        self.assertFalse(held_thread.is_alive())
        self.assertEqual(server.handler_threads(), ())

    def test_incomplete_tls_handshake_is_cut(self):
        peer = self.peer
        client = socket.create_connection(("127.0.0.1", peer.port), timeout=3)
        self.addCleanup(client.close)
        server = peer._server
        deadline = time.monotonic() + 2
        while not server.clients and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(server.clients)
        thread = peer._thread
        started = time.monotonic()
        peer.close()
        self.assert_stopped(server, thread, started)


if __name__ == "__main__":
    unittest.main()
