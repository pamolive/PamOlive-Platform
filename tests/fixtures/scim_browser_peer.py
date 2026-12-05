"""Disposable, loopback-only SCIM peer for the P1-G browser journey.

This is a test target, not a SCIM emulator or an authority for real identities.
Only the fixture owner receives its random bearer token. No request header or
body is logged, and no socket is bound outside 127.0.0.1.
"""

import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from platform_modules.connectors.scim import PATCH_SCHEMA

MAX_BODY = 4096
MAX_PATH = 256
MAX_REQUESTS = 512
MAX_CLIENTS = 8
BASE_PATH = "/scim/v2"
USER_ID = "user-1"
GROUP_ID = "group-1"
_GET_PATHS = frozenset(
    {
        BASE_PATH + "/ServiceProviderConfig",
        BASE_PATH + "/Users?count=1",
        BASE_PATH + "/Users/" + USER_ID,
        BASE_PATH + "/Groups/" + GROUP_ID + "?attributes=id,members",
    }
)
_PATCH_PATHS = frozenset({BASE_PATH + "/Users/" + USER_ID, BASE_PATH + "/Groups/" + GROUP_ID})


def _private_write(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    except BaseException:
        Path(path).unlink(missing_ok=True)
        raise


def _tls_files(directory):
    now = datetime.now(UTC)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "PamOlive synthetic SCIM test CA")]
    )
    server_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "PamOlive synthetic SCIM peer")]
    )
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_file = directory / "ca.pem"
    cert_file = directory / "server.pem"
    key_file = directory / "server-key.pem"
    _private_write(ca_file, ca.public_bytes(serialization.Encoding.PEM))
    _private_write(cert_file, server.public_bytes(serialization.Encoding.PEM))
    _private_write(
        key_file,
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    return ca_file, cert_file, key_file


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_scim_field")
        result[key] = value
    return result


class _BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = MAX_CLIENTS

    def __init__(self, address, handler, tls_context):
        self.slots = threading.BoundedSemaphore(MAX_CLIENTS)
        self.handler_errors = 0
        self.worker_failed = False
        self.ready = threading.Event()
        self.tls_context = tls_context
        self.lifecycle_lock = threading.Lock()
        self.clients = set()
        self.handlers = set()
        self.closing = False
        super().__init__(address, handler)

    def service_actions(self):
        # Called from inside serve_forever, after its shutdown state is ready.
        super().service_actions()
        self.ready.set()

    def get_request(self):
        # Bound the handshake before a request can occupy the accept loop.
        raw, address = super().get_request()
        raw.settimeout(2)
        wrapped = None
        try:
            with self.lifecycle_lock:
                if self.closing:
                    raise OSError("synthetic_scim_closing")
                self.clients.add(raw)
            wrapped = self.tls_context.wrap_socket(
                raw, server_side=True, do_handshake_on_connect=False
            )
            wrapped.settimeout(2)
            with self.lifecycle_lock:
                self.clients.discard(raw)
                if self.closing:
                    raise OSError("synthetic_scim_closing")
                self.clients.add(wrapped)
            wrapped.do_handshake()
            return wrapped, address
        except BaseException:
            with self.lifecycle_lock:
                self.clients.discard(raw)
                if wrapped is not None:
                    self.clients.discard(wrapped)
            (wrapped or raw).close()
            raise

    @staticmethod
    def _close_client(client):
        try:
            client.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            client.close()
        except OSError:
            pass

    def close_clients(self):
        with self.lifecycle_lock:
            self.closing = True
            clients = tuple(self.clients)
        for client in clients:
            self._close_client(client)

    def handler_threads(self):
        with self.lifecycle_lock:
            return tuple(self.handlers)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self._close_client(request)
                with self.lifecycle_lock:
                    self.clients.discard(request)
            return
        thread = threading.Thread(
            target=self.process_request_thread,
            args=(request, client_address),
            name="pamolive-synthetic-scim-client",
            daemon=True,
        )
        with self.lifecycle_lock:
            if self.closing:
                self.slots.release()
                self._close_client(request)
                self.clients.discard(request)
                return
            self.handlers.add(thread)
            try:
                # Registration and start share the lock: close() cannot see a
                # registered but not-yet-started thread and join it early.
                thread.start()
            except BaseException:
                self.handlers.discard(thread)
                self.clients.discard(request)
                self._close_client(request)
                self.slots.release()
                raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.lifecycle_lock:
                self.clients.discard(request)
            self.slots.release()

    def handle_error(self, request, client_address):
        # A failed TLS client must not dump a header/body or a bearer credential.
        with self.lifecycle_lock:
            if not self.closing:
                self.handler_errors += 1

    def server_close(self):
        # ThreadingMixIn.server_close() joins handlers without a deadline.
        HTTPServer.server_close(self)


class SyntheticScimPeer:
    """Use ``with SyntheticScimPeer() as peer``; all state is disposable."""

    def __init__(self):
        self._lock = threading.Lock()
        self._members = set()
        self._active = True
        self._effects = 0
        self._requests = []
        self._request_count = 0
        self._ignore_patch = False
        self._directory = self._server = self._thread = None
        self.token = ""
        self.url = self.ca_file = self.port = None

    def __enter__(self):
        if self._directory is not None:
            raise RuntimeError("synthetic_scim_peer_already_started")
        if sys.platform != "linux" or os.getuid() == 0:
            raise RuntimeError("synthetic_scim_linux_nonroot_required")
        self._directory = tempfile.TemporaryDirectory(prefix="pamolive-scim-browser-")
        try:
            directory = Path(self._directory.name)
            if directory.stat().st_mode & 0o077:
                raise RuntimeError("synthetic_scim_directory_not_private")
            ca, cert, key = _tls_files(directory)
            self.token = secrets.token_urlsafe(32)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(cert), str(key))
            self._server = _BoundedServer(("127.0.0.1", 0), self._handler(), context)
            self._server.timeout = 2
            address, self.port = self._server.server_address
            if address != "127.0.0.1" or not 1 <= self.port <= 65535:
                raise RuntimeError("synthetic_scim_not_loopback")
            self.url = f"https://127.0.0.1:{self.port}{BASE_PATH}"
            self.ca_file = str(ca)
            server = self._server

            def serve():
                try:
                    server.serve_forever(poll_interval=0.1)
                except BaseException:
                    server.worker_failed = True

            self._thread = threading.Thread(target=serve, name="pamolive-synthetic-scim")
            self._thread.start()
            if not server.ready.wait(timeout=2) or not self._thread.is_alive():
                raise RuntimeError("synthetic_scim_thread_not_started")
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, kind, value, traceback):
        try:
            self.close()
        except BaseException as cleanup_error:
            if value is not None:
                raise BaseExceptionGroup(
                    "synthetic_scim_primary_and_cleanup", [value, cleanup_error]
                ) from None
            raise
        return False

    def close(self):
        server, thread, directory = self._server, self._thread, self._directory
        if server is None and directory is None:
            return
        self._server = self._thread = self._directory = None
        errors = []
        if server is not None:
            deadline = time.monotonic() + 6
            try:
                server.close_clients()
                if thread is not None and thread.is_alive():
                    server.shutdown()
                server.server_close()
                server.close_clients()
                if thread is not None:
                    thread.join(timeout=max(0, deadline - time.monotonic()))
                    if thread.is_alive():
                        errors.append("synthetic_scim_thread_not_stopped")
                handlers = server.handler_threads()
                for handler in handlers:
                    handler.join(timeout=max(0, deadline - time.monotonic()))
                with server.lifecycle_lock:
                    for handler in handlers:
                        if not handler.is_alive():
                            server.handlers.discard(handler)
                    if server.handlers:
                        errors.append("synthetic_scim_handler_not_stopped")
                    if server.clients or server.handlers:
                        errors.append("synthetic_scim_client_or_handler_retained")
                if server.socket.fileno() != -1:
                    errors.append("synthetic_scim_socket_not_closed")
                if server.handler_errors:
                    errors.append("synthetic_scim_handler_failed")
                if server.worker_failed:
                    errors.append("synthetic_scim_server_failed")
            except BaseException:
                errors.append("synthetic_scim_shutdown_failed")
        if directory is not None:
            try:
                directory.cleanup()
            except BaseException:
                errors.append("synthetic_scim_private_files_not_removed")
        self.token = ""
        if errors:
            raise RuntimeError(",".join(errors))

    def members(self):
        with self._lock:
            return frozenset(self._members)

    def effects(self):
        with self._lock:
            return self._effects

    def user_active(self):
        with self._lock:
            return self._active

    def requests(self):
        """Only fixed method/path/status tuples; never headers, bodies or tokens."""
        with self._lock:
            return tuple(self._requests)

    def ignore_patch(self, enabled):
        if type(enabled) is not bool:
            raise ValueError("synthetic_scim_ignore_patch_boolean_required")
        with self._lock:
            self._ignore_patch = enabled

    def _handler(self):
        peer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                self.connection.settimeout(2)

            def log_message(self, *args):
                pass

            def _answer(self, status, value=None):
                body = (
                    b""
                    if status == 204
                    else json.dumps(
                        value if value is not None else {}, separators=(",", ":")
                    ).encode()
                )
                self.send_response_only(status)
                self.send_header("Content-Type", "application/scim+json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)
                self.close_connection = True

            def _authorize(self, method):
                if len(self.path) > MAX_PATH or "#" in self.path:
                    self._answer(404)
                    return False
                headers = self.headers.get_all("Authorization", [])
                if len(headers) != 1 or not hmac.compare_digest(headers[0], "Bearer " + peer.token):
                    self._answer(401)
                    return False
                allowed = _GET_PATHS if method == "GET" else _PATCH_PATHS
                if self.path not in allowed:
                    self._answer(404)
                    return False
                with peer._lock:
                    accepted = peer._request_count < MAX_REQUESTS
                    if accepted:
                        peer._request_count += 1
                if not accepted:
                    self._answer(429)
                    return False
                return True

            def _record(self, method, status):
                with peer._lock:
                    peer._requests.append((method, self.path, status))

            def do_GET(self):
                if not self._authorize("GET"):
                    return
                if self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):
                    self._answer(400)
                    self._record("GET", 400)
                    return
                with peer._lock:
                    active, members = peer._active, tuple(sorted(peer._members))
                if self.path.endswith("/ServiceProviderConfig"):
                    value = {"patch": {"supported": True}}
                elif self.path.startswith(BASE_PATH + "/Users?"):
                    value = {"Resources": [{"id": USER_ID, "active": active}]}
                elif self.path.endswith("/Users/" + USER_ID):
                    value = {"id": USER_ID, "active": active}
                else:
                    value = {"id": GROUP_ID, "members": [{"value": x} for x in members]}
                self._answer(200, value)
                self._record("GET", 200)

            def do_PATCH(self):
                if not self._authorize("PATCH"):
                    return
                lengths = self.headers.get_all("Content-Length", [])
                if (
                    len(lengths) != 1
                    or re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0]) is None
                    or not 1 <= int(lengths[0]) <= MAX_BODY
                    or self.headers.get("Transfer-Encoding")
                ):
                    self._answer(413)
                    self._record("PATCH", 413)
                    return
                body = self.rfile.read(int(lengths[0]))
                if len(body) != int(lengths[0]):
                    self._answer(400)
                    self._record("PATCH", 400)
                    return
                try:
                    payload = json.loads(
                        body,
                        object_pairs_hook=_unique_object,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
                    )
                    if not isinstance(payload, dict) or set(payload) != {"schemas", "Operations"}:
                        raise ValueError
                    if payload["schemas"] != [PATCH_SCHEMA]:
                        raise ValueError
                    operations = payload["Operations"]
                    if not isinstance(operations, list) or len(operations) != 1:
                        raise ValueError
                    operation = operations[0]
                    if not isinstance(operation, dict):
                        raise ValueError
                    if self.path.endswith("/Groups/" + GROUP_ID):
                        if operation == {
                            "op": "add",
                            "path": "members",
                            "value": [{"value": USER_ID}],
                        }:
                            present = True
                        elif operation == {"op": "remove", "path": 'members[value eq "user-1"]'}:
                            present = False
                        else:
                            raise ValueError
                        with peer._lock:
                            if not peer._ignore_patch:
                                before = USER_ID in peer._members
                                if present:
                                    peer._members.add(USER_ID)
                                else:
                                    peer._members.discard(USER_ID)
                                peer._effects += before != present
                    elif operation == {"op": "replace", "path": "active", "value": False}:
                        with peer._lock:
                            if not peer._ignore_patch and peer._active:
                                peer._active = False
                                peer._effects += 1
                    else:
                        raise ValueError
                except (ValueError, TypeError, UnicodeError):
                    self._answer(400)
                    self._record("PATCH", 400)
                    return
                self._answer(204)
                self._record("PATCH", 204)

        return Handler
