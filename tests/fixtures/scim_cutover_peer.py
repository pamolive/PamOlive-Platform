"""Two disposable SCIM destinations with colliding remote identifiers.

Each loopback TLS peer has the same synthetic user and group, but a separate
bearer credential. Only fixed authorization classifications and bounded route
metadata are retained; headers, credentials and request bodies are not logged.
"""

import hmac
import ipaddress
import os
import secrets
import ssl
import sys
import tempfile
import threading
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .scim_browser_peer import (
    BASE_PATH,
    MAX_REQUESTS,
    SyntheticScimPeer,
    _BoundedServer,
    _private_write,
)

_AUTH_CLASSES = ("expected", "foreign", "unknown", "missing")
_LABELS = frozenset(("old", "new"))


def _tls_files_for_peer(directory, label):
    """Use distinct CA subjects so one trust bundle can verify both peers."""
    if label not in _LABELS:
        raise ValueError("synthetic_scim_cutover_label_invalid")
    now = datetime.now(UTC)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"PamOlive synthetic SCIM cutover {label} CA")]
    )
    server_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"PamOlive synthetic SCIM cutover {label}")]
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


class SyntheticScimCutoverPeer(SyntheticScimPeer):
    """One member of a pair; the other token is used only for a safe counter."""

    def __init__(self, label):
        if label not in _LABELS:
            raise ValueError("synthetic_scim_cutover_label_invalid")
        super().__init__()
        self.label = label
        self._foreign_token = ""
        self._auth_counts = dict.fromkeys(_AUTH_CLASSES, 0)
        self._auth_total = 0

    def __enter__(self):
        if self._directory is not None:
            raise RuntimeError("synthetic_scim_peer_already_started")
        if sys.platform != "linux" or os.getuid() == 0:
            raise RuntimeError("synthetic_scim_linux_nonroot_required")
        self._directory = tempfile.TemporaryDirectory(prefix="pamolive-scim-cutover-peer-")
        try:
            directory = Path(self._directory.name)
            if directory.stat().st_mode & 0o077:
                raise RuntimeError("synthetic_scim_directory_not_private")
            ca, cert, key = _tls_files_for_peer(directory, self.label)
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

            self._thread = threading.Thread(target=serve, name="pamolive-synthetic-scim-cutover")
            self._thread.start()
            if not server.ready.wait(timeout=2) or not self._thread.is_alive():
                raise RuntimeError("synthetic_scim_thread_not_started")
            return self
        except BaseException:
            self.close()
            raise

    def set_foreign_token(self, value):
        if (
            not isinstance(value, str)
            or not value
            or not self.token
            or hmac.compare_digest(value, self.token)
            or self._foreign_token
        ):
            raise ValueError("synthetic_scim_foreign_token_invalid")
        self._foreign_token = value

    def auth_counts(self):
        """Return bounded, fixed-class counts; never an Authorization value."""
        with self._lock:
            return dict(self._auth_counts)

    def close(self):
        try:
            super().close()
        finally:
            self._foreign_token = ""

    def _handler(self):
        parent = super()._handler()
        peer = self

        class Handler(parent):
            def _authorize(self, method):
                headers = self.headers.get_all("Authorization", [])
                if not headers:
                    auth_class = "missing"
                elif peer._foreign_token and any(
                    hmac.compare_digest(header, "Bearer " + peer._foreign_token)
                    for header in headers
                ):
                    auth_class = "foreign"
                elif len(headers) == 1 and hmac.compare_digest(headers[0], "Bearer " + peer.token):
                    auth_class = "expected"
                else:
                    auth_class = "unknown"
                with peer._lock:
                    admitted = peer._auth_total < MAX_REQUESTS
                    if admitted:
                        peer._auth_total += 1
                        peer._auth_counts[auth_class] += 1
                if not admitted:
                    self._answer(429)
                    return False
                return super()._authorize(method)

            def do_POST(self):
                if self._authorize("POST"):
                    self._answer(405)

            def do_PUT(self):
                if self._authorize("PUT"):
                    self._answer(405)

            def do_DELETE(self):
                if self._authorize("DELETE"):
                    self._answer(405)

        return Handler


class SyntheticScimCutoverPair:
    """Use ``with SyntheticScimCutoverPair() as pair`` in the isolated lab."""

    def __init__(self):
        self.old = SyntheticScimCutoverPeer("old")
        self.new = SyntheticScimCutoverPeer("new")
        self.ca_file = None
        self._stack = None

    def __enter__(self):
        if self._stack is not None:
            raise RuntimeError("synthetic_scim_pair_already_started")
        stack = ExitStack()
        try:
            stack.enter_context(self.old)
            stack.enter_context(self.new)
            self.old.set_foreign_token(self.new.token)
            self.new.set_foreign_token(self.old.token)
            private_dir = stack.enter_context(
                tempfile.TemporaryDirectory(prefix="pamolive-scim-cutover-")
            )
            path = Path(private_dir)
            if os.name == "posix" and path.stat().st_mode & 0o077:
                raise RuntimeError("synthetic_scim_pair_directory_not_private")
            bundle = path / "combined-ca.pem"
            _private_write(
                bundle,
                Path(self.old.ca_file).read_bytes() + Path(self.new.ca_file).read_bytes(),
            )
            self.ca_file = str(bundle)
            self._stack = stack
            return self
        except BaseException:
            stack.close()
            self.ca_file = None
            raise

    def __exit__(self, kind, value, traceback):
        stack, self._stack = self._stack, None
        if stack is None:
            raise RuntimeError("synthetic_scim_pair_not_started")
        try:
            return stack.__exit__(kind, value, traceback)
        finally:
            self.ca_file = None

    def close(self):
        stack, self._stack = self._stack, None
        if stack is None:
            return
        try:
            stack.close()
        finally:
            self.ca_file = None
