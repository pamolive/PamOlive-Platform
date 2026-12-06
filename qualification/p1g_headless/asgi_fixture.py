"""Owned HTTPS/WSS ASGI server for future synthetic native browser tests.

This module starts no server on import. It accepts only a disposable loopback
socket and a caller-owned certificate/key; it never creates product authority.
"""

import socket
import ssl
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import uvicorn
from django.contrib.staticfiles.handlers import ASGIStaticFilesHandler
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.db import connections
from django.db.backends.sqlite3.creation import DatabaseCreation as SQLiteDatabaseCreation
from django.test import override_settings
from django.test.testcases import LiveServerThread

from config.asgi import application
from qualification.p1g_headless import lab_support


@dataclass(frozen=True)
class ASGITLSFixture:
    port: int
    origin: str
    wss_origin: str


def _tls_context(_config, default_factory):
    context = default_factory()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _stop_server(server, thread):
    server.should_exit = True
    forced = False
    if thread.ident is not None:
        thread.join(timeout=10)
        if thread.is_alive():
            forced = True
            server.force_exit = True
            thread.join(timeout=3)
    if forced or thread.is_alive():
        raise RuntimeError("synthetic_ASGI_shutdown_unverified")


def _verify_ready(port: int, trust_context: ssl.SSLContext):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
        with trust_context.wrap_socket(raw, server_hostname=lab_support.HOST) as tls:
            tls.settimeout(2)
            tls.sendall(
                (
                    "GET /static/platform_core/pam-trust.js HTTP/1.1\r\n"
                    f"Host: {lab_support.HOST}:{port}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
            )
            status = b""
            while b"\r\n" not in status and len(status) < 128:
                part = tls.recv(128)
                if not part:
                    break
                status += part
            if not status.startswith(b"HTTP/1.1 200 "):
                raise RuntimeError("synthetic_ASGI_HTTPS_not_ready")


@contextmanager
def asgi_tls_server(
    *,
    certificate: str | Path,
    private_key: str | Path,
    trust_context: ssl.SSLContext,
    connections_override=None,
):
    """Serve the real ASGI routes and Django static files on 127.0.0.1:0.

    The private key remains in the caller's temporary area. Shutdown is owned
    and checked; a still-running server is a failed test, not a success receipt.
    """

    cert, key = Path(certificate), Path(private_key)
    if not cert.is_file() or not key.is_file() or cert.is_symlink() or key.is_symlink():
        raise ValueError("synthetic_TLS_material_required")
    if not trust_context.check_hostname or trust_context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("verified_TLS_context_required")
    if connections_override:
        raise ValueError("synthetic_ASGI_shared_database_unsupported")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        origin = f"https://{lab_support.HOST}:{port}"
        with override_settings(
            ALLOWED_HOSTS=[lab_support.HOST, "127.0.0.1"],
            PAM_PUBLIC_ORIGIN=origin,
            PAM_TRUST_ORIGIN=origin,
            CSRF_TRUSTED_ORIGINS=[origin],
            SECURE_PROXY_SSL_HEADER=None,
            PAM_TRUSTED_PROXY_NETWORKS=(),
            SECURE_SSL_REDIRECT=True,
            SESSION_COOKIE_SECURE=True,
            CSRF_COOKIE_SECURE=True,
        ):
            server = uvicorn.Server(
                uvicorn.Config(
                    ASGIStaticFilesHandler(application),
                    host="127.0.0.1",
                    port=port,
                    ssl_certfile=str(cert),
                    ssl_keyfile=str(key),
                    ssl_context_factory=_tls_context,
                    log_level="critical",
                    access_log=False,
                    proxy_headers=False,
                    lifespan="on",
                    ws_max_size=65536,
                )
            )
            failures: list[str] = []

            def run():
                try:
                    server.run(sockets=[listener])
                except BaseException as error:
                    failures.append(type(error).__name__)
                finally:
                    connections.close_all()

            thread = threading.Thread(target=run, name="p1g-synthetic-asgi", daemon=True)
            try:
                thread.start()
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if failures or not thread.is_alive():
                        raise RuntimeError("synthetic_ASGI_start_failed")
                    if server.started:
                        _verify_ready(port, trust_context)
                        break
                    time.sleep(0.02)
                else:
                    raise RuntimeError("synthetic_ASGI_start_timeout")
                yield ASGITLSFixture(
                    port=port,
                    origin=origin,
                    wss_origin=f"wss://{lab_support.HOST}:{port}",
                )
            finally:
                _stop_server(server, thread)
                if failures:
                    raise RuntimeError("synthetic_ASGI_shutdown_unverified")


class ASGILiveServerThread(LiveServerThread):
    """Django live-server lifecycle backed by the owned ASGI TLS fixture."""

    def __init__(
        self,
        host,
        static_handler,
        *,
        certificate,
        private_key,
        trust_context,
        connections_override=None,
        port=0,
    ):
        if host != "127.0.0.1" or port != 0:
            raise ValueError("synthetic_ASGI_loopback_ephemeral_only")
        super().__init__(host, static_handler, connections_override=connections_override, port=port)
        self.certificate = certificate
        self.private_key = private_key
        self.trust_context = trust_context
        self._stop_requested = threading.Event()

    def run(self):
        try:
            with asgi_tls_server(
                certificate=self.certificate,
                private_key=self.private_key,
                trust_context=self.trust_context,
                connections_override=self.connections_override,
            ) as fixture:
                self.port = fixture.port
                self.is_ready.set()
                self._stop_requested.wait()
        except BaseException as error:
            self.error = error
            self.is_ready.set()

    def terminate(self):
        self._stop_requested.set()
        self.join(timeout=15)
        if self.is_alive() or self.error is not None:
            raise RuntimeError("synthetic_ASGI_live_server_not_closed")


class ASGILiveServerTestCase(StaticLiveServerTestCase):
    """Use isolated database connections and always release Django's share count."""

    host = "127.0.0.1"

    @classmethod
    def setUpClass(cls):
        for connection in connections.all():
            name = connection.settings_dict["NAME"]
            if connection.vendor == "sqlite" and SQLiteDatabaseCreation.is_in_memory_db(name):
                raise ValueError("synthetic_ASGI_requires_file_database_or_PostgreSQL")
        super().setUpClass()

    @classmethod
    def _create_server_thread(cls, connections_override):
        return ASGILiveServerThread(
            cls.host,
            cls.static_handler,
            certificate=cls.cert,
            private_key=cls.key,
            trust_context=cls.trust_context,
            connections_override=connections_override,
            port=cls.port,
        )

    @classmethod
    def _terminate_thread(cls):
        try:
            cls.server_thread.terminate()
        finally:
            for connection in cls.server_thread.connections_override.values():
                connection.dec_thread_sharing()
