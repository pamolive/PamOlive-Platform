"""Loopback TLS smoke test for the native P1-G browser prerequisite."""

import asyncio
import re
import ssl
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.db import connections
from django.db.backends.sqlite3.creation import DatabaseCreation as SQLiteDatabaseCreation
from django.test import SimpleTestCase

from qualification.p1g_headless import lab_support
from qualification.p1g_headless.asgi_fixture import (
    ASGILiveServerTestCase,
    _stop_server,
    _tls_context,
    asgi_tls_server,
)


def ephemeral_tls(directory: Path):
    """Keep the CA private key in memory and the short-lived server key private."""
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "P1G fixture CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=15))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, lab_support.HOST)]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=15))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(lab_support.HOST)]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_path, key_path = directory / "server.pem", directory / "server.key"
    (directory / "ca.der").write_bytes(ca.public_bytes(serialization.Encoding.DER))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    context = ssl.create_default_context()
    context.load_verify_locations(cadata=ca.public_bytes(serialization.Encoding.PEM).decode())
    return cert_path, key_path, context


async def tls_request(
    port: int,
    context: ssl.SSLContext,
    path: str,
    *,
    websocket=False,
    origin: str | None = None,
    subprotocol: str | None = None,
):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            "127.0.0.1", port, ssl=context, server_hostname=lab_support.HOST
        ),
        timeout=5,
    )
    try:
        extra = (
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            if websocket
            else "Connection: close\r\n"
        )
        if origin is not None:
            extra += f"Origin: {origin}\r\n"
        if subprotocol is not None:
            extra += f"Sec-WebSocket-Protocol: {subprotocol}\r\n"
        writer.write(
            (
                f"GET {path} HTTP/1.1\r\nHost: {lab_support.HOST}:{port}\r\n"
                + extra
                + "\r\n"
            ).encode("ascii")
        )
        await writer.drain()
        headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        if websocket:
            return headers.decode("ascii"), b""
        length = re.search(rb"(?im)^content-length: ([0-9]+)\r?$", headers)
        if length is None or int(length.group(1)) > 262144:
            raise AssertionError("static_content_length_invalid")
        body = await asyncio.wait_for(reader.readexactly(int(length.group(1))), timeout=5)
        return headers.decode("ascii"), body
    finally:
        writer.close()
        await writer.wait_closed()


class ASGITLSFixtureTests(SimpleTestCase):
    def test_https_static_and_invalid_wss_path_share_verified_origin(self):
        with tempfile.TemporaryDirectory(prefix="pamolive-asgi-fixture-") as temporary:
            cert, key, context = ephemeral_tls(Path(temporary))
            with asgi_tls_server(
                certificate=cert, private_key=key, trust_context=context
            ) as fixture:
                self.assertEqual(fixture.origin, f"https://{lab_support.HOST}:{fixture.port}")
                self.assertEqual(
                    fixture.wss_origin, f"wss://{lab_support.HOST}:{fixture.port}"
                )
                static, body = asyncio.run(
                    tls_request(
                        fixture.port, context, "/static/platform_core/pam-trust.js"
                    )
                )
                self.assertTrue(static.startswith("HTTP/1.1 200 "), static)
                self.assertEqual(
                    body,
                    (
                        Path(__file__).resolve().parents[1]
                        / "platform_core/static/platform_core/pam-trust.js"
                    ).read_bytes(),
                )
                websocket, _ = asyncio.run(
                    tls_request(
                        fixture.port,
                        context,
                        "/ws/pam/not-a-uuid/",
                        websocket=True,
                        origin=fixture.origin,
                        subprotocol="guacamole",
                    )
                )
                self.assertTrue(websocket.startswith("HTTP/1.1 403 "), websocket)
                valid_path = "/ws/pam/00000000-0000-0000-0000-000000000000/"
                wrong_origin, _ = asyncio.run(
                    tls_request(
                        fixture.port,
                        context,
                        valid_path,
                        websocket=True,
                        origin="https://wrong.example.test",
                        subprotocol="guacamole",
                    )
                )
                self.assertTrue(wrong_origin.startswith("HTTP/1.1 403 "), wrong_origin)
                wrong_protocol, _ = asyncio.run(
                    tls_request(
                        fixture.port,
                        context,
                        valid_path,
                        websocket=True,
                        origin=fixture.origin,
                        subprotocol="unexpected",
                    )
                )
                self.assertTrue(
                    wrong_protocol.startswith("HTTP/1.1 403 "), wrong_protocol
                )

    def test_tls_rejects_untrusted_and_wrong_hostname(self):
        with tempfile.TemporaryDirectory(prefix="pamolive-asgi-fixture-") as temporary:
            cert, key, context = ephemeral_tls(Path(temporary))
            with asgi_tls_server(
                certificate=cert, private_key=key, trust_context=context
            ) as fixture:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    asyncio.run(
                        tls_request(fixture.port, ssl.create_default_context(), "/static/")
                    )
                with self.assertRaises(ssl.SSLCertVerificationError):
                    asyncio.run(
                        asyncio.open_connection(
                            "127.0.0.1",
                            fixture.port,
                            ssl=context,
                            server_hostname="wrong.example.test",
                        )
                    )

    def test_forced_shutdown_is_never_counted_as_verified(self):
        server = SimpleNamespace(should_exit=False, force_exit=False)

        class Thread:
            ident = 1
            joins = 0

            def join(self, *, timeout):
                self.joins += 1

            def is_alive(self):
                return self.joins < 2

        thread = Thread()
        with self.assertRaisesRegex(RuntimeError, "shutdown_unverified"):
            _stop_server(server, thread)
        self.assertTrue(server.should_exit)
        self.assertTrue(server.force_exit)
        self.assertEqual(thread.joins, 2)

    def test_server_context_enforces_tls_1_2_floor(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.assertIs(_tls_context(None, lambda: context), context)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_asgi_refuses_borrowed_database_connection(self):
        with tempfile.TemporaryDirectory(prefix="pamolive-asgi-fixture-") as temporary:
            cert, key, context = ephemeral_tls(Path(temporary))
            with self.assertRaisesRegex(ValueError, "shared_database_unsupported"):
                with asgi_tls_server(
                    certificate=cert,
                    private_key=key,
                    trust_context=context,
                    connections_override={"default": object()},
                ):
                    self.fail("borrowed connection was accepted")

    def test_failed_live_server_shutdown_still_releases_connection_sharing(self):
        class FakeConnection:
            released = False

            def dec_thread_sharing(self):
                self.released = True

        class FakeThread:
            connections_override = {"default": FakeConnection()}

            def terminate(self):
                raise RuntimeError("synthetic_shutdown_failure")

        class FakeCase(ASGILiveServerTestCase):
            server_thread = FakeThread()

        with self.assertRaisesRegex(RuntimeError, "synthetic_shutdown_failure"):
            FakeCase._terminate_thread()
        self.assertTrue(FakeCase.server_thread.connections_override["default"].released)


class ASGIDjangoLifecycleTests(ASGILiveServerTestCase):
    """Django's class setup and cleanup own the same verified ASGI listener."""

    host = "127.0.0.1"

    @classmethod
    def setUpClass(cls):
        if any(
            connection.vendor == "sqlite"
            and SQLiteDatabaseCreation.is_in_memory_db(connection.settings_dict["NAME"])
            for connection in connections.all()
        ):
            raise unittest.SkipTest("ASGI database lifecycle requires file SQLite or PostgreSQL")
        cls.materials = tempfile.TemporaryDirectory(prefix="pamolive-asgi-live-")
        cls.addClassCleanup(cls.materials.cleanup)
        cls.cert, cls.key, cls.trust_context = ephemeral_tls(Path(cls.materials.name))
        super().setUpClass()

    def test_static_and_wss_rejection_from_django_live_server(self):
        thread = self.server_thread
        self.assertTrue(thread.is_alive())
        self.assertTrue(thread.is_ready.is_set())
        self.assertIsNone(thread.error)
        headers, body = asyncio.run(
            tls_request(
                thread.port, self.trust_context, "/static/platform_core/pam-trust.js"
            )
        )
        self.assertTrue(headers.startswith("HTTP/1.1 200 "), headers)
        self.assertEqual(
            body,
            (
                Path(__file__).resolve().parents[1]
                / "platform_core/static/platform_core/pam-trust.js"
            ).read_bytes(),
        )
        denied, _ = asyncio.run(
            tls_request(
                thread.port,
                self.trust_context,
                "/ws/pam/not-a-uuid/",
                websocket=True,
                origin=f"https://{lab_support.HOST}:{thread.port}",
                subprotocol="guacamole",
            )
        )
        self.assertTrue(denied.startswith("HTTP/1.1 403 "), denied)
        login, html = asyncio.run(
            tls_request(thread.port, self.trust_context, "/accounts/login/")
        )
        self.assertTrue(login.startswith("HTTP/1.1 200 "), login)
        self.assertIn(b"<form", html)
