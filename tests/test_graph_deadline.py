"""Synthetic adversarial checks for Graph's end-to-end network deadline."""

import ssl
from unittest.mock import Mock, call, patch

from django.test import SimpleTestCase

from platform_modules.connectors import directory_adapters as adapter
from platform_modules.connectors.scim import PinnedHTTPSConnection


class GraphDeadlineTests(SimpleTestCase):
    def response_socket(self, *parts):
        sock = Mock()
        stream = sock.makefile.return_value
        pieces = iter(parts)

        def readinto(buffer):
            data = next(pieces)
            buffer[: len(data)] = data
            return len(data)

        stream.readinto.side_effect = readinto
        return sock, stream

    def test_header_parser_rechecks_deadline_between_underlying_reads(self):
        sock, stream = self.response_socket(
            b"HTTP/1.1 200 OK\r\n", b"Content-Type: application/json\r\n"
        )
        with (
            patch.object(adapter.time, "monotonic", side_effect=[10, 10.5, 11]),
            adapter._graph_response(sock, method="GET", deadline=11) as response,
            self.assertRaisesMessage(adapter.DirectoryFailure, "directory_deadline_exceeded")
            as caught,
        ):
            response.begin()

        self.assertTrue(caught.exception.retryable)
        sock.makefile.assert_called_once_with("rb", buffering=0)
        self.assertEqual(sock.settimeout.call_args_list, [call(1), call(0.5)])
        self.assertEqual(stream.readinto.call_count, 2)
        stream.close.assert_called_once()

    def test_body_and_chunked_trailer_share_the_original_deadline(self):
        sock, stream = self.response_socket(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nnull\r\n0\r\n"
        )
        with (
            patch.object(adapter.time, "monotonic", side_effect=[10, 11]),
            adapter._graph_response(sock, method="GET", deadline=11) as response,
        ):
            response.begin()
            self.assertEqual(response.read1(4), b"null")
            with self.assertRaisesMessage(adapter.DirectoryFailure, "directory_deadline_exceeded"):
                response.read1(4)

        sock.settimeout.assert_called_once_with(1)
        self.assertEqual(stream.readinto.call_count, 1)
        stream.close.assert_called_once()

    def test_partial_body_cannot_extend_the_deadline_by_trickling(self):
        sock, stream = self.response_socket(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"
        )
        with (
            patch.object(adapter.time, "monotonic", side_effect=[10, 11]),
            adapter._graph_response(sock, method="GET", deadline=11) as response,
        ):
            response.begin()
            self.assertEqual(response.read1(4), b"ab")
            with self.assertRaisesMessage(adapter.DirectoryFailure, "directory_deadline_exceeded"):
                response.read1(2)

        sock.settimeout.assert_called_once_with(1)
        self.assertEqual(stream.readinto.call_count, 1)

    def test_tls_handshake_uses_remaining_time_after_tcp_connect(self):
        connection = PinnedHTTPSConnection(
            "graph.invalid", 443, "127.0.0.1", ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        )
        raw = Mock()
        remaining = Mock(side_effect=[3, 1.5])
        with (
            patch("platform_modules.connectors.scim.socket.create_connection", return_value=raw)
            as dial,
            patch.object(connection, "_context") as context,
        ):
            connection.connect(remaining_timeout=remaining)
        self.addCleanup(connection.close)
        dial.assert_called_once_with(("127.0.0.1", 443), 3)
        raw.settimeout.assert_called_once_with(1.5)
        context.wrap_socket.assert_called_once_with(raw, server_hostname="graph.invalid")

    def test_expired_deadline_after_tcp_closes_socket_before_tls(self):
        connection = PinnedHTTPSConnection(
            "graph.invalid", 443, "127.0.0.1", ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        )
        raw = Mock()
        remaining = Mock(side_effect=[3, adapter.DirectoryFailure("directory_deadline_exceeded")])
        with (
            patch("platform_modules.connectors.scim.socket.create_connection", return_value=raw),
            patch.object(connection, "_context") as context,
            self.assertRaisesMessage(adapter.DirectoryFailure, "directory_deadline_exceeded"),
        ):
            connection.connect(remaining_timeout=remaining)
        raw.close.assert_called_once()
        context.wrap_socket.assert_not_called()

    def test_scim_connection_keeps_its_existing_default_timeout(self):
        connection = PinnedHTTPSConnection(
            "scim.invalid", 443, "127.0.0.1", ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        )
        raw = Mock()
        with (
            patch("platform_modules.connectors.scim.socket.create_connection", return_value=raw)
            as dial,
            patch.object(connection, "_context") as context,
        ):
            connection.connect()
        self.addCleanup(connection.close)
        dial.assert_called_once_with(("127.0.0.1", 443), 8)
        raw.settimeout.assert_not_called()
        context.wrap_socket.assert_called_once_with(raw, server_hostname="scim.invalid")

    def test_graph_reader_installs_the_deadline_parser_on_its_connection(self):
        connection = Mock()
        connection.sock.getpeercert.return_value = b"synthetic-certificate"
        connection.getresponse.return_value.isclosed.return_value = True
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.getheader.return_value = None
        deadline = adapter.time.monotonic() + 5
        before_auth = Mock()
        with (
            patch.object(adapter, "_connection_address", return_value="127.0.0.1"),
            patch.object(adapter.ssl, "create_default_context"),
            patch.object(adapter, "PinnedHTTPSConnection", return_value=connection),
            patch.object(adapter, "_pin"),
            patch.object(adapter, "_strict_json", return_value={"value": []}),
        ):
            result = adapter._GraphReader()._request(
                {
                    "endpoint": "https://graph.invalid:443/v1.0/users",
                    "certificate_sha256": "0" * 64,
                },
                "/v1.0/organization?$select=id",
                {"token": "synthetic-token"},
                before_auth,
                deadline,
            )

        self.assertEqual(result, {"value": []})
        self.assertIs(connection.response_class.func, adapter._graph_response)
        self.assertEqual(connection.response_class.keywords, {"deadline": deadline})
        self.assertTrue(callable(connection.connect.call_args.kwargs["remaining_timeout"]))
        before_auth.assert_called_once()
        connection.getresponse.return_value.close.assert_called_once()
        connection.close.assert_called_once()

    def request_with_expiring_response(self, status, *, expire_after_body):
        """Model a parser that completes from buffered data after its last network read."""
        clock = [10]
        deadline = 11
        connection = Mock()
        connection.sock.getpeercert.return_value = b"synthetic-certificate"
        response = connection.getresponse.return_value
        response.status = status
        response.getheader.return_value = None
        if expire_after_body:
            response.isclosed.side_effect = [False, True]

            def read_body(_size):
                clock[0] = deadline
                return b"{}"

            response.read1.side_effect = read_body
        else:
            response.isclosed.return_value = True

            def finish_headers():
                clock[0] = deadline
                return response

            connection.getresponse.side_effect = finish_headers

        def remaining(_deadline):
            if clock[0] >= _deadline:
                raise adapter.DirectoryFailure("directory_deadline_exceeded", retryable=True)
            return _deadline - clock[0]

        with (
            patch.object(adapter, "_connection_address", return_value="127.0.0.1"),
            patch.object(adapter.ssl, "create_default_context"),
            patch.object(adapter, "PinnedHTTPSConnection", return_value=connection),
            patch.object(adapter, "_pin"),
            patch.object(adapter, "_remaining", side_effect=remaining),
            patch.object(adapter, "_strict_json", return_value={"value": []}) as parse,
            self.assertRaises(adapter.DirectoryFailure) as caught,
        ):
            adapter._GraphReader()._request(
                {
                    "endpoint": "https://graph.invalid:443/v1.0/users",
                    "certificate_sha256": "0" * 64,
                },
                "/v1.0/organization?$select=id",
                {"token": "synthetic-token"},
                Mock(),
                deadline,
            )

        self.assertEqual(caught.exception.code, "directory_deadline_exceeded")
        self.assertTrue(caught.exception.retryable)
        parse.assert_not_called()
        if expire_after_body:
            response.read1.assert_called_once()
        else:
            response.read1.assert_not_called()
        connection.request.assert_called_once()
        connection.getresponse.assert_called_once()
        connection.close.assert_called_once()

    def test_preloaded_short_success_and_429_expire_before_status_or_json(self):
        for status in (200, 429):
            with self.subTest(status=status):
                self.request_with_expiring_response(status, expire_after_body=False)

    def test_preloaded_success_body_expires_before_json_ingestion(self):
        self.request_with_expiring_response(200, expire_after_body=True)
