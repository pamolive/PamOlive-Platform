"""Browser-created RDP relay to an owned, synthetic CredSSP peer."""

import binascii
import os
import re
import ssl
import time
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from platform_core.audit import verify_chain
from platform_core.authorization import recent_authentication
from platform_core.models import AuditEvent
from platform_modules.access.models import AccessIntent
from platform_modules.pam import trust
from platform_modules.pam.models import RelayConnection, SessionEndpoint
from platform_modules.pam.protocol import Parser
from platform_modules.pam.recordings import issue_recording_grant, recording_page
from platform_modules.pam.sessions import browser_hash
from platform_modules.pam.target_binding import credential_verified, target_scope
from platform_modules.pam.trust_auth import verify_authorization_evidence
from qualification.p1g_headless import lab_support as support
from qualification.p1g_headless.asgi_fixture import ASGILiveServerTestCase
from qualification.p1g_headless.browser_case import FACTS, TLS, P1GBrowser
from qualification.p1g_headless.native_browser_case import unexpected_socket_pattern
from tests.fixtures.paint import PaintProof
from tests.test_identity_pam_journey import ingest_collector_observation


def paint_rejection_category(exc):
    """Keep a bounded failure category; never export frame bytes or exception text."""
    if isinstance(exc, AssertionError):
        return {
            "Unexpected test-peer image size": "image_size",
            "Test-peer image decoder unavailable": "decoder_unavailable",
            "Unexpected test-peer image shape": "decoder_shape",
        }.get(str(exc), "image_assertion")
    if isinstance(exc, binascii.Error):
        return "base64_rejected"
    if isinstance(exc, (ValueError, TypeError)):
        return "color_parse"
    return "other_rejection"


class NativeP1GBrowserRDP(P1GBrowser, ASGILiveServerTestCase):
    """UI request, approval, launch and stop against the real synthetic RDP peer."""

    termination_mode = "operator_stop"

    @classmethod
    def setUpClass(cls):
        cls.cert, cls.key = TLS["server_certificate"], TLS["server_key"]
        ca_der = Path(cls.cert).with_name("ca.der").read_bytes()
        cls.trust_context = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(ca_der))
        super().setUpClass()

    def setUp(self):
        from tests.fixtures.rdp_sidecar import RDPClient

        socket_path = os.environ.get("P1G_RDP_SOCKET", "")
        self.assertTrue(
            socket_path and Path(socket_path).is_absolute(), "rdp_control_socket_required"
        )
        self.rdp_client = RDPClient(socket_path)
        info = self.rdp_client.info()
        self.assertIs(type(info.get("port")), int, "rdp_peer_port_invalid")
        self.assertTrue(1 <= info["port"] <= 65535, "rdp_peer_port_invalid")
        self.assertTrue(
            isinstance(info.get("pin"), str)
            and re.fullmatch(r"[0-9a-f]{64}", info["pin"]) is not None,
            "rdp_peer_pin_invalid",
        )
        self.assertTrue(
            isinstance(info.get("password"), str)
            and re.fullmatch(r"[A-Za-z0-9_-]{32}", info["password"]) is not None,
            "rdp_peer_password_invalid",
        )
        self.rdp_port, self.rdp_pin, self.rdp_password = (
            info["port"], info["pin"], info["password"]
        )
        self.assertIn("rdp", settings.PAM_SESSION_PROTOCOLS)
        scope = override_settings(
            PAM_ALLOWED_HOSTS={f"127.0.0.1:{self.rdp_port}"},
            PAM_ALLOWED_NETWORKS=("127.0.0.1/32",),
            PAM_GUACD_PORT=4822,
        )
        scope.enable()
        self.addCleanup(scope.disable)
        super().setUp()

    def _no_target_secret(self, response):
        super()._no_target_secret(response)
        self.assertFalse(self.rdp_password.encode() in response.content, "rdp_secret_in_response")

    def _assert_page_secret_absent(self, page):
        self.assertFalse(self.rdp_password in page.content(), "rdp_secret_in_DOM")

    def goto(self, page, name, *args):
        response = super().goto(page, name, *args)
        self._assert_page_secret_absent(page)
        return response

    def visible(self, page, text):
        super().visible(page, text)
        self._assert_page_secret_absent(page)

    def confirm(self, page):
        self._assert_page_secret_absent(page)
        super().confirm(page)
        self._assert_page_secret_absent(page)

    def _endpoint(self):
        self.account.username = "fixture"
        self.account.save(update_fields=["username"])
        response = self._post(
            self.admin_browser,
            reverse("pam-endpoint-create"),
            {
                "name": "Synthetic native RDP browser endpoint",
                "resource": self.resource.pk,
                "account": self.account.pk,
                "protocol": "rdp",
                "hostname": "127.0.0.1",
                "port": self.rdp_port,
                "domain": "FIXTURE",
                "auth_method": "password",
                "password": self.rdp_password,
                "rdp_pin": self.rdp_pin,
            },
        )
        self.assertEqual(response.status_code, 302)
        endpoint = SessionEndpoint.objects.get(account=self.account)
        self.assertEqual(endpoint.protocol, "rdp")
        self.assertEqual(endpoint.certificate_pin, self.rdp_pin)
        self.assertFalse(endpoint.enabled)
        # A real TLS/certificate probe precedes activation; it never tests NLA.
        response = self._post(
            self.admin_browser,
            reverse("pam-endpoint-action", args=[endpoint.pk, "test"]),
            {},
        )
        self.assertEqual(response.status_code, 302)
        endpoint.refresh_from_db()
        self.assertEqual(endpoint.test_code, "server_identity_verified_credentials_not_tested")
        self.assertIsNotNone(endpoint.tested_at)
        self.assertEqual(endpoint.verified_revision, endpoint.revision)
        self.assertTrue(credential_verified(endpoint, self.account))
        response = self._post(
            self.admin_browser,
            reverse("pam-endpoint-action", args=[endpoint.pk, "enable"]),
            {},
        )
        self.assertEqual(response.status_code, 302)
        endpoint.refresh_from_db()
        self.assertTrue(endpoint.enabled)
        # Ignore the TLS-only probe (and the peer's ready event) when waiting
        # for the browser session's NLA/activation on this disposable peer.
        self.rdp_cursor = self.rdp_client.info()["cursor"]
        return endpoint

    def install_websocket_policy(self, context):
        def deny(socket):
            self.denied.append("unexpected_WebSocket_outside_native_fixture")
            socket.close(code=1008)

        context.route_web_socket(unexpected_socket_pattern(self.server_thread.port), deny)

    def request(self, page):
        # The inherited UI method selects SSH; keep every ceremony but select RDP.
        self.phase("identity360_RDP_request_JS")
        self.goto(page, "identity360-detail", self.person.pk)
        before = self._business_counts()
        page.get_by_role("link", name="Demander un accès", exact=True).click()
        self.assertEqual(self._business_counts(), before)
        form = page.locator("#record-form")
        for name, pk in (
            ("identity", self.person.pk),
            ("account", self.account.pk),
            ("resource", self.resource.pk),
        ):
            form.locator(f'[name="{name}"]').select_option(str(pk))
        form.locator('[name="method"]').fill("RDP")
        form.locator('[name="fulfillment"]').select_option("pam")
        form.locator('[name="reason"]').fill("Synthetic browser RDP maintenance")
        form.locator('[name="reference"]').fill("P1G-BROWSER-RDP-SYNTHETIC")
        now = timezone.localtime()
        for name, value in (
            ("starts_at", now - timedelta(minutes=1)),
            ("ends_at", now + self.request_duration),
        ):
            form.locator(f'[name="{name}"]').fill(value.strftime("%Y-%m-%dT%H:%M"))
        page.get_by_role("button", name="Enregistrer", exact=True).click()
        self.assertEqual(self._business_counts(), before)
        self.confirm(page)

        def verify_request():
            intent = AccessIntent.objects.get(organization=self.org, requested_by=self.operator)
            self.assertEqual(intent.status, "pending")
            self.assertEqual(intent.method, "RDP")
            self.assertTrue(
                verify_authorization_evidence(
                    intent.pam_trust["request"],
                    actor=self.operator,
                    organization=self.org,
                    action="request",
                    payload=trust.request_payload(intent, intent.pam_trust["policy"]),
                )
            )
            return intent

        intent = self.db(verify_request)
        FACTS["observed_UI_phases"].append("Identity360_RDP_form_to_signed_request")
        return intent

    def _peer_event(self, name, *, after=0, connection=None, timeout=10):
        event = self.rdp_client.wait(
            name, after=after, connection=connection, timeout=timeout
        )
        self.assertIsInstance(event, dict, "rdp_peer_event_invalid")
        self.assertEqual(event.get("event"), name, "rdp_peer_event_invalid")
        self.assertIs(type(event.get("connection")), int, "rdp_peer_connection_invalid")
        self.assertGreater(event["connection"], 0, "rdp_peer_connection_invalid")
        self.assertIs(type(event.get("cursor")), int, "rdp_peer_cursor_invalid")
        self.assertGreater(event["cursor"], after, "rdp_peer_cursor_invalid")
        if connection is not None:
            self.assertEqual(event["connection"], connection, "rdp_peer_connection_changed")
        return event

    def after_approval(self, browser, pages, intent):
        super().after_approval(browser, pages, intent)
        self.phase("browser_native_RDP_launch")
        page = pages[0]
        sockets = []

        def observe(socket):
            row = {
                "url": socket.url,
                "closed": False,
                "frames": 0,
                "leak": False,
                "invalid": False,
                "invalid_reason": None,
                "parser": Parser(),
                "pixels": PaintProof(),
            }
            sockets.append(row)

            def mark_invalid(reason):
                row["invalid"] = True
                if row["invalid_reason"] is None:
                    row["invalid_reason"] = reason

            def frame(payload):
                raw = payload.encode() if isinstance(payload, str) else payload
                row["frames"] += 1
                if not isinstance(raw, bytes) or len(raw) > 65536 or row["frames"] > 10000:
                    mark_invalid("frame_type_or_budget")
                    return
                row["leak"] |= any(
                    marker in raw
                    for marker in (self.rdp_password.encode(), b"PRIVATE KEY", b"4.argv")
                )
                try:
                    for instruction in row["parser"].feed(raw):
                        if instruction.opcode in ("argv", "ready", "required", "clipboard", "file"):
                            mark_invalid("forbidden_instruction")
                        try:
                            row["pixels"].observe(instruction)
                        except Exception as exc:
                            mark_invalid(paint_rejection_category(exc))
                            break
                except Exception:
                    mark_invalid("parser_rejected")

            socket.on("framereceived", frame)
            socket.on("close", lambda _socket: row.update(closed=True))

        page.on("websocket", observe)
        self.goto(page, "pam-home")
        form = page.locator('form[action="' + reverse("pam-launch", args=[intent.pk]) + '"]')
        form.locator("button").click()
        self.confirm(page)
        nla = self._peer_event("nla_verified", after=self.rdp_cursor, timeout=15)
        authenticated = self._peer_event(
            "authenticated", after=nla["cursor"], connection=nla["connection"], timeout=15
        )
        activated = self._peer_event(
            "activated", after=authenticated["cursor"], connection=nla["connection"], timeout=15
        )
        self.visible(page, "Relais ouvert — affichage enregistré")
        self.assertEqual(len(sockets), 1)

        def verify_connected():
            item = RelayConnection.objects.select_related("lease").get(lease__intent=intent)
            self.assertEqual(item.organization_id, self.org.pk)
            self.assertEqual(item.opened_by_id, self.operator.pk)
            self.assertEqual(item.endpoint_id, self.endpoint.pk)
            self.assertEqual(item.lease.intent_id, intent.pk)
            self.assertEqual(item.status, "active")
            self.assertIsNotNone(item.connected_at)
            self.assertEqual(item.target_snapshot.get("protocol"), "rdp")
            self.assertEqual(item.target_snapshot.get("hostname"), "127.0.0.1")
            self.assertEqual(item.target_snapshot.get("address"), "127.0.0.1")
            self.assertEqual(item.target_snapshot.get("port"), self.rdp_port)
            self.assertEqual(item.target_snapshot.get("fingerprint"), "sha256:" + self.rdp_pin)
            self.assertEqual(intent.pam_destination, target_scope(self.endpoint, self.account))
            return item.pk

        connection_id = self.db(verify_connected)
        self.assertEqual(
            sockets[0]["url"],
            f"wss://{support.HOST}:{self.server_thread.port}/ws/pam/{connection_id}/",
        )
        session_keys = [
            cookie["value"]
            for cookie in page.context.cookies(self.origin)
            if cookie["name"] == settings.SESSION_COOKIE_NAME
        ]
        self.assertEqual(len(session_keys), 1)
        session_key = session_keys[0]
        self.db(
            lambda: self.assertEqual(
                RelayConnection.objects.get(pk=connection_id).browser_session_hash,
                browser_hash(session_key),
            )
        )
        row = sockets[0]
        row["pixels"].expect(PaintProof.EXPECTED)
        frames_before = row["frames"]
        recording_before = self.db(
            lambda: RelayConnection.objects.get(pk=connection_id).recording_bytes
        )
        page.locator("#pam-display").focus()
        page.keyboard.type("a", delay=20)
        key = self._peer_event(
            "key_a", after=activated["cursor"], connection=nla["connection"], timeout=10
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            page.wait_for_timeout(100)
            if (
                row["pixels"].matches
                and row["frames"] > frames_before
                and self.db(
                    lambda: RelayConnection.objects.get(pk=connection_id).recording_bytes
                    > recording_before
                )
            ):
                break
        else:
            self.fail("rdp_post_key_pixels_not_observed_and_captured")
        self.assertFalse(row["leak"], "rdp_secret_in_WSS")
        if row["invalid"]:
            FACTS.setdefault("rdp_display_invalid_reasons", []).append(row["invalid_reason"])
        self.assertFalse(row["invalid"], "rdp_WSS_display_invalid")
        self.assertFalse(row["closed"], "rdp_WSS_closed_before_UI_stop")

        # A second tab preserves the live page while the operator withdraws
        # the same mandate or requests a direct stop.
        stopper = page.context.new_page()
        if self.termination_mode == "mandate_revoke":
            self.phase("browser_native_RDP_collector_observation_then_same_mandate_revoke")
            event_id = self.db(
                lambda: ingest_collector_observation(
                    self, intent, f"synthetic-native-rdp-{connection_id}"
                )
            )
            self.goto(stopper, "access-contract-detail", intent.pk)
            self.visible(stopper, f"observation {event_id}")
            revoke_path = reverse("pam-mandate-revoke", args=[intent.pk])
            with stopper.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                stopper.locator(f'form[action="{revoke_path}"] button').click()
            self.assertEqual(stopper.locator(f'form[action="{revoke_path}"]').count(), 0)
            self.goto(stopper, "pam-home")
            self.assertEqual(
                stopper.locator(
                    'form[action="' + reverse("pam-launch", args=[intent.pk]) + '"]'
                ).count(),
                0,
            )
        else:
            self.goto(stopper, "pam-connection", connection_id)
            stop = stopper.locator(
                'form[action="' + reverse("pam-stop", args=[connection_id]) + '"]'
            )
            with stopper.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                stop.locator("button").click()
        self._assert_page_secret_absent(stopper)
        disconnected = self._peer_event(
            "disconnected", after=key["cursor"], connection=nla["connection"], timeout=10
        )
        self.assertEqual(disconnected["connection"], authenticated["connection"])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not row["closed"]:
            page.wait_for_timeout(100)
        self.assertTrue(row["closed"], "rdp_WSS_not_closed_after_UI_stop")
        self.visible(page, "Relais fermé")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.db(lambda: RelayConnection.objects.get(pk=connection_id).ended_at is not None):
                break
            page.wait_for_timeout(100)
        else:
            self.fail("rdp_relay_end_not_recorded")

        def verify_recording():
            item = RelayConnection.objects.get(pk=connection_id)
            self.assertEqual(item.end_reason, "stop_requested")
            self.assertEqual(item.status, "ended")
            self.assertIsNotNone(item.stop_requested_at)
            self.assertIsNotNone(item.ended_at)
            self.assertEqual(item.ticket_hash, "")
            self.assertFalse(item.recording_complete)
            self.assertGreater(item.recording_bytes, recording_before)
            self.assertGreater(item.recording_chunks, 0)
            self.assertTrue(verify_chain(self.org))
            stop_event = AuditEvent.objects.get(
                organization=self.org,
                action="pam.relay.stop_requested.v1",
                object_id=str(item.pk),
            )
            self.assertEqual(stop_event.actor_id, self.operator.pk)
            self.assertEqual(
                AuditEvent.objects.filter(
                    organization=self.org,
                    action="pam.relay.opened.v1",
                    object_id=str(item.pk),
                ).count(),
                1,
            )
            self.assertEqual(
                AuditEvent.objects.filter(
                    organization=self.org,
                    action="pam.relay.ended.v1",
                    object_id=str(item.pk),
                ).count(),
                1,
            )
            if self.termination_mode == "mandate_revoke":
                intent.refresh_from_db()
                self.assertEqual(intent.status, "revoked")
                self.assertIsNotNone(intent.revoked_at)
                event = AuditEvent.objects.get(
                    organization=self.org,
                    action="pam.mandate.revoked.v1",
                    object_id=str(intent.pk),
                )
                self.assertEqual(event.actor_id, self.operator.pk)
                self.assertEqual(event.metadata["relay_stop_requests"], 1)
            with recent_authentication(self.operator, self.org, time.time()):
                grant = issue_recording_grant(item, self.operator, session_key)
            parser, pixels = Parser(), PaintProof()
            sequence, previous, total = 0, "", 0
            while True:
                payloads, sequence, previous = recording_page(
                    item.pk, self.org, session_key, grant, sequence, previous
                )
                for payload in payloads:
                    self.assertFalse(self.rdp_password.encode() in payload, "rdp_secret_in_capture")
                    self.assertFalse(b"PRIVATE KEY" in payload, "rdp_private_key_in_capture")
                    self.assertFalse(b"4.argv" in payload, "rdp_argv_in_capture")
                    for instruction in parser.feed(payload):
                        self.assertNotIn(
                            instruction.opcode,
                            ("argv", "ready", "required", "clipboard", "file"),
                        )
                        pixels.observe(instruction)
                    total += len(payload)
                if not payloads:
                    break
            parser.finish()
            self.assertEqual(total, item.recording_bytes)
            self.assertEqual(sequence, item.recording_chunks)
            self.assertTrue(pixels.matches, "rdp_post_key_pixels_missing_from_capture")

        self.db(verify_recording)
        row["parser"].finish()
        self.assertFalse(row["leak"], "rdp_secret_in_WSS")
        if row["invalid"]:
            FACTS.setdefault("rdp_display_invalid_reasons", []).append(row["invalid_reason"])
        self.assertFalse(row["invalid"], "rdp_WSS_display_invalid")
        FACTS["native_RDP_transport_observed"] = True
        if self.termination_mode == "mandate_revoke":
            FACTS["browser_native_RDP_same_mandate_withdrawal_verified"] = True
            FACTS["observed_UI_phases"].append(
                "browser_V8_observation_then_same_mandate_revoke_cuts_live_WSS_RDP"
            )
        else:
            FACTS["browser_native_RDP_stop_recording_verified"] = True
            FACTS["observed_UI_phases"].append("browser_RDP_NLA_pixels_stop_capture")


class NativeP1GBrowserRDPMandateRevoke(NativeP1GBrowserRDP):
    """The observed live RDP mandate is withdrawn by its requester in the browser."""

    termination_mode = "mandate_revoke"
