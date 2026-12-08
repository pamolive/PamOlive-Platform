"""One browser-created PAM session against a disposable loopback SSH target."""

import re
import ssl
import time
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from platform_core.audit import verify_chain
from platform_core.authorization import recent_authentication
from platform_core.models import AuditEvent, OrganizationMembership
from platform_modules.identity.bindings import current_binding
from platform_modules.identity.models import ExternalAccount, LoginIdentityBinding
from platform_modules.pam.models import RelayConnection, SessionEndpoint, SessionLease
from platform_modules.pam.recordings import issue_recording_grant, recording_page
from platform_modules.pam.sessions import browser_hash
from platform_modules.pam.trust_registry import recognized_registry
from qualification.p1g_headless import lab_support as support
from qualification.p1g_headless.asgi_fixture import ASGILiveServerTestCase
from qualification.p1g_headless.browser_case import FACTS, TLS, P1GBrowser
from tests import test_identity_pam_journey as fixture
from tests.fixtures.synthetic_ssh_peer import ThreadedSyntheticSSHPeer

ENDPOINT_STABILITY_FIELDS = (
    "encrypted_secret",
    "credential_seal",
    "revision",
    "enabled",
    "destination_epoch",
    "hostname",
    "port",
    "ssh_host_key",
)


def unexpected_socket_pattern(port):
    uuid = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
    allowed = rf"wss://{re.escape(support.HOST)}:{port}/ws/pam/{uuid}/"
    return re.compile(rf"^(?!(?:{allowed})$).+")


class NativeP1GBrowser(P1GBrowser, ASGILiveServerTestCase):
    """Keep the existing UI ceremonies; replace only target and transport."""

    termination_mode = "operator_stop"

    @classmethod
    def setUpClass(cls):
        cls.cert, cls.key = TLS["server_certificate"], TLS["server_key"]
        ca_der = Path(cls.cert).with_name("ca.der").read_bytes()
        cls.trust_context = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(ca_der))
        super().setUpClass()

    def setUp(self):
        self.target_owner = ThreadedSyntheticSSHPeer(password=fixture.TARGET_PASSWORD)
        self.target_owner.__enter__()
        self.addCleanup(self.target_owner.__exit__, None, None, None)
        self.target = self.target_owner.peer
        scope = override_settings(
            PAM_ALLOWED_HOSTS={f"127.0.0.1:{self.target.port}"},
            PAM_ALLOWED_NETWORKS=("127.0.0.0/8",),
            PAM_GUACD_PORT=4822,
        )
        scope.enable()
        self.addCleanup(scope.disable)
        super().setUp()

    def _endpoint(self):
        # The approved account must match the synthetic server's actual login.
        self.account.username = "fixture"
        self.account.save(update_fields=["username"])
        host_key = self.target.host_key.export_public_key().decode().strip()
        response = self._post(
            self.admin_browser,
            reverse("pam-endpoint-create"),
            {
                "name": "Synthetic native SSH browser endpoint",
                "resource": self.resource.pk,
                "account": self.account.pk,
                "protocol": "ssh",
                "hostname": "127.0.0.1",
                "port": self.target.port,
                "auth_method": "password",
                "password": fixture.TARGET_PASSWORD,
                "host_key": host_key,
            },
        )
        self.assertEqual(response.status_code, 302)
        endpoint = SessionEndpoint.objects.get(account=self.account)
        # This is the shipped pre-authentication probe, with no patched socket.
        response = self._post(
            self.admin_browser, reverse("pam-endpoint-action", args=[endpoint.pk, "test"]), {}
        )
        self.assertEqual(response.status_code, 302)
        endpoint.refresh_from_db()
        self.assertIsNotNone(endpoint.tested_at)
        self.assertEqual(endpoint.verified_revision, endpoint.revision)
        self.assertFalse(self.target.opened.is_set())
        response = self._post(
            self.admin_browser, reverse("pam-endpoint-action", args=[endpoint.pk, "enable"]), {}
        )
        self.assertEqual(response.status_code, 302)
        endpoint.refresh_from_db()
        self.assertTrue(endpoint.enabled)
        return endpoint

    def install_websocket_policy(self, context):
        # Leave exactly this browser WSS path untouched; route and close every
        # other socket before it could leave the disposable fixture origin.
        def deny(socket):
            self.denied.append("unexpected_WebSocket_outside_native_fixture")
            socket.close(code=1008)

        context.route_web_socket(unexpected_socket_pattern(self.server_thread.port), deny)

    def after_approval(self, browser, pages, intent):
        super().after_approval(browser, pages, intent)
        self.phase("browser_native_SSH_launch")
        page = pages[0]
        sockets = []

        def observe(socket):
            row = {"url": socket.url, "closed": False, "frames": 0, "leak": False}
            sockets.append(row)

            def frame(payload):
                row["frames"] += 1
                raw = payload.encode() if isinstance(payload, str) else payload
                row["leak"] |= any(
                    marker in raw
                    for marker in (fixture.TARGET_PASSWORD.encode(), b"PRIVATE KEY", b"4.argv")
                )

            socket.on("framereceived", frame)
            socket.on("close", lambda _socket: row.update(closed=True))

        page.on("websocket", observe)
        self.goto(page, "pam-home")
        form = page.locator('form[action="' + reverse("pam-launch", args=[intent.pk]) + '"]')
        form.locator("button").click()
        self.confirm(page)
        self.visible(page, "Relais ouvert — affichage enregistré")
        self.assertTrue(self.target_owner.wait("opened", timeout=10))
        self.assertEqual(len(sockets), 1)

        def verify_connected():
            item = RelayConnection.objects.select_related("lease").get(lease__intent=intent)
            self.assertEqual(item.organization_id, self.org.pk)
            self.assertEqual(item.opened_by_id, self.operator.pk)
            self.assertEqual(item.endpoint_id, self.endpoint.pk)
            self.assertEqual(item.status, "active")
            self.assertIsNotNone(item.connected_at)
            self.assertEqual(item.lease.intent_id, intent.pk)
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
        frames_before = sockets[0]["frames"]
        recording_before = self.db(
            lambda: RelayConnection.objects.get(pk=connection_id).recording_bytes
        )
        page.locator("#pam-display").focus()
        page.keyboard.type("native-broker-proof", delay=20)
        page.keyboard.press("Enter")
        self.assertTrue(self.target_owner.wait("echoed", timeout=10))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            page.wait_for_timeout(100)
            if sockets[0]["frames"] > frames_before and self.db(
                lambda: RelayConnection.objects.get(pk=connection_id).recording_bytes
                > recording_before
            ):
                break
        else:
            self.fail("native_SSH_echo_not_observed_in_browser_capture")
        self.assertFalse(sockets[0]["leak"])

        self.assertFalse(sockets[0]["closed"])
        self.assertFalse(self.target.lost.is_set())
        reader, reader_session_key = self.operator, session_key
        expiry_wait = 10
        if self.termination_mode == "operator_stop":
            # A second tab stops the still-open session; pagehide must not cause it.
            stopper = page.context.new_page()
            self.goto(stopper, "pam-connection", connection_id)
            stop = stopper.locator(
                'form[action="' + reverse("pam-stop", args=[connection_id]) + '"]'
            )
            with stopper.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                stop.locator("button").click()
        elif self.termination_mode == "endpoint_disable":
            # A distinct administrator uses the shipped browser form while the
            # operator's WSS and native SSH connection are still active.
            _, admin_page = self.login(browser, self.admin, self.org)
            self.goto(admin_page, "pam-endpoint-edit", self.endpoint.pk)
            disable = admin_page.locator(
                'form[action="'
                + reverse("pam-endpoint-action", args=[self.endpoint.pk, "disable"])
                + '"]'
            )
            with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                disable.locator("button").click()
            self.visible(admin_page, "État de la cible mis à jour.")

            def verify_disable():
                self.assertFalse(SessionEndpoint.objects.get(pk=self.endpoint.pk).enabled)
                event = (
                    AuditEvent.objects.filter(
                        organization=self.org,
                        action="pam.endpoint.activation.v1",
                        object_id=str(self.endpoint.pk),
                    )
                    .order_by("-id")
                    .first()
                )
                self.assertIsNotNone(event)
                self.assertEqual(event.actor_id, self.admin.pk)
                self.assertEqual(event.summary, "Cible active : False")

            self.db(verify_disable)
        elif self.termination_mode == "binding_revoke":
            endpoint_before = self.db(
                lambda: SessionEndpoint.objects.values_list(*ENDPOINT_STABILITY_FIELDS).get(
                    pk=self.endpoint.pk
                )
            )
            binding_id = self.db(
                lambda: LoginIdentityBinding.objects.get(
                    login_account=self.operator,
                    identity=self.person,
                    revoked_at__isnull=True,
                ).pk
            )
            _, admin_page = self.login(browser, self.admin, self.org)
            self.goto(admin_page, "identity-login-bindings")
            revoke = admin_page.locator(
                'form[action="' + reverse("identity-binding-revoke", args=[binding_id]) + '"]'
            )
            reason = "Synthetic live PAM person-link revocation"
            revoke.locator('[name="reason"]').fill(reason)
            with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                revoke.locator("button").click()
            self.visible(admin_page, "Lien révoqué.")
            admin_keys = [
                cookie["value"]
                for cookie in admin_page.context.cookies(self.origin)
                if cookie["name"] == settings.SESSION_COOKIE_NAME
            ]
            self.assertEqual(len(admin_keys), 1)
            reader, reader_session_key = self.admin, admin_keys[0]

            def verify_binding_revoke():
                binding = LoginIdentityBinding.objects.get(pk=binding_id)
                self.assertIsNotNone(binding.revoked_at)
                self.assertEqual(binding.revoked_by_id, self.admin.pk)
                self.assertEqual(binding.revocation_reason, reason)
                intent.refresh_from_db()
                self.assertEqual(intent.status, "revoked")
                self.assertEqual(intent.decisions.count(), 2)
                self.assertEqual(SessionLease.objects.get(intent=intent).status, "revoked")
                account = ExternalAccount.objects.get(pk=self.account.pk)
                self.assertTrue(account.active)
                self.assertEqual(account.identity_id, self.owner.pk)
                self.assertEqual(account.username, "fixture")
                self.operator.refresh_from_db()
                self.assertTrue(self.operator.is_active)
                self.assertTrue(
                    OrganizationMembership.objects.filter(
                        organization=self.org,
                        account=self.operator,
                        active=True,
                        role="operator",
                    ).exists()
                )
                endpoint = SessionEndpoint.objects.get(pk=self.endpoint.pk)
                self.assertTrue(
                    endpoint_before
                    == tuple(getattr(endpoint, field) for field in ENDPOINT_STABILITY_FIELDS),
                    "synthetic_target_or_credential_changed_during_binding_revocation",
                )
                event = AuditEvent.objects.get(
                    organization=self.org,
                    action="identity.login_binding.revoked.v1",
                    object_id=str(binding_id),
                )
                self.assertEqual(event.actor_id, self.admin.pk)
                self.assertIs(event.metadata["global_login_account_disabled"], False)

            self.db(verify_binding_revoke)
        elif self.termination_mode == "mandate_revoke":
            self.phase("browser_native_SSH_collector_observation_then_same_mandate_revoke")
            event_id = self.db(
                lambda: fixture.ingest_collector_observation(
                    self, intent, f"synthetic-native-ssh-{connection_id}"
                )
            )
            details = page.context.new_page()
            self.goto(details, "access-contract-detail", intent.pk)
            self.visible(details, f"observation {event_id}")
            revoke_path = reverse("pam-mandate-revoke", args=[intent.pk])
            with details.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                details.locator(f'form[action="{revoke_path}"] button').click()
            self.assertEqual(details.locator(f'form[action="{revoke_path}"]').count(), 0)
            self.goto(details, "pam-home")
            self.assertEqual(
                details.locator(
                    'form[action="' + reverse("pam-launch", args=[intent.pk]) + '"]'
                ).count(),
                0,
            )
            details.close()

            def verify_mandate_revoke():
                intent.refresh_from_db()
                self.assertEqual(intent.status, "revoked")
                self.assertIsNotNone(intent.revoked_at)
                self.assertEqual(SessionLease.objects.get(intent=intent).status, "revoked")
                event = AuditEvent.objects.get(
                    organization=self.org,
                    action="pam.mandate.revoked.v1",
                    object_id=str(intent.pk),
                )
                self.assertEqual(event.actor_id, self.operator.pk)
                self.assertEqual(event.metadata["relay_stop_requests"], 1)

            self.db(verify_mandate_revoke)
        elif self.termination_mode == "lease_expiry":
            # The UI-created intent has a short window. Do not patch the clock
            # or change a signed intent/lease after the two votes and launch.
            def verify_short_lease():
                item = RelayConnection.objects.select_related("lease").get(pk=connection_id)
                intent.refresh_from_db()
                self.assertEqual(intent.status, "approved")
                self.assertEqual(item.lease.status, "active")
                self.assertEqual(item.lease.expires_at, intent.ends_at)
                self.assertEqual(item.expires_at, item.lease.expires_at)
                remaining = (item.expires_at - timezone.now()).total_seconds()
                self.assertGreater(remaining, 0)
                self.assertLessEqual(remaining, self.request_duration.total_seconds())
                return remaining

            expiry_wait = self.db(verify_short_lease) + 10
        else:
            self.fail("unsupported_native_browser_termination_mode")
        closure_deadline = (
            time.monotonic() + expiry_wait if self.termination_mode == "lease_expiry" else None
        )
        if self.termination_mode == "lease_expiry":
            while time.monotonic() < closure_deadline:
                checkpoint = self.trust.checkpoint()
                self.assertEqual(
                    checkpoint["body"]["registry_hash"], intent.pam_trust["registry_hash"]
                )
                try:
                    if self.target_owner.wait(
                        "lost", timeout=min(15, max(0.1, closure_deadline - time.monotonic()))
                    ):
                        break
                except FutureTimeout:
                    continue
            else:
                self.fail("real_clock_lease_expiry_did_not_cut_native_SSH")
        else:
            self.assertTrue(self.target_owner.wait("lost", timeout=expiry_wait))
        socket_deadline = closure_deadline or time.monotonic() + 10
        while time.monotonic() < socket_deadline and not sockets[0]["closed"]:
            page.wait_for_timeout(100)
        self.assertTrue(sockets[0]["closed"])
        self.visible(page, "Relais fermé")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.db(lambda: RelayConnection.objects.get(pk=connection_id).ended_at is not None):
                break
            page.wait_for_timeout(100)
        else:
            self.fail("native_SSH_end_not_recorded")

        def verify_recording():
            item = RelayConnection.objects.get(pk=connection_id)
            stopped = self.termination_mode in ("operator_stop", "mandate_revoke")
            self.assertEqual(
                item.end_reason,
                "stop_requested" if stopped else "authority_lost",
            )
            self.assertEqual(
                item.status, "ended" if stopped else "failed"
            )
            if stopped:
                self.assertIsNotNone(item.stop_requested_at)
            else:
                self.assertIsNone(item.stop_requested_at)
            if self.termination_mode == "lease_expiry":
                self.assertGreaterEqual(item.ended_at, item.expires_at)
                self.assertLessEqual(item.ended_at, item.expires_at + timedelta(seconds=10))
                self.assertEqual(item.expires_at, item.lease.expires_at)
                self.assertLessEqual(item.lease.expires_at, timezone.now())
                self.assertIn(item.lease.status, ("active", "expired"))
                intent.refresh_from_db()
                self.assertEqual(intent.status, "approved")
                endpoint = SessionEndpoint.objects.get(pk=self.endpoint.pk)
                self.assertTrue(endpoint.enabled)
                self.assertEqual(endpoint.revision, item.endpoint_revision)
                self.assertTrue(ExternalAccount.objects.get(pk=self.account.pk).active)
                self.assertEqual(
                    current_binding(self.operator, organization=self.org).identity_id,
                    self.person.pk,
                )
                self.assertEqual(
                    recognized_registry(self.org).revision_hash,
                    intent.pam_trust["registry_hash"],
                )
            self.assertIsNotNone(item.ended_at)
            self.assertEqual(item.ticket_hash, "")
            self.assertFalse(item.recording_complete)
            self.assertGreater(item.recording_bytes, 0)
            self.assertGreater(item.recording_chunks, 0)
            self.assertTrue(verify_chain(self.org))
            if self.termination_mode == "mandate_revoke":
                stop_event = AuditEvent.objects.get(
                    organization=self.org,
                    action="pam.relay.stop_requested.v1",
                    object_id=str(item.pk),
                )
                self.assertEqual(stop_event.actor_id, self.operator.pk)
            if self.termination_mode == "binding_revoke":
                with (
                    recent_authentication(self.operator, self.org, time.time()),
                    self.assertRaises(PermissionDenied),
                ):
                    issue_recording_grant(item, self.operator, session_key)
            with recent_authentication(reader, self.org, time.time()):
                grant = issue_recording_grant(item, reader, reader_session_key)
            sequence, previous, total = 0, "", 0
            while True:
                payloads, sequence, previous = recording_page(
                    item.pk, self.org, reader_session_key, grant, sequence, previous
                )
                for payload in payloads:
                    self.assertNotIn(fixture.TARGET_PASSWORD.encode(), payload)
                    self.assertNotIn(b"PRIVATE KEY", payload)
                    self.assertNotIn(b"4.argv", payload)
                    total += len(payload)
                if not payloads:
                    break
            self.assertEqual(total, item.recording_bytes)
            self.assertEqual(sequence, item.recording_chunks)

        self.db(verify_recording)
        self.assertFalse(sockets[0]["leak"])
        FACTS["native_PAM_transport_observed"] = True
        if self.termination_mode == "operator_stop":
            FACTS["browser_native_stop_and_recording_verified"] = True
            FACTS["observed_UI_phases"].append("browser_WSS_SSH_roundtrip_stop_capture")
        elif self.termination_mode == "endpoint_disable":
            FACTS["browser_native_endpoint_disable_verified"] = True
            FACTS["observed_UI_phases"].append("browser_admin_endpoint_disable_cuts_live_WSS_SSH")
        elif self.termination_mode == "lease_expiry":
            FACTS["browser_native_real_clock_lease_expiry_verified"] = True
            FACTS["observed_UI_phases"].append("browser_real_clock_lease_expiry_cuts_live_WSS_SSH")
        elif self.termination_mode == "mandate_revoke":
            FACTS["browser_native_same_mandate_withdrawal_verified"] = True
            FACTS["observed_UI_phases"].append(
                "browser_V8_observation_then_same_mandate_revoke_cuts_live_WSS_SSH"
            )
        else:
            FACTS["browser_native_binding_revoke_verified"] = True
            FACTS["observed_UI_phases"].append(
                "browser_admin_person_binding_revoke_cuts_live_WSS_SSH"
            )


class NativeP1GBrowserEndpointDisable(NativeP1GBrowser):
    """A different browser administrator revokes an active native SSH target."""

    termination_mode = "endpoint_disable"


class NativeP1GBrowserBindingRevoke(NativeP1GBrowser):
    """A different browser administrator revokes the live requester's IAM link."""

    termination_mode = "binding_revoke"


class NativeP1GBrowserLeaseExpiry(NativeP1GBrowser):
    """The UI-approved short lease naturally expires during live native SSH."""

    termination_mode = "lease_expiry"
    request_duration = timedelta(minutes=3)


class NativeP1GBrowserMandateRevoke(NativeP1GBrowser):
    """The requester withdraws the observed live mandate through its real contract form."""

    termination_mode = "mandate_revoke"
