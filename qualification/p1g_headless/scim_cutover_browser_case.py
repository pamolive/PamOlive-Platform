"""Browser cutover across two SCIM destinations with colliding remote IDs."""

from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from platform_core.audit import verify_chain
from platform_core.authorization import recent_authentication
from platform_core.models import AuditEvent
from platform_core.tenancy import organization_context
from platform_modules.access.models import AccessIntent
from platform_modules.connectors.models import (
    AccountBinding,
    ExternalChange,
    GroupBinding,
    ProvisioningConnector,
)
from platform_modules.connectors.outbound import configure_connector, process_changes
from platform_modules.governance.policy import approval_requirements
from platform_modules.identity.models import ExternalAccount, Grant
from platform_modules.recertification.models import Review
from qualification.p1g_headless.browser_case import FACTS
from qualification.p1g_headless.scim_browser_case import P1GBrowserSCIM
from tests.fixtures.scim_cutover_peer import SyntheticScimCutoverPair


class _OldPeerProxy:
    """Let the existing first journey use A while owning both disposable peers."""

    def __init__(self):
        self.pair = SyntheticScimCutoverPair()

    def __enter__(self):
        self.pair.__enter__()
        return self

    @property
    def ca_file(self):
        return self.pair.ca_file

    def close(self):
        self.pair.close()

    def __getattr__(self, name):
        return getattr(self.pair.old, name)


class P1GBrowserScimCutover(P1GBrowserSCIM):
    """A queued withdrawal stays on A; B needs a new connector and mandate."""

    peer_type = _OldPeerProxy

    def setUp(self):
        super().setUp()
        self.old_connector = self.connector
        self.old_account = self.scim_account
        self.old_peer = self.peer
        self.new_peer = self.peer.pair.new
        allowed = override_settings(
            CONNECTOR_ALLOWED_HOSTS={
                f"127.0.0.1:{self.peer.port}",
                f"127.0.0.1:{self.new_peer.port}",
            },
            CONNECTOR_ALLOWED_NETWORKS=("127.0.0.1/32",),
            CONNECTOR_CA_BUNDLE=self.peer.ca_file,
        )
        allowed.enable()
        self.addCleanup(allowed.disable)
        with organization_context(self.org):
            self.new_account = ExternalAccount.objects.create(
                organization=self.org,
                identity=self.person,
                username="synthetic-user-1-new-local-account",
                system="Disposable SCIM destination B",
                kind="standard",
            )
        self.assertEqual(self.new_peer.members(), frozenset())
        self.assertEqual(
            self.new_peer.auth_counts(),
            dict.fromkeys(("expected", "foreign", "unknown", "missing"), 0),
        )
        FACTS["synthetic_SCIM_cutover_confirmed"] = False

    def request(self, page):
        self.operator_page = page
        return super().request(page)

    def votes(self, pages, intent):
        self.reviewer_pages = pages
        return super().votes(pages, intent)

    def observe_after_execution(self, intent, page):
        # The independent V8 collector receipt was already checked for A. A
        # second synthetic report with the same external ID would be a replay.
        if not getattr(self, "new_destination_phase", False):
            return super().observe_after_execution(intent, page)

    def _submit(self, page, form):
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            page.get_by_role("button", name="Enregistrer", exact=True).click()

    def _connector_action(self, page, route, connector):
        self.goto(page, "provisioning-home")
        action = reverse(route, args=[connector.pk])
        form = page.locator('form[action="' + action + '"]')
        self.assertEqual(form.count(), 1)
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.locator("button").click()

    def _bind_new_mapping(self, page, route, fields):
        self.goto(page, route)
        form = page.locator("#record-form")
        form.locator('[name="connector"]').select_option(str(self.new_connector.pk))
        for name, value in fields.items():
            item = form.locator(f'[name="{name}"]')
            if name in ("account", "resource"):
                item.select_option(str(value))
            else:
                item.fill(str(value))
        self._submit(page, form)

    def _queue_old_withdrawal(self):
        self.phase("SCIM_cutover_old_withdrawal_queued_by_recertification_UI")
        page = self.reviewer_pages[0]
        self.goto(page, "recertification-home")
        form = page.locator('form:has(input[name="due_at"])')
        form.locator('[name="name"]').fill("Synthetic SCIM old destination review")
        form.locator('[name="due_at"]').fill(
            (timezone.localtime() + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M")
        )
        form.locator('[name="owner"]').select_option(str(self.reviewers[0][0].pk))
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Créer la campagne", exact=True).click()
        review = self.db(
            lambda: Review.objects.get(
                grant=self.scim_grant, campaign__name="Synthetic SCIM old destination review"
            )
        )
        form = page.locator('form[action="' + reverse("grant-review", args=[review.pk]) + '"]')
        form.locator('[name="comment"]').fill("Withdraw the exact old SCIM membership")
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Retirer le droit", exact=True).click()

        def verify():
            self.scim_grant.refresh_from_db()
            review.refresh_from_db()
            self.assertEqual(self.scim_grant.status, "revoked")
            self.assertEqual(review.decision, "revoke")
            change = ExternalChange.objects.get(grant=self.scim_grant, kind="remove_membership")
            self.assertEqual(change.status, "queued")
            self.assertEqual(change.binding_id, self.add_change.binding_id)
            self.assertEqual(change.group_id, self.add_change.group_id)
            self.assertEqual(change.binding.connector_id, self.old_connector.pk)
            return change

        self.old_remove = self.db(verify)
        self.assertEqual(self.peer.members(), frozenset({"user-1"}))
        self.assertEqual(self.new_peer.members(), frozenset())
        FACTS["observed_UI_phases"].append("SCIM_cutover_old_withdrawal_queued_on_A")

    def _attempt_retarget(self, page):
        self.phase("SCIM_cutover_existing_destination_immutable_UI")
        self.db(lambda: self.old_connector.refresh_from_db())
        old_url = self.old_connector.base_url
        old_seal = self.old_connector.destination_seal
        old_credential = self.old_connector.encrypted_token
        old_revision = self.old_connector.revision
        self.goto(page, "connector-edit", self.old_connector.pk)
        form = page.locator("#record-form")
        url = form.locator('[name="base_url"]')
        self.assertTrue(url.is_disabled())
        url.evaluate("element => { element.disabled = false; }")
        url.fill(self.new_peer.url)
        self._submit(page, form)

        def verify():
            self.old_connector.refresh_from_db()
            self.assertEqual(self.old_connector.base_url, old_url)
            self.assertEqual(self.old_connector.destination_seal, old_seal)
            self.assertEqual(self.old_connector.encrypted_token, old_credential)
            self.assertGreater(self.old_connector.revision, old_revision)
            self.assertFalse(self.old_connector.enabled)
            self.old_remove.refresh_from_db()
            self.assertEqual(self.old_remove.binding.connector_id, self.old_connector.pk)
            # The direct service probe must carry the same fresh MFA evidence
            # that the browser supplies to the HTTP route.
            with recent_authentication(self.admin, self.org, timezone.now().timestamp()):
                with self.assertRaisesMessage(ValidationError, "Destination immuable"):
                    configure_connector(
                        actor=self.admin,
                        organization=self.org,
                        connector_id=self.old_connector.pk,
                        name=self.old_connector.name,
                        base_url=self.new_peer.url,
                    )

        self.db(verify)
        self.assertEqual(
            self.new_peer.auth_counts(),
            dict.fromkeys(("expected", "foreign", "unknown", "missing"), 0),
        )
        self.assertEqual(self.new_peer.requests(), ())
        self.assertEqual(self.new_peer.effects(), 0)
        self.assertEqual(self.db(lambda: process_changes(self.org)), 0)
        self.db(lambda: self.old_remove.refresh_from_db())
        self.assertEqual(self.old_remove.status, "blocked")
        self.assertEqual(self.old_remove.result_code, "connector_configuration_changed")
        self.assertEqual(self.peer.members(), frozenset({"user-1"}))
        self.assertEqual(self.new_peer.members(), frozenset())
        self.assertEqual(
            self.new_peer.auth_counts(),
            dict.fromkeys(("expected", "foreign", "unknown", "missing"), 0),
        )
        self.assertEqual(self.new_peer.requests(), ())
        FACTS["observed_UI_phases"].append("SCIM_cutover_forged_A_edit_no_B_traffic")

    def _configure_new(self, page):
        self.phase("SCIM_cutover_new_connector_explicit_UI")
        self.goto(page, "connector-create")
        form = page.locator("#record-form")
        form.locator('[name="name"]').fill("Disposable browser SCIM destination B")
        form.locator('[name="base_url"]').fill(self.new_peer.url)
        form.locator('[name="token"]').fill(self.new_peer.token)
        self._submit(page, form)

        def configured():
            connector = ProvisioningConnector.objects.get(
                organization=self.org, name="Disposable browser SCIM destination B"
            )
            self.assertEqual(connector.base_url, self.new_peer.url)
            self.assertNotEqual(connector.pk, self.old_connector.pk)
            self.assertNotEqual(connector.destination_seal, self.old_connector.destination_seal)
            self.assertFalse(connector.enabled)
            self.assertFalse(AccountBinding.objects.filter(connector=connector).exists())
            self.assertFalse(GroupBinding.objects.filter(connector=connector).exists())
            return connector

        self.new_connector = self.db(configured)
        self.assertNotIn(self.new_peer.token, page.content())
        self.assertEqual(self.new_peer.auth_counts()["foreign"], 0)
        self._connector_action(page, "connector-test", self.new_connector)
        self.db(lambda: self.new_connector.refresh_from_db())
        self.assertEqual(self.new_connector.verified_revision, self.new_connector.revision)
        self._connector_action(page, "connector-enable", self.new_connector)
        self.db(lambda: self.new_connector.refresh_from_db())
        self.assertTrue(self.new_connector.enabled)
        self._bind_new_mapping(
            page,
            "account-bind",
            {"account": self.new_account.pk, "remote_identifier": "user-1"},
        )
        self._bind_new_mapping(
            page,
            "group-bind",
            {
                "resource": self.scim_resource.pk,
                "entitlement": "reader",
                "remote_identifier": "group-1",
            },
        )

        def bound():
            account = AccountBinding.objects.get(account=self.new_account)
            group = GroupBinding.objects.get(
                connector=self.new_connector, resource=self.scim_resource, entitlement="reader"
            )
            self.assertEqual(account.connector_id, self.new_connector.pk)
            self.assertEqual(account.remote_id, self.old_remove.binding.remote_id)
            self.assertEqual(group.remote_id, self.old_remove.group.remote_id)
            self.assertEqual(self.old_remove.binding.connector_id, self.old_connector.pk)

        self.db(bound)
        self.assertGreater(self.new_peer.auth_counts()["expected"], 0)
        self.assertEqual(self.new_peer.auth_counts()["foreign"], 0)
        self.assertEqual(self.new_peer.auth_counts()["unknown"], 0)
        self.assertEqual(self.new_peer.auth_counts()["missing"], 0)
        self.assertEqual(self.new_peer.effects(), 0)
        self.new_network_after_setup = (self.new_peer.auth_counts(), self.new_peer.requests())
        FACTS["observed_UI_phases"].append("SCIM_cutover_B_new_token_and_mappings_explicit_UI")

    def _foreign_refusal(self, browser):
        self.phase("SCIM_cutover_foreign_tenant_refusal")

        def state():
            self.new_connector.refresh_from_db()
            return (
                self.new_connector.revision,
                self.new_connector.enabled,
                self.new_connector.verified_revision,
                self.new_connector.destination_seal,
                self.new_connector.encrypted_token,
                AccountBinding.objects.filter(connector=self.new_connector).count(),
                GroupBinding.objects.filter(connector=self.new_connector).count(),
                ExternalChange.objects.filter(binding__connector=self.new_connector).count(),
            )

        before_state = self.db(state)
        _, page = self.login(browser, self.admin, self.other)
        response = page.goto(
            self.origin + reverse("connector-edit", args=[self.new_connector.pk]), timeout=15000
        )
        self.assertEqual(response.status, 403)
        before = (self.new_peer.auth_counts(), self.new_peer.requests())
        csrf = next(
            cookie["value"]
            for cookie in page.context.cookies(self.origin)
            if cookie["name"] == settings.CSRF_COOKIE_NAME
        )
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000) as navigation:
            page.evaluate(
                """({action, csrf}) => {
                  const form = document.createElement('form');
                  form.method = 'POST';
                  form.action = action;
                  const input = document.createElement('input');
                  input.name = 'csrfmiddlewaretoken';
                  input.value = csrf;
                  form.appendChild(input);
                  document.body.appendChild(form);
                  form.submit();
                }""",
                {
                    "action": self.origin + reverse("connector-test", args=[self.new_connector.pk]),
                    "csrf": csrf,
                },
            )
        self.assertEqual(navigation.value.status, 403)
        self.assertEqual((self.new_peer.auth_counts(), self.new_peer.requests()), before)
        self.assertEqual(self.new_peer.effects(), 0)
        self.assertEqual(self.db(state), before_state)
        FACTS["observed_UI_phases"].append("SCIM_cutover_foreign_GET_POST_no_provider_effect")

    def _finish_old(self, page):
        self.phase("SCIM_cutover_old_withdrawal_reauthorized_to_A")
        self._connector_action(page, "connector-test", self.old_connector)
        self.db(lambda: self.old_connector.refresh_from_db())
        self.assertEqual(self.old_connector.verified_revision, self.old_connector.revision)
        self._connector_action(page, "connector-enable", self.old_connector)
        self.db(lambda: self.old_connector.refresh_from_db())
        self.assertTrue(self.old_connector.enabled)
        self.goto(page, "external-change", self.old_remove.pk)
        form = page.locator(
            'form[action="' + reverse("external-change-retry", args=[self.old_remove.pk]) + '"]'
        )
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.locator("button").click()

        def queued():
            self.old_remove.refresh_from_db()
            self.assertEqual(self.old_remove.status, "queued")
            self.assertEqual(self.old_remove.binding.connector_id, self.old_connector.pk)
            self.assertEqual(self.old_remove.group.connector_id, self.old_connector.pk)
            self.assertEqual(self.old_remove.connector_revision, self.old_connector.revision)

        self.db(queued)
        old_effects = self.peer.effects()
        new_network_before = (self.new_peer.auth_counts(), self.new_peer.requests())
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)

        def confirmed():
            self.old_remove.refresh_from_db()
            self.assertEqual(self.old_remove.status, "succeeded")
            proof = self.old_remove.proofs.get()
            self.assertTrue(proof.confirmed)
            self.assertEqual(proof.code, "read_after_write_confirmed")
            self.assertEqual(proof.organization_id, self.org.pk)
            self.assertEqual(proof.observed["remote_account_id"], "user-1")
            self.assertEqual(proof.observed["remote_group_id"], "group-1")
            self.assertEqual(self.old_remove.binding.connector.base_url, self.peer.url)
            self.assertTrue(
                AuditEvent.objects.filter(
                    organization=self.org,
                    action="connectors.external_change.executed.v1",
                    object_id=str(proof.pk),
                ).exists()
            )
            self.assertTrue(verify_chain(self.org))

        self.db(confirmed)
        self.assertEqual(self.peer.effects(), old_effects + 1)
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.new_peer.members(), frozenset())
        self.assertEqual(
            (self.new_peer.auth_counts(), self.new_peer.requests()), new_network_before
        )
        self.old_network_after_withdrawal = (self.peer.auth_counts(), self.peer.requests())
        FACTS["observed_UI_phases"].append("SCIM_cutover_old_remove_readback_only_A")

    def _request_new(self):
        self.phase("SCIM_cutover_B_new_approved_intent_UI")
        page = self.operator_page
        self.goto(page, "identity360-detail", self.person.pk)
        page.get_by_role("link", name="Demander un accès", exact=True).click()
        form = page.locator("#record-form")
        for name, value in (
            ("identity", self.person.pk),
            ("account", self.new_account.pk),
            ("resource", self.scim_resource.pk),
        ):
            form.locator(f'[name="{name}"]').select_option(str(value))
        form.locator('[name="method"]').fill("SCIM")
        form.locator('[name="privilege"]').fill("reader")
        form.locator('[name="fulfillment"]').select_option("iam_group")
        form.locator('[name="reason"]').fill("Explicitly authorized new SCIM destination")
        form.locator('[name="reference"]').fill("P1G-SCIM-CUTOVER-B")
        now = timezone.localtime()
        form.locator('[name="starts_at"]').fill(
            (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M")
        )
        form.locator('[name="ends_at"]').fill(
            (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M")
        )
        self._submit(page, form)

        def verify():
            intent = AccessIntent.objects.get(
                organization=self.org, account=self.new_account, requested_by=self.operator
            )
            self.assertEqual(intent.status, "pending")
            self.assertEqual(approval_requirements(intent)["minimum"], 2)
            self.assertFalse(Grant.objects.filter(account=self.new_account).exists())
            self.assertFalse(ExternalChange.objects.filter(account=self.new_account).exists())
            return intent

        intent = self.db(verify)
        self.assertEqual(self.new_peer.members(), frozenset())
        self.assertEqual(
            (self.new_peer.auth_counts(), self.new_peer.requests()),
            self.new_network_after_setup,
        )
        return intent

    def revoke_local_right_UI(self, browser):
        self._queue_old_withdrawal()
        _, admin_page = self.login(browser, self.admin, self.org)
        self._attempt_retarget(admin_page)
        self._configure_new(admin_page)
        self._foreign_refusal(browser)
        self._finish_old(admin_page)

        # The old grant, mapping and execution proof are retained. The next
        # request uses a distinct local account and the new exact destination.
        old_remove = self.old_remove
        self.scim_account = self.new_account
        self.connector = self.new_connector
        self.peer = self.new_peer
        self.new_destination_phase = True
        intent = self._request_new()
        super().votes(self.reviewer_pages, intent)
        self.assertEqual(
            (self.new_peer.auth_counts(), self.new_peer.requests()),
            self.new_network_after_setup,
        )
        super().after_approval(browser, self.reviewer_pages, intent)

        def exact_new_destination():
            self.add_change.refresh_from_db()
            self.assertEqual(self.add_change.binding.connector_id, self.new_connector.pk)
            self.assertEqual(self.add_change.group.connector_id, self.new_connector.pk)

        self.db(exact_new_destination)
        self.assertEqual(self.new_peer.members(), frozenset({"user-1"}))
        self.assertEqual(self.old_peer.members(), frozenset())
        super().revoke_local_right_UI(browser)

        def historical():
            old_remove.refresh_from_db()
            self.assertEqual(old_remove.status, "succeeded")
            self.assertEqual(old_remove.binding.connector_id, self.old_connector.pk)
            self.assertEqual(old_remove.proofs.get().organization_id, self.org.pk)
            self.assertTrue(verify_chain(self.org))

        self.db(historical)
        self.assertEqual(self.old_peer.members(), frozenset())
        self.assertEqual(self.new_peer.members(), frozenset())
        self.assertEqual(self.old_peer.effects(), 2)
        self.assertEqual(self.new_peer.effects(), 2)
        self.assertEqual(
            (self.old_peer.auth_counts(), self.old_peer.requests()),
            self.old_network_after_withdrawal,
        )
        self.assertEqual(self.new_peer.auth_counts()["foreign"], 0)
        self.assertEqual(self.new_peer.auth_counts()["unknown"], 0)
        self.assertEqual(self.new_peer.auth_counts()["missing"], 0)
        self.assertEqual(self.old_peer.auth_counts()["foreign"], 0)
        self.assertEqual(self.old_peer.auth_counts()["unknown"], 0)
        self.assertEqual(self.old_peer.auth_counts()["missing"], 0)
        FACTS["synthetic_SCIM_cutover_confirmed"] = True
        FACTS["observed_UI_phases"].append("SCIM_cutover_old_A_then_new_B_confirmed")
