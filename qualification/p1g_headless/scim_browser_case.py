"""One browser-driven IAM/SCIM grant and withdrawal against a disposable TLS peer."""

from datetime import timedelta

from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone

from platform_core.access_contract import build_access_contract
from platform_core.audit import verify_chain
from platform_core.models import ModuleActivation
from platform_core.tenancy import organization_context
from platform_modules.access.evidence import verify_evaluation
from platform_modules.access.models import AccessEvent, AccessIntent
from platform_modules.access.provenance import verify_provenance_receipt
from platform_modules.approvals.models import ApprovalDecision
from platform_modules.connectors.models import (
    AccountBinding,
    ExternalChange,
    GroupBinding,
    ProvisioningConnector,
)
from platform_modules.connectors.outbound import process_changes
from platform_modules.connectors.services import create_source
from platform_modules.governance.models import ApprovalPolicyRevision
from platform_modules.governance.policy import approval_requirements
from platform_modules.identity.models import ExternalAccount, Grant, Resource
from platform_modules.recertification.models import Review
from qualification.p1g_headless.browser_case import FACTS, P1GBrowser
from tests.fixtures.scim_browser_peer import SyntheticScimPeer


class P1GBrowserSCIM(P1GBrowser):
    """The real product UI creates the intent, votes and withdrawal.

    The real outbound worker uses the unchanged SCIM adapter. The peer is a
    synthetic local HTTPS target; its state is never a production assertion.
    """

    peer_type = SyntheticScimPeer
    prebind_account = True
    group_bindings = (("reader", "group-1"),)

    def setUp(self):
        super().setUp()
        self.peer = self.peer_type().__enter__()
        self.addCleanup(self.peer.close)
        network = override_settings(
            CONNECTOR_ALLOWED_HOSTS={f"127.0.0.1:{self.peer.port}"},
            CONNECTOR_ALLOWED_NETWORKS=("127.0.0.1/32",),
            CONNECTOR_CA_BUNDLE=self.peer.ca_file,
        )
        network.enable()
        self.addCleanup(network.disable)
        with organization_context(self.org):
            for key in ("connectors", "governance", "recertification", "intelligence"):
                ModuleActivation.objects.get_or_create(
                    organization=self.org,
                    module_key=key,
                    defaults={"version": "test", "enabled": True},
                )
            self.scim_account = ExternalAccount.objects.create(
                organization=self.org,
                identity=self.person,
                username="synthetic-user-1",
                system="Disposable SCIM peer",
                kind="standard",
            )
            self.scim_resource = Resource.objects.create(
                organization=self.org,
                name="Disposable SCIM application",
                kind="application",
                environment="test",
            )
        policy = self._post(
            self.admin_browser,
            reverse("governance-create", args=["policy"]),
            {
                "min_reviewers": "2",
                "critical_reviewers": "2",
                "require_external_contract": "on",
                "supplier_sponsor_required": "on",
            },
        )
        self.assertEqual(policy.status_code, 302)
        self.assertEqual(ApprovalPolicyRevision.objects.get(organization=self.org).min_reviewers, 2)
        configured = self._post(
            self.admin_browser,
            reverse("connector-create"),
            {
                "name": "Disposable browser SCIM",
                "base_url": self.peer.url,
                "token": self.peer.token,
            },
        )
        self.assertEqual(configured.status_code, 302)
        self.assertNotIn(self.peer.token.encode(), configured.content)
        self.connector = ProvisioningConnector.objects.get(organization=self.org)
        self.assertEqual(self.connector.base_url, self.peer.url)
        self.assertFalse(self.connector.enabled)
        tested = self._post(
            self.admin_browser, reverse("connector-test", args=[self.connector.pk]), {}
        )
        self.assertEqual(tested.status_code, 302)
        self.connector.refresh_from_db()
        self.assertEqual(self.connector.verified_revision, self.connector.revision)
        enabled = self._post(
            self.admin_browser, reverse("connector-enable", args=[self.connector.pk]), {}
        )
        self.assertEqual(enabled.status_code, 302)
        self.connector.refresh_from_db()
        self.assertTrue(self.connector.enabled)
        bindings = [
            (
                "group-bind",
                {
                    "resource": str(self.scim_resource.pk),
                    "entitlement": entitlement,
                    "remote_identifier": remote_id,
                },
            )
            for entitlement, remote_id in self.group_bindings
        ]
        if self.prebind_account:
            bindings.insert(
                0,
                (
                    "account-bind",
                    {"account": str(self.scim_account.pk), "remote_identifier": "user-1"},
                ),
            )
        for route, fields in bindings:
            response = self._post(
                self.admin_browser,
                reverse(route),
                {"connector": str(self.connector.pk), **fields},
            )
            self.assertEqual(response.status_code, 302)
            self.assertNotIn(self.peer.token.encode(), response.content)
        self.assertEqual(
            AccountBinding.objects.filter(connector=self.connector).count(),
            1 if self.prebind_account else 0,
        )
        self.assertEqual(
            GroupBinding.objects.filter(connector=self.connector).count(), len(self.group_bindings)
        )
        page = self._get(self.admin_browser, reverse("provisioning-home"))
        self.assertNotIn(self.peer.token.encode(), page.content)
        self._switch(self.admin_browser, self.other)
        try:
            self.assertEqual(
                self._get(self.admin_browser, reverse("provisioning-home")).status_code,
                403,
            )
            self.assertFalse(
                ProvisioningConnector.unscoped.filter(organization=self.other).exists()
            )
        finally:
            self._switch(self.admin_browser, self.org)
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.peer.effects(), 0)
        if type(self) is P1GBrowserSCIM:
            FACTS["synthetic_SCIM_add_remove_confirmed"] = False

    def request(self, page):
        self.phase("SCIM_Identity360_request_UI")
        self.goto(page, "identity360-detail", self.person.pk)
        page.get_by_role("link", name="Demander un accès", exact=True).click()
        form = page.locator("#record-form")
        for name, value in (
            ("identity", self.person.pk),
            ("account", self.scim_account.pk),
            ("resource", self.scim_resource.pk),
        ):
            form.locator(f'[name="{name}"]').select_option(str(value))
        form.locator('[name="method"]').fill("SCIM")
        form.locator('[name="privilege"]').fill("reader")
        form.locator('[name="fulfillment"]').select_option("iam_group")
        form.locator('[name="reason"]').fill("Disposable browser SCIM membership")
        form.locator('[name="reference"]').fill("P1G-SCIM-SYNTHETIC")
        now = timezone.localtime()
        form.locator('[name="starts_at"]').fill(
            (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M")
        )
        form.locator('[name="ends_at"]').fill(
            (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M")
        )
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            page.get_by_role("button", name="Enregistrer", exact=True).click()

        def verify():
            intent = AccessIntent.objects.get(organization=self.org, requested_by=self.operator)
            self.assertEqual(intent.fulfillment, "iam_group")
            self.assertEqual(intent.status, "pending")
            self.assertEqual(approval_requirements(intent)["minimum"], 2)
            self.assertFalse(Grant.objects.filter(account=self.scim_account).exists())
            self.assertFalse(ExternalChange.objects.filter(account=self.scim_account).exists())
            return intent

        intent = self.db(verify)
        self.assertEqual(self.peer.effects(), 0)
        FACTS["observed_UI_phases"].append("SCIM_Identity360_intent_created")
        return intent

    def votes(self, pages, intent):
        self.phase("SCIM_two_distinct_IAM_UI_votes")
        for index, page in enumerate(pages):
            self.goto(page, "approvals-home")
            form = page.locator('form[action="' + reverse("intent-decide", args=[intent.pk]) + '"]')
            form.locator('[name="comment"]').fill("Independent synthetic SCIM scope review")
            with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                form.locator('button[name="decision"][value="approve"]').click()

            def verify():
                intent.refresh_from_db()
                self.assertEqual(intent.status, "pending" if index == 0 else "approved")
                self.assertEqual(approval_requirements(intent)["approved"], index + 1)
                self.assertEqual(
                    ApprovalDecision.objects.filter(intent=intent, approved=True).count(),
                    index + 1,
                )
                self.assertEqual(
                    Grant.objects.filter(account=self.scim_account).count(),
                    0 if index == 0 else 1,
                )
                if index == 0:
                    self.assertFalse(
                        ExternalChange.objects.filter(account=self.scim_account).exists()
                    )

            self.db(verify)
            self.assertEqual(self.peer.effects(), 0)
            self.assertEqual(self.peer.members(), frozenset())
        FACTS["observed_UI_phases"].append("SCIM_two_IAM_votes_no_early_provider_effect")

    def after_approval(self, browser, pages, intent):
        self.phase("SCIM_real_worker_add_and_readback")

        def pending():
            intent.refresh_from_db()
            grant = Grant.objects.get(pk=intent.provisioned_grant_id)
            change = ExternalChange.objects.get(grant=grant, kind="add_membership")
            self.assertEqual(change.status, "queued")
            self.assertEqual(change.binding.connector_id, self.connector.pk)
            self.assertEqual(change.group.connector_id, self.connector.pk)
            self.assertEqual(change.connector_revision, self.connector.revision)
            return grant, change

        self.scim_grant, self.add_change = self.db(pending)
        self.assertEqual(self.db(lambda: process_changes(self.org)), 1)

        def confirmed():
            self.add_change.refresh_from_db()
            self.assertEqual(self.add_change.status, "succeeded")
            self.assertTrue(self.add_change.proofs.get().confirmed)
            contract = build_access_contract(intent.pk, actor=self.operator, organization=self.org)
            self.assertEqual(contract["provisioned_right"]["items"][0]["effect"], "add_membership")
            self.assertTrue(verify_chain(self.org))

        self.db(confirmed)
        self.assertEqual(self.peer.members(), frozenset({"user-1"}))
        self.assertEqual(self.peer.effects(), 1)
        self.assertEqual(
            self.peer.requests()[-3:],
            (
                ("GET", "/scim/v2/Groups/group-1?attributes=id,members", 200),
                ("PATCH", "/scim/v2/Groups/group-1", 204),
                ("GET", "/scim/v2/Groups/group-1?attributes=id,members", 200),
            ),
        )
        self.goto(pages[0], "access-contract-detail", intent.pk)
        self.visible(pages[0], "add_membership")
        self.observe_after_execution(intent, pages[0])
        self.goto(pages[0], "audit-log")
        self.visible(pages[0], "approvals.intent.decided.v1")
        FACTS["observed_UI_phases"].append("SCIM_worker_add_GET_PATCH_GET_confirmed")
        self.scim_intent = intent

    def observe_after_execution(self, intent, page):
        """Separate authenticated collector report; receipt proves acceptance only."""

        def ingest():
            source, token = create_source(
                "Disposable independent SCIM observer", actor=self.admin, organization=self.org
            )
            response = Client().post(
                reverse("api-events"),
                {
                    "external_id": "p1g-scim-synthetic-observation-1",
                    "identity": str(intent.identity_id),
                    "account": str(intent.account_id),
                    "resource": str(intent.resource_id),
                    "method": "SCIM",
                    "privilege": "reader",
                    "action": "synthetic.group_membership_reported",
                    "domain": "directory",
                    "result": "success",
                    "occurred_at": timezone.now().isoformat(),
                },
                content_type="application/json",
                secure=True,
                HTTP_HOST="pam.example.test",
                HTTP_AUTHORIZATION=f"Bearer {token}",
            )
            self.assertEqual(response.status_code, 201)
            self.assertNotIn(token.encode(), response.content)
            event = AccessEvent.objects.get(pk=response.json()["event_id"])
            self.assertEqual(event.collector_source_id, source.pk)
            self.assertEqual(event.provenance_channel, "collector")
            self.assertEqual(event.organization_id, self.org.pk)
            self.assertTrue(verify_provenance_receipt(event.provenance_receipt))
            evaluation = event.evaluations.get()
            self.assertEqual(evaluation.intent_id, intent.pk)
            self.assertTrue(verify_evaluation(evaluation))
            return event.pk

        event_id = self.db(ingest)
        self.goto(page, "observe-detail", event_id)
        self.visible(page, "vérifiée : oui")
        FACTS["synthetic_SCIM_observation_receipt_verified"] = True
        FACTS["observed_UI_phases"].append("separate_collector_V8_acceptance_receipt_UI")

    def revoke_local_right_UI(self, browser):
        self.phase("SCIM_same_grant_review_UI_and_remote_withdrawal")
        grant, intent = self.scim_grant, self.scim_intent
        _, page = self.login(browser, self.reviewers[0][0], self.org)
        self.goto(page, "recertification-home")
        form = page.locator('form:has(input[name="due_at"])')
        form.locator('[name="name"]').fill("Synthetic SCIM exact grant review")
        form.locator('[name="due_at"]').fill(
            (timezone.localtime() + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M")
        )
        form.locator('[name="owner"]').select_option(str(self.reviewers[0][0].pk))
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Créer la campagne", exact=True).click()
        review = self.db(
            lambda: Review.objects.get(
                grant=grant, campaign__name="Synthetic SCIM exact grant review"
            )
        )
        decision = page.locator('form[action="' + reverse("grant-review", args=[review.pk]) + '"]')
        decision.locator('[name="comment"]').fill(
            "Synthetic withdrawal of the exact approved grant"
        )
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            decision.get_by_role("button", name="Retirer le droit", exact=True).click()

        def revoked():
            grant.refresh_from_db()
            review.refresh_from_db()
            self.assertEqual(grant.status, "revoked")
            self.assertEqual(review.decision, "revoke")
            remove = ExternalChange.objects.get(grant=grant, kind="remove_membership")
            self.assertEqual(remove.status, "queued")
            self.assertEqual(remove.binding_id, self.add_change.binding_id)
            self.assertEqual(remove.group_id, self.add_change.group_id)
            self.assertEqual(remove.connector_revision, self.add_change.connector_revision)
            self.assertEqual(
                Grant.objects.filter(account=self.scim_account, status="active").count(), 0
            )
            return remove

        self.remove_change = self.db(revoked)
        self.assertEqual(self.peer.members(), frozenset({"user-1"}))
        self.peer.ignore_patch(True)
        try:
            self.assertEqual(self.db(lambda: process_changes(self.org)), 1)
            self.db(lambda: self.remove_change.refresh_from_db())
            self.assertEqual(self.remove_change.status, "retry")
            self.assertFalse(self.db(lambda: self.remove_change.proofs.get().confirmed))
            self.assertEqual(self.peer.members(), frozenset({"user-1"}))
        finally:
            self.peer.ignore_patch(False)
        _, admin_page = self.login(browser, self.admin, self.org)
        self.goto(admin_page, "external-change", self.remove_change.pk)
        retry = admin_page.locator(
            'form[action="' + reverse("external-change-retry", args=[self.remove_change.pk]) + '"]'
        )
        with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            retry.locator("button").click()
        self.assertEqual(self.db(lambda: process_changes(self.org)), 1)

        def confirmed():
            self.remove_change.refresh_from_db()
            self.assertEqual(self.remove_change.status, "succeeded")
            self.assertTrue(self.remove_change.proofs.order_by("-attempt").first().confirmed)
            contract = build_access_contract(intent.pk, actor=self.operator, organization=self.org)
            self.assertEqual(
                {row["effect"] for row in contract["provisioned_right"]["items"]},
                {"add_membership", "remove_membership"},
            )
            self.assertTrue(verify_chain(self.org))

        self.db(confirmed)
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.peer.effects(), 2)
        self.assertEqual(
            self.peer.requests()[-3:],
            (
                ("GET", "/scim/v2/Groups/group-1?attributes=id,members", 200),
                ("PATCH", "/scim/v2/Groups/group-1", 204),
                ("GET", "/scim/v2/Groups/group-1?attributes=id,members", 200),
            ),
        )
        self.goto(page, "access-contract-detail", intent.pk)
        self.visible(page, "remove_membership")
        FACTS["single_intent_end_to_end"] = True
        FACTS["synthetic_SCIM_add_remove_confirmed"] = True
        FACTS["observed_UI_phases"].append("SCIM_withdrawal_confirmed")
