"""Browser joiner and leaver against an absent user on a disposable SCIM peer."""

from django.urls import reverse

from platform_core.audit import verify_chain
from platform_modules.connectors.creation import (
    process_creations,
    verify_dispatch,
    verify_proof,
    verify_request,
)
from platform_modules.connectors.creation_models import (
    ScimCreationDispatch,
    ScimCreationJob,
    ScimCreationProof,
    ScimCreationRequest,
)
from platform_modules.connectors.models import AccountBinding, ExternalChange
from platform_modules.connectors.outbound import process_changes
from platform_modules.identity.models import Grant
from qualification.p1g_headless.browser_case import FACTS
from qualification.p1g_headless.scim_browser_case import P1GBrowserSCIM
from tests.fixtures.scim_joiner_peer import SyntheticScimJoinerPeer


class P1GBrowserScimJoiner(P1GBrowserSCIM):
    """Prove UI authority, one remote create, staged activation and offboarding."""

    peer_type = SyntheticScimJoinerPeer
    prebind_account = False

    def assert_post_requests(self, expected):
        self.assertEqual(self.peer.post_attempt_count(), len(expected))
        self.assertEqual(tuple(row for row in self.peer.requests() if row[0] == "POST"), expected)

    def setUp(self):
        super().setUp()
        self.assertIsNone(self.peer.created_user())
        self.assertEqual(self.peer.post_count(), 0)
        self.assert_post_requests(())
        FACTS["synthetic_SCIM_joiner_leaver_confirmed"] = False

    def after_approval(self, browser, pages, intent):
        self.phase("SCIM_joiner_preview_and_confirm_UI")

        def preflight():
            intent.refresh_from_db()
            self.assertEqual(intent.status, "approved")
            grant = Grant.objects.get(pk=intent.provisioned_grant_id)
            self.assertEqual(grant.status, "active")
            self.assertFalse(AccountBinding.objects.filter(account=self.scim_account).exists())
            self.assertFalse(ScimCreationRequest.objects.filter(account=self.scim_account).exists())
            return grant

        self.joiner_grant = self.db(preflight)
        self.assertIsNone(self.peer.created_user())
        self.assertEqual(self.peer.post_count(), 0)
        self.assert_post_requests(())
        refused = pages[0].goto(self.origin + reverse("scim-creation-new"))
        self.assertEqual(refused.status, 403)
        self.assertEqual(self.peer.post_count(), 0)
        self.assert_post_requests(())

        _, admin_page = self.login(browser, self.admin, self.org)
        self.joiner_admin_page = admin_page
        self.goto(admin_page, "scim-creation-new")
        form = admin_page.locator("form.erp-form")
        form.locator('[name="intent"]').select_option(str(intent.pk))
        form.locator('[name="connector"]').select_option(str(self.connector.pk))
        form.locator('[name="activate_after_grant"]').check()
        with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Vérifier la destination et prévisualiser").click()
        self.visible(admin_page, "Confirmer la demande autorisée")
        self.assertEqual(self.peer.post_count(), 0)
        self.assert_post_requests(())
        self.assertIsNone(self.peer.created_user())
        self.assertFalse(self.db(lambda: ScimCreationJob.objects.exists()))

        # A browser-controlled hidden field cannot substitute a different scope.
        form = admin_page.locator("form.erp-form")
        form.locator('[name="preview_signature"]').evaluate(
            "(field) => { field.value = '0'.repeat(64); }"
        )
        form.locator('[name="acknowledge"]').check()
        with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Confirmer la demande autorisée").click()
        self.visible(admin_page, "Le périmètre a changé")
        self.assertFalse(self.db(lambda: ScimCreationJob.objects.exists()))
        self.assertEqual(self.peer.post_count(), 0)
        self.assert_post_requests(())

        form = admin_page.locator("form.erp-form")
        with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Vérifier la destination et prévisualiser").click()
        form = admin_page.locator("form.erp-form")
        form.locator('[name="acknowledge"]').check()
        with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Confirmer la demande autorisée").click()

        def queued():
            job = ScimCreationJob.objects.get(account=self.scim_account)
            self.assertEqual(job.status, "queued")
            self.assertTrue(verify_request(job.request))
            self.assertEqual(job.request.intent_id, intent.pk)
            self.assertEqual(job.request.connector_id, self.connector.pk)
            self.assertTrue(job.request.activate_after_grant)
            self.joiner_external_id = job.request.external_id
            self.assertFalse(ScimCreationDispatch.objects.filter(job=job).exists())
            self.assertFalse(ScimCreationProof.objects.exists())
            self.assertFalse(AccountBinding.objects.filter(account=self.scim_account).exists())
            return job

        self.joiner_job = self.db(queued)
        self.assertEqual(self.peer.post_count(), 0)
        self.assert_post_requests(())
        self.assertIsNone(self.peer.created_user())
        self.goto(admin_page, "scim-creation-detail", self.joiner_job.pk)
        self.visible(admin_page, "Aucun POST de création réservé")
        FACTS["observed_UI_phases"].append("SCIM_joiner_UI_preview_scope_refusal_confirm")

        self.phase("SCIM_inactive_creation_worker_and_readback")
        self.assertEqual(self.db(lambda: process_creations(self.org)), 1)

        def created():
            self.joiner_job.refresh_from_db()
            self.assertEqual(self.joiner_job.status, "created")
            dispatch = ScimCreationDispatch.objects.get(job=self.joiner_job)
            proof = ScimCreationProof.objects.get(dispatch=dispatch)
            self.assertTrue(verify_dispatch(dispatch))
            self.assertTrue(verify_proof(proof))
            self.assertEqual(proof.binding.account_id, self.scim_account.pk)
            self.assertEqual(proof.binding.connector_id, self.connector.pk)
            self.assertEqual(proof.remote_id, self.joiner_job.binding.remote_id)
            add = ExternalChange.objects.get(grant=self.joiner_grant, kind="add_membership")
            activation = ExternalChange.objects.get(
                grant=self.joiner_grant, kind="activate_account"
            )
            self.assertEqual((add.status, activation.status), ("queued", "queued"))
            self.assertEqual(activation.creation_proof_id, proof.pk)
            self.assertTrue(verify_chain(self.org))
            return add, activation, proof

        self.add_change, self.activation_change, self.creation_proof = self.db(created)
        remote = self.peer.created_user()
        self.assertIsNotNone(remote)
        self.assertEqual(remote["id"], "created-1")
        self.assertEqual(remote["userName"], self.scim_account.username)
        self.assertEqual(remote["externalId"], self.joiner_external_id)
        self.assertIs(remote["active"], False)
        self.assertEqual(self.peer.post_count(), 1)
        self.assertEqual(self.peer.members(), frozenset())
        self.assert_post_requests((("POST", "/scim/v2/Users", 201),))
        self.goto(admin_page, "scim-creation-detail", self.joiner_job.pk)
        self.visible(admin_page, "Compte désactivé relu")
        response = admin_page.goto(
            self.origin + reverse("scim-creation-export", args=[self.joiner_job.pk])
        )
        self.assertEqual(response.status, 200)
        exported = response.json()
        self.assertTrue(exported["request"]["verified"])
        self.assertTrue(exported["dispatch"]["verified"])
        self.assertTrue(exported["inactive_read"]["verified"])
        self.assertTrue(exported["historical_proof_is_not_current_account_state"])
        self.assertNotIn(self.peer.token, response.text())
        FACTS["observed_UI_phases"].append("SCIM_one_POST_inactive_verified_export_UI")

        self.phase("SCIM_group_then_activation_separate_confirmed")
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)

        def group_confirmed():
            self.add_change.refresh_from_db()
            self.activation_change.refresh_from_db()
            self.assertEqual(self.add_change.status, "succeeded")
            self.assertTrue(self.add_change.proofs.order_by("-attempt").first().confirmed)
            self.assertEqual(self.activation_change.status, "queued")

        self.db(group_confirmed)
        self.assertEqual(self.peer.members(), frozenset({"created-1"}))
        self.assertIs(self.peer.user_active(), False)
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)

        def activated():
            self.activation_change.refresh_from_db()
            self.assertEqual(self.activation_change.status, "succeeded")
            self.assertTrue(self.activation_change.proofs.order_by("-attempt").first().confirmed)
            self.assertTrue(verify_chain(self.org))

        self.db(activated)
        self.assertIs(self.peer.user_active(), True)
        self.assertEqual(self.peer.members(), frozenset({"created-1"}))
        self.assertEqual(self.peer.post_count(), 1)
        self.assert_post_requests((("POST", "/scim/v2/Users", 201),))
        self.observe_after_execution(intent, pages[0])
        self.joiner_intent = intent
        FACTS["observed_UI_phases"].append("SCIM_group_confirmed_before_activation")

    def revoke_local_right_UI(self, browser):
        self.phase("SCIM_joiner_departure_UI_and_remote_withdrawal")
        page = self.joiner_admin_page
        self.goto(page, "record-detail", "identity", self.person.pk)
        form = page.locator(
            'form[action="' + reverse("identity-depart", args=[self.person.pk]) + '"]'
        )
        form.locator('[name="reason"]').fill("Synthetic joiner departure")
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Enregistrer le départ et révoquer").click()

        def departed():
            self.person.refresh_from_db()
            self.scim_account.refresh_from_db()
            self.joiner_grant.refresh_from_db()
            self.joiner_intent.refresh_from_db()
            self.assertEqual(self.person.status, "departed")
            self.assertFalse(self.scim_account.active)
            self.assertEqual(self.joiner_grant.status, "revoked")
            self.assertEqual(self.joiner_intent.status, "revoked")
            disable = ExternalChange.objects.get(account=self.scim_account, kind="disable_account")
            remove = ExternalChange.objects.get(grant=self.joiner_grant, kind="remove_membership")
            self.assertEqual(disable.binding_id, self.creation_proof.binding_id)
            self.assertEqual(remove.binding_id, self.creation_proof.binding_id)
            self.assertEqual(disable.connector_revision, self.connector.revision)
            self.assertEqual(remove.connector_revision, self.connector.revision)
            self.assertEqual((disable.status, remove.status), ("queued", "queued"))
            return disable, remove

        disable, remove = self.db(departed)
        self.assertIs(self.peer.user_active(), True)
        self.assertEqual(self.peer.members(), frozenset({"created-1"}))
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=10)), 2)

        def confirmed():
            disable.refresh_from_db()
            remove.refresh_from_db()
            self.assertEqual((disable.status, remove.status), ("succeeded", "succeeded"))
            self.assertTrue(disable.proofs.order_by("-attempt").first().confirmed)
            self.assertTrue(remove.proofs.order_by("-attempt").first().confirmed)
            self.assertTrue(verify_proof(self.creation_proof))
            self.assertTrue(verify_chain(self.org))

        self.db(confirmed)
        self.assertIs(self.peer.user_active(), False)
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.peer.post_count(), 1)
        self.assert_post_requests((("POST", "/scim/v2/Users", 201),))
        self.goto(page, "scim-creation-detail", self.joiner_job.pk)
        self.visible(page, "Cette preuve historique ne décrit pas son état actuel")
        FACTS["single_intent_end_to_end"] = True
        FACTS["synthetic_SCIM_joiner_leaver_confirmed"] = True
        FACTS["observed_UI_phases"].append("SCIM_departure_disable_and_remove_confirmed")
