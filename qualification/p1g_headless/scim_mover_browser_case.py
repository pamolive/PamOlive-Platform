"""Browser mobility: a confirmed old SCIM role is removed before a new one."""

from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from platform_core.access_contract import build_access_contract
from platform_core.audit import verify_chain
from platform_core.models import AuditEvent
from platform_modules.approvals.models import ApprovalDecision
from platform_modules.connectors.models import ExecutionEvidence, ExternalChange, GroupBinding
from platform_modules.connectors.mover_handover import membership_scope
from platform_modules.connectors.outbound import process_changes
from platform_modules.governance.policy import approval_requirements
from platform_modules.identity.models import Grant
from platform_modules.identity.mover_models import (
    MoveAccess,
    MoveDecision,
    MoveGrant,
    MoveProposal,
    RoleRevision,
)
from platform_modules.recertification.models import Review
from qualification.p1g_headless.browser_case import FACTS
from qualification.p1g_headless.scim_browser_case import P1GBrowserSCIM
from tests.fixtures.scim_mover_peer import (
    NEW_GROUP_ID,
    OLD_GROUP_ID,
    SyntheticScimMoverPeer,
)


class P1GBrowserScimMover(P1GBrowserSCIM):
    """Prove the withdrawal gate across distinct remotely observed groups."""

    peer_type = SyntheticScimMoverPeer
    group_bindings = (("reader-old", OLD_GROUP_ID), ("reader-new", NEW_GROUP_ID))

    def setUp(self):
        super().setUp()
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self.assertEqual(self.peer.post_attempt_count(), 0)
        for key, entitlement in (("role-old", "reader-old"), ("role-new", "reader-new")):
            response = self._post(
                self.admin_browser,
                reverse("mover-role-new"),
                {
                    "key": key,
                    "name": "Synthetic " + key,
                    "revision": "0",
                    "enabled": "on",
                    "entries-TOTAL_FORMS": "1",
                    "entries-INITIAL_FORMS": "0",
                    "entries-0-resource": str(self.scim_resource.pk),
                    "entries-0-method": "SCIM",
                    "entries-0-privilege": entitlement,
                    "entries-0-days": "30",
                },
            )
            self.assertEqual(response.status_code, 302)
        self.old_role, self.new_role = self.db(
            lambda: (
                RoleRevision.objects.get(key="role-old"),
                RoleRevision.objects.get(key="role-new"),
            )
        )
        self.assertEqual(GroupBinding.objects.filter(connector=self.connector).count(), 2)
        FACTS["synthetic_SCIM_mover_confirmed"] = False

    def _propose(self, page, role, department, reference, expected_count):
        self.phase("SCIM_mover_proposal_UI")
        response = page.goto(
            self.origin
            + reverse("mover-prepare", args=[self.person.pk])
            + f"?choose=1&roles={role.pk}",
            timeout=15000,
        )
        self.assertEqual(response.status, 200)
        self.assertTrue(page.evaluate("window.isSecureContext"))
        form = page.locator("form.erp-form")
        form.locator('[name="department"]').fill(department)
        form.locator('[name="reference"]').fill(reference)
        form.locator('[name="reason"]').fill("Synthetic approved change of role")
        form.locator(f'[name="account_{role.pk.hex}_0"]').select_option(str(self.scim_account.pk))
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.locator('button[name="command"][value="submit"]').click()

        def verify():
            proposals = MoveProposal.objects.filter(identity=self.person).order_by(
                "audit__sequence"
            )
            self.assertEqual(proposals.count(), expected_count)
            proposal = proposals.last()
            self.assertEqual(proposal.body["department"], department)
            self.assertEqual(proposal.body["reference"], reference)
            self.assertFalse(MoveDecision.objects.filter(proposal=proposal).exists())
            return proposal

        proposal = self.db(verify)
        self.assertEqual(
            page.locator(
                'form[action="' + reverse("mover-decision", args=[proposal.pk]) + '"]'
            ).count(),
            0,
        )
        self.assertEqual(self.peer.post_attempt_count(), 0)
        return proposal

    def _approve_move(self, page, proposal, expected_requests):
        self.goto(page, "mover-detail", proposal.pk)
        form = page.locator('form[action="' + reverse("mover-decision", args=[proposal.pk]) + '"]')
        form.locator('[name="comment"]').fill("Independent synthetic mobility review")
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.locator('button[name="decision"][value="approve"]').click()
        self.visible(page, "Changement appliqué")

        def verify():
            decision = MoveDecision.objects.get(proposal=proposal)
            self.assertTrue(decision.applied)
            self.assertEqual(
                MoveAccess.objects.filter(decision=decision).count(), expected_requests
            )
            self.assertTrue(verify_chain(self.org))
            return decision

        return self.db(verify)

    def request(self, page):
        return self._propose(page, self.old_role, "Synthetic old team", "MOVE-OLD", 1)

    def votes(self, pages, proposal):
        self.phase("SCIM_mover_initial_role_and_IAM_votes")
        decision = self._approve_move(pages[0], proposal, 1)
        self.old_intent = self.db(lambda: MoveAccess.objects.get(decision=decision).intent)
        self.assertEqual(self.old_intent.status, "pending")
        super().votes(pages, self.old_intent)

        def granted():
            self.old_intent.refresh_from_db()
            grant = Grant.objects.get(pk=self.old_intent.provisioned_grant_id)
            self.assertEqual(grant.status, "active")
            self.assertEqual(
                MoveGrant.objects.get(grant=grant).access.intent_id, self.old_intent.pk
            )
            change = ExternalChange.objects.get(grant=grant, kind="add_membership")
            self.assertEqual(change.group.remote_id, OLD_GROUP_ID)
            self.assertEqual(change.status, "queued")
            return grant, change

        self.old_grant, self.old_add = self.db(granted)
        self.assertEqual(self.peer.effect_events(), ())
        FACTS["observed_UI_phases"].append("SCIM_old_MoveGrant_two_votes_no_provider_effect")

    def _executed(self, change, member, group):
        proof = change.proofs.order_by("-attempt").first()
        self.assertIsNotNone(proof)
        self.assertTrue(proof.confirmed)
        self.assertEqual(proof.code, "read_after_write_confirmed")
        self.assertIs(proof.observed["member"], member)
        self.assertEqual(proof.observed["remote_group_id"], group)
        event = AuditEvent.objects.get(
            organization=self.org,
            action="connectors.external_change.executed.v1",
            object_type=ExecutionEvidence._meta.label_lower,
            object_id=str(proof.pk),
        )
        self.assertEqual(event.metadata.get("mover_membership"), membership_scope(change))
        return event

    def _refuse_early_vote(self, page):
        self.goto(page, "approvals-home")
        form = page.locator(
            'form[action="' + reverse("intent-decide", args=[self.new_intent.pk]) + '"]'
        )
        form.locator('[name="comment"]').fill("Must await old SCIM withdrawal")
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.locator('button[name="decision"][value="approve"]').click()
        self.visible(page, "ancien retrait SCIM reste à confirmer")

        def refused():
            self.new_intent.refresh_from_db()
            self.assertEqual(self.new_intent.status, "pending")
            self.assertFalse(ApprovalDecision.objects.filter(intent=self.new_intent).exists())
            self.assertFalse(
                Grant.objects.filter(account=self.scim_account, status="active").exists()
            )
            self.assertFalse(MoveGrant.objects.filter(access__intent=self.new_intent).exists())
            self.assertEqual(
                ExternalChange.objects.filter(
                    account=self.scim_account, kind="add_membership"
                ).count(),
                1,
            )

        self.db(refused)
        self.assertEqual(self.peer.effect_events(), ((1, "add", OLD_GROUP_ID),))
        self.assertEqual(self.peer.post_attempt_count(), 0)

    def after_approval(self, browser, pages, proposal):
        self.phase("SCIM_mover_old_group_confirmed")
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)

        def old_confirmed():
            self.old_add.refresh_from_db()
            self.assertEqual(self.old_add.status, "succeeded")
            event = self._executed(self.old_add, True, OLD_GROUP_ID)
            self.assertTrue(verify_chain(self.org))
            return event.sequence

        old_add_sequence = self.db(old_confirmed)
        self.assertEqual(self.peer.members(OLD_GROUP_ID), {"user-1"})
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self.assertEqual(self.peer.effect_events(), ((1, "add", OLD_GROUP_ID),))

        self.new_proposal = self._propose(
            pages[0], self.new_role, "Synthetic new team", "MOVE-NEW", 2
        )
        decision = self._approve_move(pages[1], self.new_proposal, 1)

        def pending_withdrawal():
            self.old_intent.refresh_from_db()
            self.old_grant.refresh_from_db()
            self.assertEqual(
                (self.old_intent.status, self.old_grant.status), ("revoked", "revoked")
            )
            new_intent = MoveAccess.objects.get(decision=decision).intent
            self.assertEqual(new_intent.status, "pending")
            self.assertEqual(approval_requirements(new_intent)["minimum"], 2)
            self.assertFalse(ApprovalDecision.objects.filter(intent=new_intent).exists())
            self.assertFalse(MoveGrant.objects.filter(access__intent=new_intent).exists())
            remove = ExternalChange.objects.get(grant=self.old_grant, kind="remove_membership")
            self.assertEqual(remove.group.remote_id, OLD_GROUP_ID)
            self.assertEqual(remove.binding_id, self.old_add.binding_id)
            self.assertEqual(remove.connector_revision, self.old_add.connector_revision)
            self.assertEqual(remove.status, "queued")
            return new_intent, remove

        self.new_intent, self.old_remove = self.db(pending_withdrawal)
        self.assertEqual(self.peer.members(OLD_GROUP_ID), {"user-1"})
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())

        self.phase("SCIM_mover_early_new_vote_refused")
        self._refuse_early_vote(pages[2])

        self.phase("SCIM_mover_old_withdrawal_readback")
        self.peer.ignore_patch(True)
        try:
            self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)
        finally:
            self.peer.ignore_patch(False)

        def unconfirmed():
            self.old_remove.refresh_from_db()
            self.assertEqual(self.old_remove.status, "retry")
            self.assertFalse(self.old_remove.proofs.order_by("-attempt").first().confirmed)
            self.assertTrue(verify_chain(self.org))

        self.db(unconfirmed)
        self.assertEqual(self.peer.members(OLD_GROUP_ID), {"user-1"})
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self._refuse_early_vote(pages[1])
        _, admin_page = self.login(browser, self.admin, self.org)
        self.goto(admin_page, "external-change", self.old_remove.pk)
        retry = admin_page.locator(
            'form[action="' + reverse("external-change-retry", args=[self.old_remove.pk]) + '"]'
        )
        with admin_page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            retry.locator("button").click()
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)

        def removed():
            self.old_remove.refresh_from_db()
            self.assertEqual(self.old_remove.status, "succeeded")
            event = self._executed(self.old_remove, False, OLD_GROUP_ID)
            self.assertGreater(event.sequence, old_add_sequence)
            self.assertTrue(verify_chain(self.org))
            return event.sequence

        old_remove_sequence = self.db(removed)
        self.assertEqual(self.peer.members(OLD_GROUP_ID), frozenset())
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self.assertEqual(
            self.peer.effect_events(),
            ((1, "add", OLD_GROUP_ID), (2, "remove", OLD_GROUP_ID)),
        )

        self.phase("SCIM_mover_new_role_two_votes_and_confirmed_add")
        for index, page in enumerate(pages[1:]):
            self.goto(page, "approvals-home")
            form = page.locator(
                'form[action="' + reverse("intent-decide", args=[self.new_intent.pk]) + '"]'
            )
            form.locator('[name="comment"]').fill("Confirmed old SCIM withdrawal")
            with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                form.locator('button[name="decision"][value="approve"]').click()

            def vote():
                self.new_intent.refresh_from_db()
                self.assertEqual(self.new_intent.status, "pending" if index == 0 else "approved")
                self.assertEqual(approval_requirements(self.new_intent)["approved"], index + 1)
                self.assertEqual(
                    ApprovalDecision.objects.filter(intent=self.new_intent, approved=True).count(),
                    index + 1,
                )
                self.assertEqual(
                    MoveGrant.objects.filter(access__intent=self.new_intent).count(),
                    0 if index == 0 else 1,
                )

            self.db(vote)
            self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())

        def new_pending():
            self.new_grant = Grant.objects.get(pk=self.new_intent.provisioned_grant_id)
            self.assertEqual(self.new_grant.status, "active")
            change = ExternalChange.objects.get(grant=self.new_grant, kind="add_membership")
            self.assertEqual(change.status, "queued")
            self.assertEqual(change.group.remote_id, NEW_GROUP_ID)
            self.assertEqual(change.binding_id, self.old_add.binding_id)
            self.assertEqual(change.connector_revision, self.old_add.connector_revision)
            return change

        self.new_add = self.db(new_pending)
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)

        def added():
            self.new_add.refresh_from_db()
            self.assertEqual(self.new_add.status, "succeeded")
            event = self._executed(self.new_add, True, NEW_GROUP_ID)
            self.assertGreater(event.sequence, old_remove_sequence)
            contract = build_access_contract(
                self.new_intent.pk, actor=self.operator, organization=self.org
            )
            self.assertEqual(contract["provisioned_right"]["items"][0]["effect"], "add_membership")
            self.assertTrue(verify_chain(self.org))
            return event.sequence

        self.new_add_sequence = self.db(added)
        self.assertEqual(self.peer.members(OLD_GROUP_ID), frozenset())
        self.assertEqual(self.peer.members(NEW_GROUP_ID), {"user-1"})
        self.assertEqual(
            self.peer.effect_events(),
            (
                (1, "add", OLD_GROUP_ID),
                (2, "remove", OLD_GROUP_ID),
                (3, "add", NEW_GROUP_ID),
            ),
        )
        self.goto(pages[0], "access-contract-detail", self.new_intent.pk)
        self.visible(pages[0], "add_membership")
        self.phase("SCIM_mover_cross_tenant_browser_POST_refused")
        _, foreign_page = self.login(browser, self.admin, self.other)
        response = foreign_page.goto(
            self.origin + reverse("mover-detail", args=[self.new_proposal.pk])
        )
        self.assertEqual(response.status, 404)
        effects_before = self.peer.effect_events()
        csrf = next(
            cookie["value"]
            for cookie in foreign_page.context.cookies(self.origin)
            if cookie["name"] == settings.CSRF_COOKIE_NAME
        )
        for route, fields in (
            (
                reverse("mover-decision", args=[self.new_proposal.pk]),
                {"decision": "approve", "comment": "foreign decision"},
            ),
            (
                reverse("intent-decide", args=[self.new_intent.pk]),
                {"decision": "approve", "comment": "foreign access vote"},
            ),
        ):
            with foreign_page.expect_navigation(
                wait_until="domcontentloaded", timeout=15000
            ) as navigation:
                foreign_page.evaluate(
                    """({action, fields, csrf}) => {
                      const form = document.createElement('form');
                      form.method = 'POST';
                      form.action = action;
                      for (const [name, value] of Object.entries({
                        ...fields, csrfmiddlewaretoken: csrf
                      })) {
                        const input = document.createElement('input');
                        input.name = name;
                        input.value = value;
                        form.appendChild(input);
                      }
                      document.body.appendChild(form);
                      form.submit();
                    }""",
                    {"action": self.origin + route, "fields": fields, "csrf": csrf},
                )
            denied = navigation.value
            self.assertEqual(denied.status, 404)
        self.assertEqual(
            self.db(lambda: ExternalChange.unscoped.filter(organization=self.other).count()), 0
        )
        self.assertEqual(self.peer.effect_events(), effects_before)
        self.assertEqual(self.peer.post_attempt_count(), 0)
        FACTS["observed_UI_phases"].append(
            "SCIM_mover_old_add_early_vote_refused_remove_then_new_add_confirmed"
        )

    def negative_boundaries(self, page, proposal):
        super().negative_boundaries(page, self.old_intent)

    def revoke_local_right_UI(self, browser):
        self.phase("SCIM_mover_new_role_recertification_and_withdrawal")
        from datetime import timedelta

        _, page = self.login(browser, self.reviewers[0][0], self.org)
        self.goto(page, "recertification-home")
        form = page.locator('form:has(input[name="due_at"])')
        form.locator('[name="name"]').fill("Synthetic SCIM moved role review")
        form.locator('[name="due_at"]').fill(
            (timezone.localtime() + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M")
        )
        form.locator('[name="owner"]').select_option(str(self.reviewers[0][0].pk))
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Créer la campagne", exact=True).click()
        review = self.db(
            lambda: Review.objects.get(
                grant=self.new_grant, campaign__name="Synthetic SCIM moved role review"
            )
        )
        form = page.locator('form[action="' + reverse("grant-review", args=[review.pk]) + '"]')
        form.locator('[name="comment"]').fill("Synthetic moved role withdrawal")
        with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.get_by_role("button", name="Retirer le droit", exact=True).click()

        def revoked():
            self.new_grant.refresh_from_db()
            review.refresh_from_db()
            self.assertEqual(self.new_grant.status, "revoked")
            self.assertEqual(review.decision, "revoke")
            change = ExternalChange.objects.get(grant=self.new_grant, kind="remove_membership")
            self.assertEqual(change.status, "queued")
            self.assertEqual(change.group.remote_id, NEW_GROUP_ID)
            self.assertEqual(change.binding_id, self.new_add.binding_id)
            return change

        new_remove = self.db(revoked)
        self.assertEqual(self.peer.members(NEW_GROUP_ID), {"user-1"})
        self.assertEqual(self.db(lambda: process_changes(self.org, limit=1)), 1)

        def confirmed():
            new_remove.refresh_from_db()
            self.assertEqual(new_remove.status, "succeeded")
            event = self._executed(new_remove, False, NEW_GROUP_ID)
            self.assertGreater(event.sequence, self.new_add_sequence)
            contract = build_access_contract(
                self.new_intent.pk, actor=self.operator, organization=self.org
            )
            self.assertEqual(
                {row["effect"] for row in contract["provisioned_right"]["items"]},
                {"add_membership", "remove_membership"},
            )
            self.assertTrue(verify_chain(self.org))

        self.db(confirmed)
        self.assertEqual(self.peer.members(OLD_GROUP_ID), frozenset())
        self.assertEqual(self.peer.members(NEW_GROUP_ID), frozenset())
        self.assertEqual(
            self.peer.effect_events(),
            (
                (1, "add", OLD_GROUP_ID),
                (2, "remove", OLD_GROUP_ID),
                (3, "add", NEW_GROUP_ID),
                (4, "remove", NEW_GROUP_ID),
            ),
        )
        self.assertEqual(self.peer.post_attempt_count(), 0)
        FACTS["single_intent_end_to_end"] = True
        FACTS["synthetic_SCIM_mover_confirmed"] = True
        FACTS["observed_UI_phases"].append("SCIM_moved_role_review_remove_confirmed")
