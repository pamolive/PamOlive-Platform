"""Synthetic browser refusals: an explicit denial and an expired SCIM vote."""

from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from platform_core.access_contract import build_access_contract
from platform_core.audit import verify_chain
from platform_core.models import AuditEvent
from platform_modules.approvals.models import ApprovalDecision
from platform_modules.connectors.models import ExecutionEvidence, ExternalChange
from platform_modules.connectors.outbound import process_changes
from platform_modules.identity.models import Grant
from qualification.p1g_headless.browser_case import FACTS
from qualification.p1g_headless.scim_browser_case import P1GBrowserSCIM


class _ScimRefusal(P1GBrowserSCIM):
    """Share only the existing browser setup and request, never its success path."""

    def _no_provider_effect(self, intent):
        def verify():
            intent.refresh_from_db()
            self.assertFalse(Grant.objects.filter(account=self.scim_account).exists())
            self.assertFalse(ExternalChange.objects.filter(account=self.scim_account).exists())
            self.assertFalse(ExecutionEvidence.objects.filter(organization=self.org).exists())
            self.assertTrue(verify_chain(self.org))

        self.db(verify)
        self.assertEqual(self.db(lambda: process_changes(self.org)), 0)
        self.assertEqual(self.peer.members(), frozenset())
        self.assertEqual(self.peer.effects(), 0)

    def revoke_local_right_UI(self, browser):
        # A refused intent has no right to revoke. The historical Observe case
        # still runs via the inherited browser journey.
        self._no_provider_effect(self.refused_intent)


class P1GBrowserScimDenied(_ScimRefusal):
    """Two independent UI votes, the second denying the requested SCIM right."""

    def setUp(self):
        super().setUp()
        FACTS["synthetic_SCIM_explicit_deny_confirmed"] = False

    def votes(self, pages, intent):
        self.phase("SCIM_explicit_deny_UI_votes")
        for index, (page, vote) in enumerate(zip(pages, ("approve", "deny"), strict=True)):
            self.goto(page, "approvals-home")
            form = page.locator('form[action="' + reverse("intent-decide", args=[intent.pk]) + '"]')
            form.locator('[name="comment"]').fill("Synthetic independent SCIM refusal")
            with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                form.locator(f'button[name="decision"][value="{vote}"]').click()

            def verify():
                intent.refresh_from_db()
                self.assertEqual(intent.status, "pending" if index == 0 else "denied")
                decisions = list(
                    ApprovalDecision.objects.filter(intent=intent).order_by("decided_at")
                )
                self.assertEqual(len(decisions), index + 1)
                self.assertEqual([row.approved for row in decisions], [True, False][: index + 1])
                self.assertEqual(len({row.reviewer_id for row in decisions}), index + 1)

            self.db(verify)
            self._no_provider_effect(intent)
        self.refused_intent = intent

    def after_approval(self, browser, pages, intent):
        self.phase("SCIM_denied_contract_and_absent_effect")
        self.goto(pages[1], "access-contract-detail", intent.pk)
        self.visible(pages[1], "denied")
        self.assertEqual(
            self.db(
                lambda: build_access_contract(
                    intent.pk, actor=self.operator, organization=self.org
                )["intention"]["status"]
            ),
            "denied",
        )
        self._no_provider_effect(intent)
        FACTS["synthetic_SCIM_explicit_deny_confirmed"] = True
        FACTS["observed_UI_phases"].append("SCIM_approve_then_deny_without_provider_effect")


class P1GBrowserScimExpired(_ScimRefusal):
    """The second reviewer cannot revive a synthetically expired request."""

    def setUp(self):
        super().setUp()
        FACTS["synthetic_SCIM_expired_vote_refused"] = False

    def votes(self, pages, intent):
        self.phase("SCIM_first_UI_vote_then_fixture_expiry")
        first, second = pages
        self.goto(first, "approvals-home")
        form = first.locator('form[action="' + reverse("intent-decide", args=[intent.pk]) + '"]')
        form.locator('[name="comment"]').fill("Synthetic first independent vote")
        with first.expect_navigation(wait_until="domcontentloaded", timeout=15000):
            form.locator('button[name="decision"][value="approve"]').click()

        def first_vote():
            intent.refresh_from_db()
            self.assertEqual(intent.status, "pending")
            decision = ApprovalDecision.objects.get(intent=intent)
            self.assertTrue(decision.approved)
            self.assertEqual(decision.reviewer_id, self.reviewers[0][0].pk)
            return decision.pk, decision.decided_at

        historical_vote = self.db(first_vote)
        self._no_provider_effect(intent)
        self.goto(second, "approvals-home")
        action = reverse("intent-decide", args=[intent.pk])
        detail = reverse("record-detail", args=["intent", intent.pk])
        card = second.locator(f'article.workflow-card:has(a[href="{detail}"])')
        self.assertEqual(card.count(), 1)
        open_form = card.locator(f'form[action="{action}"]')
        self.assertEqual(open_form.count(), 1)
        csrf = open_form.locator('input[name="csrfmiddlewaretoken"]').input_value()

        # Only the disposable fixture crosses its deadline. This is not a
        # wall-clock concurrency proof; the service race has a separate test.
        def expire_fixture():
            intent.refresh_from_db()
            intent.ends_at = timezone.now() - timedelta(seconds=1)
            intent.save(update_fields=["ends_at"])

        self.db(expire_fixture)
        self.goto(second, "approvals-home")
        card = second.locator(f'article.workflow-card:has(a[href="{detail}"])')
        self.assertEqual(card.count(), 1)
        self.assertTrue(card.get_by_text("Demande expirée", exact=False).is_visible())
        self.assertEqual(card.locator(f'form[action="{action}"]').count(), 0)
        self.goto(second, "access-contract-detail", intent.pk)
        self.visible(second, "Expirée")
        for route in ("api-access-contract", "access-contract-export"):
            # The disposable CA is installed in Chromium's NSS store. Read
            # through that authenticated browser origin, not Playwright's
            # separate API request client with a different TLS trust store.
            response = second.evaluate(
                """async path => {
                    const response = await fetch(path, {
                        credentials: 'same-origin', redirect: 'error', cache: 'no-store'
                    });
                    return {
                        status: response.status,
                        contentDisposition: response.headers.get('content-disposition'),
                        contract: await response.json()
                    };
                }""",
                reverse(route, args=[intent.pk]),
            )
            self.assertEqual(response["status"], 200)
            contract = response["contract"]
            self.assertEqual(contract["intention"]["approval_window"], "expired")
            decisions = contract["approval_decisions"]["items"]
            self.assertEqual(len(decisions), 1)
            self.assertEqual(decisions[0]["id"], str(historical_vote[0]))
            self.assertEqual(decisions[0]["decided_at"], historical_vote[1].isoformat())
            self.assertEqual(decisions[0]["reviewer_id"], self.reviewers[0][0].pk)
            self.assertIs(decisions[0]["approved"], True)
            if route == "access-contract-export":
                self.assertIn("attachment", response["contentDisposition"])

        self.goto(second, "approvals-home")
        before_audit = self.db(
            lambda: AuditEvent.objects.filter(
                organization=self.org, action="approvals.intent.decided.v1"
            ).count()
        )
        self.phase("SCIM_expired_same_origin_forged_vote_refused")
        outcome = second.evaluate(
            """async ({url, csrf}) => {
                const response = await fetch(url, {
                    method: 'POST', credentials: 'same-origin',
                    headers: {'X-CSRFToken': csrf,
                              'Content-Type': 'application/x-www-form-urlencoded'},
                    body: new URLSearchParams({decision: 'approve', comment: 'late synthetic vote'})
                });
                const body = await response.text();
                return {status: response.status,
                        expired: body.includes('Cette demande est expirée.')};
            }""",
            {"url": self.origin + action, "csrf": csrf},
        )
        self.assertEqual(outcome, {"status": 200, "expired": True})

        def unchanged():
            intent.refresh_from_db()
            self.assertEqual(intent.status, "pending")
            self.assertEqual(
                list(
                    ApprovalDecision.objects.filter(intent=intent).values_list("pk", "decided_at")
                ),
                [historical_vote],
            )
            self.assertEqual(
                AuditEvent.objects.filter(
                    organization=self.org, action="approvals.intent.decided.v1"
                ).count(),
                before_audit,
            )
            contract = build_access_contract(intent.pk, actor=self.operator, organization=self.org)
            self.assertEqual(contract["intention"]["approval_window"], "expired")

        self.db(unchanged)
        self._no_provider_effect(intent)
        self.refused_intent = intent

    def after_approval(self, browser, pages, intent):
        self.phase("SCIM_expired_contract_and_absent_effect")
        self._no_provider_effect(intent)
        FACTS["synthetic_SCIM_expired_vote_refused"] = True
        FACTS["observed_UI_phases"].append("SCIM_expired_vote_hidden_and_forged_POST_refused")
