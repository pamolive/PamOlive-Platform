"""The native UI, session API and export share one guarded contract reader."""

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.test import TestCase, override_settings
from django.urls import reverse

from platform_core.access_contract import build_access_contract
from platform_core.models import ModuleActivation, OrganizationMembership
from platform_core.product_modules import product_module_mapping
from platform_modules.access.models import AccessIntent
from platform_modules.connectors.models import ExecutionEvidence, ExternalChange
from platform_modules.identity.models import Grant

from . import test_platform as baseline


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class AccessContractViewsTests(TestCase):
    def setUp(self):
        baseline.PlatformTests.setUp(self)
        self.intent = baseline.PlatformTests.intent(self)
        self.client.force_login(self.operator)

    def uncertain_change(self):
        grant = Grant.objects.create(
            organization=self.org, identity=self.identity, account=self.account,
            resource=self.resource, entitlement=self.intent.privilege,
            method=self.intent.method, justification="Synthetic uncertain SCIM effect",
        )
        AccessIntent.objects.filter(pk=self.intent.pk).update(provisioned_grant=grant)
        change = ExternalChange.objects.create(
            organization=self.org, account=self.account, grant=grant,
            kind="add_membership", status="succeeded",
            idempotency_key="synthetic-uncertain-contract-view",
        )
        ExecutionEvidence.objects.create(
            organization=self.org, change=change, attempt=1,
            code="remote_effect_unresolved", confirmed=False,
            observed={"token": "synthetic-private-token"},
        )
        return change

    def test_ui_api_and_export_share_the_versioned_reading(self):
        page = self.client.get(reverse("access-contract-detail", args=[self.intent.pk]))
        self.assertContains(page, "Parcours de l’accès")
        self.assertContains(page, "Aucune exécution confirmée")
        for name in ("api-access-contract", "access-contract-export"):
            response = self.client.get(reverse(name, args=[self.intent.pk]))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["schema"], "pamolive.access-contract/1")
            self.assertEqual(response.json()["intention"]["id"], str(self.intent.pk))
            self.assertEqual(response.json()["intention"]["approval_window"], "open")
            self.assertEqual(response["Cache-Control"], "no-store")
            self.assertEqual(response.json()["confirmed_executions"]["items"], [])
        self.assertIn("attachment", response["Content-Disposition"])

    def test_uncertain_scim_effect_is_visible_in_ui_api_and_export(self):
        change = self.uncertain_change()
        page = self.client.get(reverse("access-contract-detail", args=[self.intent.pk]))
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, "Effet distant incertain")
        self.assertContains(page, str(change.pk))
        self.assertNotContains(page, "synthetic-private-token")
        for name in ("api-access-contract", "access-contract-export"):
            response = self.client.get(reverse(name, args=[self.intent.pk]))
            self.assertEqual(response.status_code, 200)
            attempt, = response.json()["execution_attempts"]["items"]
            self.assertTrue(attempt["remote_effect_unresolved"])
            self.assertEqual(attempt["id"], str(change.pk))
            self.assertEqual(response.json()["confirmed_executions"]["items"], [])
            self.assertNotIn("synthetic-private-token", response.content.decode())

        detail = self.client.get(reverse("record-detail", args=["intent", self.intent.pk]))
        self.assertEqual(detail.status_code, 200)
        self.assertContains(detail, "État local")
        self.assertContains(detail, "Effet distant incertain")
        self.assertNotContains(detail, "Confirmé sur le système cible")
        self.assertNotContains(detail, "synthetic-private-token")
        evidence_page = self.client.get(reverse("external-change", args=[change.pk]))
        self.assertEqual(evidence_page.status_code, 200)
        self.assertContains(evidence_page, "remote_effect_unresolved")
        self.assertNotContains(evidence_page, "synthetic-private-token")
        proofs = list(evidence_page.context["proofs"])
        self.assertEqual(len(proofs), 1)
        self.assertIn("observed", proofs[0].get_deferred_fields())

    def test_another_tenant_cannot_read_any_surface(self):
        self.uncertain_change()
        foreign = get_user_model().objects.create_user("contract-other")
        OrganizationMembership.objects.create(
            organization=self.other, account=foreign, role="auditor"
        )
        ModuleActivation.objects.bulk_create([
            ModuleActivation(organization=self.other, module_key=key, enabled=True, version="test")
            for key in ("identity", "access")
        ])
        self.client.force_login(foreign)
        for name in ("access-contract-detail", "api-access-contract", "access-contract-export"):
            self.assertEqual(self.client.get(reverse(name, args=[self.intent.pk])).status_code, 404)

    def test_disabled_base_module_blocks_all_surfaces(self):
        ModuleActivation.objects.filter(organization=self.org, module_key="identity").update(
            enabled=False
        )
        for name in ("access-contract-detail", "api-access-contract", "access-contract-export"):
            self.assertEqual(self.client.get(reverse(name, args=[self.intent.pk])).status_code, 403)

    def test_disabled_optional_domain_is_explicitly_unavailable(self):
        self.uncertain_change()
        ModuleActivation.objects.filter(organization=self.org, module_key="connectors").update(
            enabled=False
        )
        response = self.client.get(reverse("api-access-contract", args=[self.intent.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["confirmed_executions"], {
            "availability": "module_disabled", "items": [], "truncated": False,
        })
        self.assertEqual(response.json()["execution_attempts"], {
            "availability": "module_disabled", "items": [], "truncated": False,
        })
        self.assertNotIn("synthetic-uncertain-contract-view", response.content.decode())

    def test_session_authentication_and_read_only_http(self):
        for name in ("access-contract-detail", "api-access-contract", "access-contract-export"):
            self.assertEqual(
                self.client.post(reverse(name, args=[self.intent.pk])).status_code, 405
            )
        self.client.logout()
        self.assertEqual(self.client.get(
            reverse("api-access-contract", args=[self.intent.pk])
        ).status_code, 302)

    def test_product_mapping_does_not_create_capabilities(self):
        mapping = product_module_mapping()
        self.assertEqual(len(mapping["modules"]), 11)
        self.assertEqual(len({row["key"] for row in mapping["modules"]}), 11)
        cloud = next(row for row in mapping["modules"] if row["key"] == "cloud")
        self.assertEqual(cloud["technical_modules"], [])
        mapping["modules"].clear()
        self.assertEqual(len(product_module_mapping()["modules"]), 11)

    def test_each_read_role_is_authorized_without_superuser_privileges(self):
        for role in ("admin", "operator", "reviewer", "auditor"):
            with self.subTest(role=role):
                account = get_user_model().objects.create_user("p1-reader-" + role)
                OrganizationMembership.objects.create(
                    organization=self.org, account=account, role=role
                )
                self.client.force_login(account)
                self.assertEqual(self.client.get(reverse(
                    "api-access-contract", args=[self.intent.pk]
                )).status_code, 200)

    def test_stale_superuser_object_cannot_retain_removed_authority(self):
        get_user_model().objects.filter(pk=self.admin.pk).update(is_superuser=False)
        with self.assertRaises(PermissionDenied):
            build_access_contract(self.intent.pk, actor=self.admin, organization=self.org)
