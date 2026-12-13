"""Fail closed when an audit-generated SBOM omits an active application pin."""

import json
import tempfile
import unittest
from pathlib import Path

from deploy.check_application_sbom import ApplicationSbomError, check_application_sbom


class ApplicationSbomTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.lock = Path(self.directory.name) / "requirements.lock"
        self.sbom = Path(self.directory.name) / "application.cdx.json"
        self.lock.write_text(
            'first-package==1.0\nlinux-package==2.0; platform_system == "Linux"\n',
            encoding="utf-8",
        )
        self.components = [
            {"type": "library", "name": "first_package", "version": "1.0"},
            {"type": "library", "name": "linux-package", "version": "2.0"},
        ]
        self.write_sbom(self.components)

    def write_sbom(self, components):
        self.sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.4", "components": components,
        }), encoding="utf-8")

    def check(self):
        check_application_sbom(self.lock, self.sbom, platform_system="Linux")

    def test_exact_active_linux_pins_pass(self):
        self.check()

    def test_missing_active_pin_fails(self):
        self.write_sbom(self.components[:1])
        with self.assertRaises(ApplicationSbomError):
            self.check()

    def test_extra_or_divergent_component_fails(self):
        for components in (
            self.components + [{"type": "library", "name": "unknown", "version": "3.0"}],
            [self.components[0], {**self.components[1], "version": "2.1"}],
        ):
            with self.subTest(components=components):
                self.write_sbom(components)
                with self.assertRaises(ApplicationSbomError):
                    self.check()

    def test_duplicate_component_fails(self):
        self.write_sbom(self.components + [self.components[0]])
        with self.assertRaises(ApplicationSbomError):
            self.check()

    def test_inexact_lock_or_malformed_sbom_fails(self):
        self.lock.write_text("first-package>=1.0\n", encoding="utf-8")
        with self.assertRaises(ApplicationSbomError):
            self.check()
        self.lock.write_text("first-package==1.0\n", encoding="utf-8")
        self.sbom.write_text("{", encoding="utf-8")
        with self.assertRaises(ApplicationSbomError):
            self.check()


if __name__ == "__main__":
    unittest.main()
