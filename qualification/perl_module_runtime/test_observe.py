"""Adversarial checks for the bounded, non-authorizing Perl observation."""

import importlib.util
import unittest
from pathlib import Path

PATH = Path(__file__).with_name("observe.py")
SPEC = importlib.util.spec_from_file_location("perl_module_observe", PATH)
observe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observe)


class PerlModuleObservationTests(unittest.TestCase):
    def test_inc_rejects_runtime_hook_relative_path_and_duplicate(self):
        good = b"/usr/share/perl5".hex().encode() + b"\n"
        self.assertEqual(observe.parse_inc(good), (["/usr/share/perl5"], True))
        for raw in (b"ref\n", b"2e\n", b"2f746d702f2e2e2f6d6f64\n", good + good,
                    b"ff\n", b"", b"00\n"):
            with self.subTest(raw=raw):
                self.assertFalse(observe.parse_inc(raw)[1])

    def test_dpkg_status_rejects_duplicate_or_malformed_provider(self):
        base = b"Package: perl-base\nStatus: install ok installed\nVersion: 5.40.1-6+deb13u1\n\n"
        modules = (b"Package: perl-modules-5.40\nStatus: install ok installed\n"
                   b"Version: 5.40.1-6+deb13u1\n\n")
        packages, valid = observe.parse_status(base)
        self.assertTrue(valid)
        self.assertEqual(packages["perl-base"]["version"], "5.40.1-6+deb13u1")
        self.assertIsNone(packages["perl-modules-5.40"])
        self.assertEqual(observe.parse_status(base + modules)[0]["perl-modules-5.40"],
                         {"version": "5.40.1-6+deb13u1", "installed": True})
        duplicate_field = base.replace(
            b"Package: perl-base\n", b"Package: perl-base\nPackage: perl-base\n")
        for raw in (base + base, base.replace(b"Version: ", b"Version: !"),
                    duplicate_field,
                    base.replace(b"install ok installed", b"half-installed")):
            with self.subTest(raw=raw):
                self.assertFalse(observe.parse_status(raw)[1])


if __name__ == "__main__":
    unittest.main()
