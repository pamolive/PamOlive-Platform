"""Adversarial checks for the bounded, non-authorizing Perl observation."""

import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PATH = Path(__file__).with_name("observe.py")
SPEC = importlib.util.spec_from_file_location("perl_module_observe", PATH)
observe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observe)


class PerlModuleObservationTests(unittest.TestCase):
    def test_module_identity_requires_pinned_path_version_and_file_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            module = Path(directory) / "Load.pm"
            module.write_bytes(b"synthetic Module::Load 0.40")
            raw = (str(module).encode().hex() + "\n0.40\n").encode()
            with patch.object(observe, "MODULE_PATH", str(module)):
                self.assertEqual(observe.module_identity(raw), {
                    "path": str(module), "version": "0.40",
                    "sha256": hashlib.sha256(module.read_bytes()).hexdigest(),
                })
                for invalid in (raw.replace(b"0.40", b"0.39"), b"zz\n0.40\n",
                                b"\n0.40\n", b"", b"a" * 1025):
                    with self.subTest(invalid=invalid[:24]):
                        self.assertIsNone(observe.module_identity(invalid))
                module.unlink()
                self.assertIsNone(observe.module_identity(raw))

    def test_cpan_meta_yaml_identity_requires_exact_path_version_and_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            module = Path(directory) / "YAML.pm"
            module.write_bytes(b"synthetic CPAN::Meta::YAML 0.021")
            raw = (str(module).encode().hex() + "\n0.021\n").encode()
            with patch.object(observe, "CPAN_META_YAML_PATH", str(module)):
                self.assertEqual(observe.cpan_meta_yaml_identity(raw), {
                    "path": str(module), "version": "0.021",
                    "sha256": hashlib.sha256(module.read_bytes()).hexdigest(),
                })
                self.assertIsNone(observe.cpan_meta_yaml_identity(
                    raw.replace(b"0.021", b"0.020")))
                module.unlink()
                self.assertIsNone(observe.cpan_meta_yaml_identity(raw))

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
