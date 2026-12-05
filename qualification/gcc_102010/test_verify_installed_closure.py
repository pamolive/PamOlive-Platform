"""Synthetic package-status checks for the disposable APT closure test."""

import unittest

from qualification.gcc_102010 import verify_installed_closure as closure


def paragraph(name: str, *, version: str = closure.VERSION, source: str = "gcc-14") -> str:
    return (
        f"Package: {name}\nVersion: {version}\nArchitecture: amd64\n"
        f"Status: install ok installed\nSource: {source}\n"
    )


def status(omit=frozenset()) -> bytes:
    return ("\n".join(paragraph(name) for name in sorted(closure.PACKAGES - omit)) + "\n").encode()


class InstalledClosureTests(unittest.TestCase):
    def test_exact_installed_closure_has_no_product_authority(self):
        report = closure.inspect_status(status())
        self.assertTrue(report["installed_package_set_verified"])
        self.assertFalse(report["release_authority"])
        self.assertEqual(len(report["candidate_packages"]), 22)

    def test_missing_and_old_candidate_are_refused(self):
        missing = status(frozenset({"libatomic1"}))
        with self.assertRaisesRegex(ValueError, "missing_candidate_package"):
            closure.inspect_status(missing)
        old = (
            status()
            .decode()
            .replace(paragraph("libatomic1"), paragraph("libatomic1", version="14.2.0-19"))
        )
        with self.assertRaisesRegex(ValueError, "candidate_identity:libatomic1"):
            closure.inspect_status(old.encode())

    def test_extra_old_gcc_source_is_refused(self):
        mixed = status() + paragraph("libgccjit0", version="14.2.0-19").encode()
        with self.assertRaisesRegex(ValueError, "mixed_gcc_source:libgccjit0"):
            closure.inspect_status(mixed)

    def test_duplicate_package_and_unpacked_state_are_refused(self):
        duplicate = status() + paragraph("libatomic1").encode()
        with self.assertRaisesRegex(ValueError, "duplicate_package"):
            closure.inspect_status(duplicate)
        unpacked = (
            status()
            .decode()
            .replace(
                paragraph("libatomic1"),
                paragraph("libatomic1").replace("install ok installed", "install ok unpacked"),
            )
        )
        with self.assertRaisesRegex(ValueError, "candidate_identity:libatomic1"):
            closure.inspect_status(unpacked.encode())


if __name__ == "__main__":
    unittest.main()
