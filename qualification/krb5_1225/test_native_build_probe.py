"""Pure checks for an offline, non-admitted native candidate."""

import unittest

from qualification.krb5_1225 import native_build_probe as build


class NativeBuildProbeTests(unittest.TestCase):
    def test_exact_patches_round_trip_and_package_inputs_are_bounded(self):
        upstream, package, patches, final_hashes = build.patched_materials()
        self.assertEqual(len(upstream), 4603)
        self.assertEqual(len(package), 162)
        self.assertEqual(len(patches), 11)
        self.assertEqual(len(final_hashes), 20)
        self.assertEqual(
            package["debian/patches/series"][0].decode().splitlines(), list(patches)
        )
        self.assertTrue(package["debian/changelog"][0].startswith(b"krb5 (1.22.5-0+pamolive1)"))

if __name__ == "__main__":
    unittest.main()
