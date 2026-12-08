"""Synthetic, non-executing negative tests for the Expat .deb payload bridge."""

import copy
import io
import lzma
import tarfile
import unittest

from deploy import expat_deb_payload as deb
from tests.test_expat_product import (
    SYNTHETIC_HEADERS,
    SYNTHETIC_PACKAGES,
    digest,
    elf,
    fixture,
    synthetic_deb,
    tar_bytes,
)


def ar_member(name, body):
    header = f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(body):<10}`\n".encode()
    assert len(header) == 60
    return header + body + (b"\n" if len(body) % 2 else b"")


def package_with_sections(name, control, data):
    return b"!<arch>\n" + b"".join((
        ar_member("debian-binary", b"2.0\n"),
        ar_member("control.tar.xz", lzma.compress(tar_bytes({"./control": control}))),
        ar_member("data.tar.xz", lzma.compress(data)),
    ))


def control(name="libexpat1"):
    return (f"Package: {name}\nSource: expat\nVersion: {deb.VERSION}\n"
            f"Architecture: {deb.ARCH}\n").encode()


class DebPayloadTests(unittest.TestCase):
    def setUp(self):
        self.runtime = SYNTHETIC_PACKAGES["libexpat1"]
        self.sdk = SYNTHETIC_PACKAGES["libexpat1-dev"]
        raw, _ = fixture()
        # The fixture's source dictionaries are simpler than re-reading OCI.
        from tests.test_expat_product import expat

        self.active = {
            key: {
                "sha256": digest(elf(key.encode())),
                "target": expat.MODULES.get(
                    key, "/usr/lib/x86_64-linux-gnu/" + key + ".13.1"
                ),
                "alias": expat.MODULES.get(key, "/usr/lib/x86_64-linux-gnu/" + key),
            }
            for key in expat.KEYS
        }
        self.build = {
            "expat_header_sha256": digest(SYNTHETIC_HEADERS["/usr/include/expat.h"]),
            "expat_config_sha256": digest(
                SYNTHETIC_HEADERS["/usr/include/x86_64-linux-gnu/expat_config.h"]
            ),
            "modules": {
                key: {"new_sha256": digest(elf(key.encode()))}
                for key in expat.MODULES
            },
        }
        self.assertTrue(raw)

    def test_synthetic_packages_bind_without_authority_promotion(self):
        result = deb.bind(self.runtime, self.sdk, self.active, self.build)
        self.assertEqual(result["schema"], "pamolive.expat-deb-payload-binding/1")
        self.assertFalse(result["source_to_binary_proved"])
        self.assertFalse(result["product_qualified"])
        self.assertFalse(result["authorizes_exception"])
        self.assertEqual(set(result["libraries"]), set(deb.LIBRARIES))
        self.assertEqual(set(result["headers"]), set(deb.HEADERS))

    def test_ar_magic_order_truncation_trailing_and_member_name_refuse(self):
        cases = (
            (b"bad" + self.runtime[3:], "deb_magic"),
            (self.runtime[:-1], "deb_ar_member_budget"),
            (self.runtime + b"extra", "deb_ar_trailing_or_version"),
            (self.runtime.replace(b"control.tar.xz", b"control.tar.xx", 1),
             "deb_ar_member_closure"),
            (self.runtime.replace(b"debian-binary", b"debian-sinary", 1),
             "deb_ar_member_closure"),
        )
        for raw, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                deb.package(raw, "libexpat1")

    def test_xz_trailing_stream_and_decompression_cap_refuse(self):
        with self.assertRaisesRegex(ValueError, "deb_xz_budget_or_trailing"):
            deb.xz_bounded(lzma.compress(b"valid") + lzma.compress(b"extra"), 1024)
        with self.assertRaisesRegex(ValueError, "deb_xz_budget_or_trailing"):
            deb.xz_bounded(lzma.compress(b"x" * 1025), 1024)
        with self.assertRaisesRegex(ValueError, "deb_xz_budget_or_trailing"):
            deb.xz_bounded(b"not xz", 1024)

    def test_control_identity_and_duplicate_field_refuse(self):
        data = tar_bytes({
            "./usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1": elf(b"libexpat.so.1")
        })
        for text, error in (
            (control("wrong"), "deb_control_identity"),
            (control().replace(b"amd64", b"arm64"), "deb_control_identity"),
            (control() + b"Package: libexpat1\n", "deb_control_fields"),
            (b" continuation\n" + control(), "deb_control_continuation"),
            (control() + b" continuation\n", "deb_control_continuation"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                deb.package(package_with_sections("libexpat1", text, data), "libexpat1")

    def test_tar_traversal_hardlink_duplicate_and_padding_refuse(self):
        hard = io.BytesIO()
        with tarfile.open(fileobj=hard, mode="w") as archive:
            row = tarfile.TarInfo("./usr/lib/linked")
            row.type = tarfile.LNKTYPE
            row.linkname = "other"
            archive.addfile(row)
        cases = (
            (tar_bytes({"./../outside": b"x"}), "deb_tar_path"),
            (tar_bytes({".//absolute": b"x"}), "deb_tar_path"),
            (tar_bytes({"./": b"x"}), "deb_tar_path"),
            (hard.getvalue(), "deb_tar_type"),
        )
        duplicate = io.BytesIO()
        with tarfile.open(fileobj=duplicate, mode="w") as archive:
            for _ in range(2):
                row = tarfile.TarInfo("./same")
                row.size = 1
                archive.addfile(row, io.BytesIO(b"x"))
        cases += ((duplicate.getvalue(), "deb_tar_duplicate"),)
        padded = bytearray(tar_bytes({"./file": b"x"}))
        padded[513] = 0x41
        cases += ((bytes(padded), "deb_tar_padding"),)
        cases += ((tar_bytes({
            "./usr/lib": ("symlink", "other"),
            "./usr/lib/child": b"x",
        }), "deb_tar_ambiguous_ancestor"),)
        for raw, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                deb.tar_members(raw, deb.MAX_DATA_TAR)

    def test_payload_library_alias_header_and_python_module_mismatch_refuse(self):
        cases = []
        active = copy.deepcopy(self.active)
        active["libexpat.so.1"]["sha256"] = "0" * 64
        cases.append((self.runtime, self.sdk, active, self.build,
                      "deb_runtime_elf_bytes"))
        active = copy.deepcopy(self.active)
        active["libexpatw.so.1"]["alias"] = "/attacker/libexpatw.so.1"
        cases.append((self.runtime, self.sdk, active, self.build,
                      "deb_runtime_alias"))
        build = copy.deepcopy(self.build)
        build["expat_header_sha256"] = "0" * 64
        cases.append((self.runtime, self.sdk, self.active, build,
                      "deb_sdk_header_bytes"))
        build = copy.deepcopy(self.build)
        build["modules"]["pyexpat"]["new_sha256"] = "0" * 64
        cases.append((self.runtime, self.sdk, self.active, build,
                      "deb_python_module_bytes"))
        build = copy.deepcopy(self.build)
        build["modules"].pop("_elementtree")
        cases.append((self.runtime, self.sdk, self.active, build,
                      "deb_python_module_closure"))
        altered = synthetic_deb("libexpat1", {
            "/usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1": elf(b"attacker"),
            "/usr/lib/x86_64-linux-gnu/libexpatw.so.1.13.1": elf(b"libexpatw.so.1"),
            "/usr/lib/x86_64-linux-gnu/libexpat.so.1": (
                "symlink", "libexpat.so.1.13.1"
            ),
            "/usr/lib/x86_64-linux-gnu/libexpatw.so.1": (
                "symlink", "libexpatw.so.1.13.1"
            ),
        })
        cases.append((altered, self.sdk, self.active, self.build,
                      "deb_runtime_elf_bytes"))
        for runtime, sdk, active, build, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                deb.bind(runtime, sdk, active, build)


if __name__ == "__main__":
    unittest.main()
