"""Synthetic, adversarial transport tests; no GitHub or native build access."""

import io
import json
import tarfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import compare_independent as cmp
import verify_package_export as pkg


def make_tar(rows):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT) as tar:
        for name, body in rows.items():
            item = tarfile.TarInfo(name)
            item.size = len(body)
            item.mode = 0o644
            tar.addfile(item, io.BytesIO(body))
    return stream.getvalue()


def make_zip(rows):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, body in rows.items():
            member = zipfile.ZipInfo(name)
            member.external_attr = 0o100600 << 16
            member.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(member, body)
    return stream.getvalue()


class IndependentComparisonTests(unittest.TestCase):
    SHA = "a" * 40
    RUN = 123
    ATTEMPT = 2

    def setUp(self):
        self.bodies = {
            "libexpat1_2.10.0-1+pamolive3_amd64.deb": b"runtime-synthetic",
            "libexpat1-dev_2.10.0-1+pamolive3_amd64.deb": b"sdk-synthetic",
        }
        self.pin_patch = mock.patch.object(pkg, "PINS", {
            name: (len(body), pkg.digest(body)) for name, body in self.bodies.items()
        })
        self.pin_patch.start()
        self.addCleanup(self.pin_patch.stop)
        self.cmp_pin_patch = mock.patch.object(cmp, "PINS", pkg.PINS)
        self.cmp_pin_patch.start()
        self.addCleanup(self.cmp_pin_patch.stop)
        root = Path(__file__).resolve().parent
        files = {}
        for name in ("Dockerfile.lab", "materials.json", "build_debian.py"):
            files["deploy/expat-remediation/" + name] = pkg.digest((root / name).read_bytes())
        self.context = json.dumps({
            "schema": "pamolive.committed-build-context.v1", "revision": self.SHA,
            "archive_sha256": "0" * 64, "files": files, "recipe_bound": False,
        }, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        self.inputs = (root / "source-checksums.sha256").read_bytes()

    def run_row(self, job):
        row = {name: "synthetic" for name in (
            "GITHUB_SHA", "GITHUB_REF", "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME",
            "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "RUNNER_OS",
            "RUNNER_ARCH", "ImageOS", "ImageVersion", "TREE_SHA",
        )}
        row.update(
            GITHUB_SHA=self.SHA, GITHUB_REF="refs/heads/agent/expat4-linux-qualification",
            GITHUB_REPOSITORY="pamolive/PamOlive-Platform", GITHUB_RUN_ID=str(self.RUN),
            GITHUB_RUN_ATTEMPT=str(self.ATTEMPT), GITHUB_JOB=job,
            product_qualified=False, publication_authorized=False,
        )
        return json.dumps(row).encode()

    def fixture(self):
        packages = pkg.canonical_package_tar(self.bodies)
        evidence = make_tar({"build/packages.tar": packages})
        a = {name: b"synthetic" for name in cmp.FIRST_FILES}
        b = {name: b"synthetic" for name in cmp.SECOND_FILES}
        binaries = "".join("0" * 64 + "  " + path + "\n"
                           for path in cmp.BINARY_PATHS).encode("ascii")
        a.update({
            "run.json": self.run_row("expat4-linux"),
            "committed-context.json": self.context,
            "inputs.sha256": self.inputs,
            "toolchain.txt": cmp.TOOLCHAIN_PIN,
            "full-packages.txt": b"synthetic-package\t1.0\n",
            "binaries.sha256": binaries,
            "native-evidence.tar": evidence,
        })
        b.update({
            "run.json": self.run_row("expat4-independent"),
            "committed-context.json": self.context,
            "inputs.sha256": self.inputs,
            "toolchain.txt": cmp.TOOLCHAIN_PIN,
            "full-packages.txt": b"synthetic-package\t1.0\n",
            "binaries.sha256": binaries,
            "packages.tar": packages,
            "build-status.json": b'{"build_succeeded":true,"product_qualified":false}',
        })
        return a, b

    def compare_rows(self, a, b, *, first_id=41, second_id=42, attempt=ATTEMPT,
                     first_digest=None, second_digest=None):
        first, second = make_zip(a), make_zip(b)
        first_digest = first_digest or "sha256:" + pkg.digest(first)
        second_digest = second_digest or "sha256:" + pkg.digest(second)
        first_meta = {
            "id": first_id, "name": f"expat4-r3-linux-{self.SHA}-{self.RUN}-{attempt}",
            "digest": first_digest, "expired": False, "size_in_bytes": len(first),
            "workflow_run": {"id": self.RUN, "head_sha": self.SHA},
        }
        second_meta = {
            "id": second_id,
            "name": f"expat4-independent-{self.SHA}-{self.RUN}-{attempt}",
            "digest": second_digest, "expired": False, "size_in_bytes": len(second),
            "workflow_run": {"id": self.RUN, "head_sha": self.SHA},
        }
        return cmp.compare(
            first, second, first_meta, second_meta,
            first_id=first_id, first_digest=first_digest,
            second_id=second_id, second_digest=second_digest,
            sha=self.SHA, run_id=self.RUN, attempt=attempt,
            repository="pamolive/PamOlive-Platform",
            expected_context=self.context, expected_inputs=self.inputs,
            expected_toolchain=cmp.TOOLCHAIN_PIN,
        )

    def test_equal_but_never_product_qualified(self):
        a, b = self.fixture()
        result = self.compare_rows(a, b)
        self.assertTrue(result["byte_equal"])
        for key in ("product_qualified", "source_to_binary_proved",
                    "reproducible_under_recorded_tcb", "fixed4_admitted",
                    "authorizes_exception", "publication_authorized"):
            self.assertFalse(result[key])

    def test_pair_substitution_or_missing_package_refused(self):
        a, b = self.fixture()
        for replacement in (
            {**self.bodies, next(iter(self.bodies)): b"attacker"},
            {next(iter(self.bodies)): next(iter(self.bodies.values()))},
        ):
            changed = dict(b)
            changed["packages.tar"] = make_tar(replacement)
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.compare_rows(a, changed)

    def test_external_zip_hash_substitution_and_mixed_attempt_refused(self):
        a, b = self.fixture()
        with self.assertRaisesRegex(ValueError, "artifact_zip_sha256"):
            self.compare_rows(a, b, first_digest="sha256:" + "0" * 64)
        with self.assertRaisesRegex(ValueError, "artifact_run_receipt"):
            self.compare_rows(a, b, attempt=3)
        with self.assertRaisesRegex(ValueError, "same_artifact_id"):
            self.compare_rows(a, b, first_id=41, second_id=41)

    def test_extra_missing_zip_members_and_toolchain_mismatch_refused(self):
        a, b = self.fixture()
        for changed in ({**b, "extra": b"x"},
                        {name: body for name, body in b.items() if name != "packages.tar"},
                        {**b, "binaries.sha256": b"other\n"},
                        {**b, "full-packages.txt": b"other\n"},
                        {**b, "toolchain.txt": b"other\n"}):
            with self.subTest(changed=set(changed)), self.assertRaises(ValueError):
                self.compare_rows(a, changed)

    def test_equal_but_malformed_binary_inventory_refused(self):
        a, b = self.fixture()
        for value in (b"", b"0" * 64 + b"  /usr/bin/gcc\n",
                      a["binaries.sha256"].replace(b"/usr/bin/gcc", b"/usr/bin/evil")):
            with self.subTest(value=value[:32]), self.assertRaises(ValueError):
                self.compare_rows({**a, "binaries.sha256": value},
                                  {**b, "binaries.sha256": value})

    def test_zip_symlink_and_unsupported_compression_refused(self):
        _, b = self.fixture()
        for mode, compression in ((0o120777, zipfile.ZIP_DEFLATED),
                                  (0o100600, zipfile.ZIP_BZIP2)):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as archive:
                for name, body in b.items():
                    member = zipfile.ZipInfo(name)
                    member.external_attr = (mode if name == "packages.tar"
                                            else 0o100600) << 16
                    member.compress_type = (
                        compression if name == "packages.tar" else zipfile.ZIP_STORED
                    )
                    archive.writestr(member, body)
            with self.subTest(mode=mode, compression=compression), self.assertRaises(ValueError):
                cmp.archive_files(stream.getvalue(), cmp.SECOND_FILES)

    def test_equal_but_malformed_package_inventory_refused(self):
        a, b = self.fixture()
        for value in (b"", b"synthetic-package\t1.0", b"../../evil\t1.0\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.compare_rows({**a, "full-packages.txt": value},
                                  {**b, "full-packages.txt": value})

    def test_controller_recipe_and_material_pins_refuse_mutation(self):
        a, b = self.fixture()
        altered = self.context.replace(b'"recipe_bound":false', b'"recipe_bound":true')
        with self.assertRaisesRegex(ValueError, "committed_context_mismatch"):
            self.compare_rows({**a, "committed-context.json": altered}, b)
        old = pkg.digest((Path(__file__).parent / "materials.json").read_bytes()).encode()
        bad_inputs = self.inputs.replace(old, b"0" * 64)
        with self.assertRaisesRegex(ValueError, "recipe_material_context_binding"):
            cmp.recipe_binding(self.context, bad_inputs, self.SHA)
        with self.assertRaises(ValueError):
            self.compare_rows(a, {**b, "packages.tar": b'{"schema":"SOURCE-REBUILD/3"}'})


if __name__ == "__main__":
    unittest.main()
