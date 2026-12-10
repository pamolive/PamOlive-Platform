"""Synthetic, adversarial transport tests; no GitHub or native build access."""

import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import compare_independent as cmp
import verify_package_export as pkg
from test_causal_probe import synthetic_deb, synthetic_elf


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


def make_auth_tar():
    stream = io.BytesIO()
    rows = {
        "AUTHENTICATED.json": b'{"synthetic":true}',
        "debian-cleartext": b"Source: expat\nVersion: 2.10.0-1\n",
        "pure.json": json.dumps({
            "tests": 143, "failures": 0, "errors": 0, "skips": 0,
            "external_attempts": [],
            "downloaded_payload_PGP_XML_parser_or_compiler_executed": False,
        }).encode(),
        "python-config.json": b'{"version":"synthetic","sysconfig":{}}',
    }
    for name in cmp.AUTH_JOURNAL_NAMES - rows.keys():
        rows[name] = b"" if name.endswith(("/stdout", "/stderr")) else b"{}"
    with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT) as tar:
        for name, body in sorted(rows.items()):
            item = tarfile.TarInfo(name)
            item.size = len(body)
            item.mode = 0o600
            item.uid = item.gid = item.mtime = 0
            tar.addfile(item, io.BytesIO(body))
    return stream.getvalue()


class IndependentComparisonTests(unittest.TestCase):
    SHA = "a" * 40
    RUN = 123
    ATTEMPT = 2

    def setUp(self):
        self.tokens = {name: cmp.marker(name, self.SHA, str(self.RUN),
                                        str(self.ATTEMPT)) for name in cmp.SOURCES}
        self.clean_elf = {name: synthetic_elf() for name in cmp.LIBRARIES}
        self.marked_elf = {name: synthetic_elf(self.tokens) for name in cmp.LIBRARIES}
        self.marked_package = synthetic_deb([
            (name, body) for name, body in self.marked_elf.items()
        ])
        self.bodies = {
            "libexpat1_2.10.0-1+pamolive5_amd64.deb": synthetic_deb([
                (name, body) for name, body in self.clean_elf.items()
            ]),
            "libexpat1-dev_2.10.0-1+pamolive5_amd64.deb": b"sdk-synthetic",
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
            GITHUB_EVENT_NAME="push",
            product_qualified=False, publication_authorized=False,
        )
        return json.dumps(row).encode()

    def fixture(self):
        packages = pkg.canonical_package_tar(self.bodies)
        evidence = make_tar({"build/packages.tar": packages})
        log = b"synthetic-independent-build\n"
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
            "authentication-status.json": b'{"frontend_exit":0,"product_qualified":false}',
            "authentication-cleanup.json": json.dumps({
                "schema": "pamolive.expat-authentication-cleanup/1",
                "state": "REMOVED_ACKNOWLEDGED_CID", "oom_killed": False,
                "child_exit": 0, "running_before_cleanup": False,
                "product_qualified": False,
            }).encode(),
            "authentication-journals.tar": make_auth_tar(),
        })
        b.update({
            "run.json": self.run_row("expat4-independent"),
            "committed-context.json": self.context,
            "inputs.sha256": self.inputs,
            "toolchain.txt": cmp.TOOLCHAIN_PIN,
            "full-packages.txt": b"synthetic-package\t1.0\n",
            "binaries.sha256": binaries,
            "packages.tar": packages,
            "causal-probe.json": json.dumps({
                "schema": "pamolive.expat-causal-differential/1",
                "revision": self.SHA, "run_id": self.RUN,
                "run_attempt": self.ATTEMPT,
                "source_post_sha256": {
                    name: expected for name, (_, expected) in cmp.SOURCES.items()
                },
                "marker_sha256": {
                    name: pkg.digest(cmp.marker(name, self.SHA,
                                                str(self.RUN), str(self.ATTEMPT)))
                    for name in cmp.SOURCES
                },
                "clean_package_sha256": pkg.digest(self.bodies[
                    "libexpat1_2.10.0-1+pamolive5_amd64.deb"]),
                "marked_package_sha256": pkg.digest(self.marked_package),
                "clean_elf_sha256": {name: pkg.digest(body)
                                     for name, body in self.clean_elf.items()},
                "marked_elf_sha256": {name: pkg.digest(body)
                                      for name, body in self.marked_elf.items()},
                "clean_export_sha256": pkg.digest(packages),
                "source_files_compiled_observed": True,
                "source_to_binary_proved": False, "product_qualified": False,
                "authorizes_exception": False, "publication_authorized": False,
            }).encode(),
            "causal-libexpat.so": self.marked_elf["libexpat.so.1.13.1"],
            "causal-libexpatw.so": self.marked_elf["libexpatw.so.1.13.1"],
            cmp.MARKED_EXPORT: self.marked_package,
            "independent.log": log,
            "build-status.json": json.dumps({
                "schema": "pamolive.expat-independent-build-status/1",
                "build_succeeded": True, "frontend_exit": 0,
                "log_bytes": len(log), "log_over_budget": False,
                "product_qualified": False,
            }).encode(),
            "cleanup.json": json.dumps({
                "schema": "pamolive.expat-independent-cleanup/1",
                "state": "REMOVED_ACKNOWLEDGED_CID", "oom_killed": False,
                "child_exit": 0, "running_before_cleanup": False,
                "product_qualified": False,
            }).encode(),
        })
        for rows, receipt, mode, names in (
            (a, "authentication-snapshot.json", "authentication",
             ("toolchain.txt", "full-packages.txt", "binaries.sha256",
              "authentication-journals.tar")),
            (b, "snapshot.json", "independent",
             ("toolchain.txt", "full-packages.txt", "binaries.sha256",
              "packages.tar", "causal-probe.json", "causal-libexpat.so",
              "causal-libexpatw.so", cmp.MARKED_EXPORT)),
        ):
            rows[receipt] = json.dumps({
                "schema": "pamolive.expat-container-snapshot/1", "mode": mode,
                "state": "FROZEN_AFTER_ACKNOWLEDGED_REMOVAL", "frontend_exit": 0,
                "files": {name: {"bytes": len(rows[name]), "sha256": pkg.digest(rows[name])}
                          for name in names}, "product_qualified": False,
            }).encode()
        return a, b

    @staticmethod
    def update_snapshot(rows, name):
        snapshot = json.loads(rows["snapshot.json"])
        snapshot["files"][name] = {
            "bytes": len(rows[name]), "sha256": pkg.digest(rows[name]),
        }
        rows["snapshot.json"] = json.dumps(snapshot).encode()

    def test_marked_package_and_exported_elf_must_agree(self):
        a, b = self.fixture()
        marked = synthetic_deb([
            (cmp.LIBRARIES[0], self.clean_elf[cmp.LIBRARIES[0]]),
            (cmp.LIBRARIES[1], self.marked_elf[cmp.LIBRARIES[1]]),
        ])
        changed = dict(b)
        changed[cmp.MARKED_EXPORT] = marked
        row = json.loads(changed["causal-probe.json"])
        row["marked_package_sha256"] = pkg.digest(marked)
        changed["causal-probe.json"] = json.dumps(row).encode()
        self.update_snapshot(changed, cmp.MARKED_EXPORT)
        self.update_snapshot(changed, "causal-probe.json")
        with self.assertRaisesRegex(ValueError,
                                    "causal_receipt_marked_package_elf_binding"):
            self.compare_rows(a, changed)

        changed = dict(b)
        altered_elf = bytearray(self.marked_elf[cmp.LIBRARIES[0]])
        altered_elf[704] ^= 1
        changed["causal-libexpat.so"] = bytes(altered_elf)
        row = json.loads(changed["causal-probe.json"])
        row["marked_elf_sha256"][cmp.LIBRARIES[0]] = pkg.digest(
            changed["causal-libexpat.so"])
        changed["causal-probe.json"] = json.dumps(row).encode()
        self.update_snapshot(changed, "causal-libexpat.so")
        self.update_snapshot(changed, "causal-probe.json")
        with self.assertRaisesRegex(ValueError,
                                    "causal_receipt_marked_package_elf_binding"):
            self.compare_rows(a, changed)

    def test_marked_package_missing_malformed_duplicate_or_oversize_refused(self):
        a, b = self.fixture()
        changed = dict(b)
        del changed[cmp.MARKED_EXPORT]
        with self.assertRaises(ValueError):
            self.compare_rows(a, changed)
        for marked in (
            b"not-a-package",
            synthetic_deb([
                (cmp.LIBRARIES[0], self.marked_elf[cmp.LIBRARIES[0]]),
                (cmp.LIBRARIES[0], self.marked_elf[cmp.LIBRARIES[0]]),
                (cmp.LIBRARIES[1], self.marked_elf[cmp.LIBRARIES[1]]),
            ]),
            b"!<arch>\n" + b"x" * (1024**2),
        ):
            with self.subTest(length=len(marked)):
                changed = dict(b)
                changed[cmp.MARKED_EXPORT] = marked
                row = json.loads(changed["causal-probe.json"])
                row["marked_package_sha256"] = pkg.digest(marked)
                changed["causal-probe.json"] = json.dumps(row).encode()
                self.update_snapshot(changed, cmp.MARKED_EXPORT)
                self.update_snapshot(changed, "causal-probe.json")
                with self.assertRaises(ValueError):
                    self.compare_rows(a, changed)

    def test_marked_diagnostic_cannot_enter_clean_packages_tar(self):
        a, b = self.fixture()
        changed = dict(b)
        changed["packages.tar"] = make_tar({
            **self.bodies, cmp.MARKED_EXPORT: self.marked_package,
        })
        self.update_snapshot(changed, "packages.tar")
        with self.assertRaises(ValueError):
            self.compare_rows(a, changed)

    def test_snapshot_receipt_substitution_and_missing_refused(self):
        a, b = self.fixture()
        for rows, name in ((a, "authentication-snapshot.json"),
                           (b, "snapshot.json")):
            with self.subTest(name=name):
                changed = dict(rows)
                changed[name] = b'{"state":"FROZEN_AFTER_ACKNOWLEDGED_REMOVAL"}'
                with self.assertRaises(ValueError):
                    self.compare_rows(changed if rows is a else a,
                                      changed if rows is b else b)
        changed = dict(b)
        changed["packages.tar"] = b"substituted"
        with self.assertRaises(ValueError):
            self.compare_rows(a, changed)

    def test_forged_causal_receipt_cannot_promote_or_swap_clean_package(self):
        a, b = self.fixture()
        receipt = self.compare_rows(a, b)
        self.assertTrue(receipt["source_files_compiled_observed"])
        self.assertTrue(receipt["marked_package_payload_reverified"])
        self.assertEqual(receipt["schema"],
                         "pamolive.expat-independent-byte-compare/2")
        self.assertFalse(receipt["source_to_binary_proved"])
        for field, value in (
            ("source_to_binary_proved", True),
            ("publication_authorized", True),
            ("clean_package_sha256", "0" * 64),
            ("clean_export_sha256", "0" * 64),
            ("run_attempt", 3),
            ("source_files_compiled_observed", False),
        ):
            with self.subTest(field=field):
                changed = dict(b)
                row = json.loads(changed["causal-probe.json"])
                row[field] = value
                changed["causal-probe.json"] = json.dumps(row).encode()
                snapshot = json.loads(changed["snapshot.json"])
                snapshot["files"]["causal-probe.json"] = {
                    "bytes": len(changed["causal-probe.json"]),
                    "sha256": pkg.digest(changed["causal-probe.json"]),
                }
                changed["snapshot.json"] = json.dumps(snapshot).encode()
                with self.assertRaisesRegex(ValueError, "causal_receipt_"):
                    self.compare_rows(a, changed)

    def test_authentication_cleanup_and_journal_closure_refused(self):
        a, b = self.fixture()
        for changed in (
            {**a, "authentication-cleanup.json": b'{"state":"UNKNOWN"}'},
            {**a, "authentication-journals.tar": make_tar({
                "inputs/private.asc": b"synthetic-private-input",
            })},
        ):
            # Keep the snapshot hash consistent to test the independent guards.
            row = json.loads(changed["authentication-snapshot.json"])
            body = changed["authentication-journals.tar"]
            row["files"]["authentication-journals.tar"] = {
                "bytes": len(body), "sha256": pkg.digest(body),
            }
            changed["authentication-snapshot.json"] = json.dumps(row).encode()
            with self.assertRaises(ValueError):
                self.compare_rows(changed, b)

    def compare_rows(self, a, b, *, first_id=41, second_id=42, attempt=ATTEMPT,
                     first_digest=None, second_digest=None,
                     expected_ref="refs/heads/agent/expat4-linux-qualification",
                     expected_event="push"):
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
            expected_ref=expected_ref, expected_event=expected_event,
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

    def test_short_read_branch_is_scoped_and_still_diagnostic_only(self):
        a, b = self.fixture()
        for ref in (
            "refs/heads/agent/expat-139881-backport",
            "refs/heads/agent/expat-sealed-context",
            "refs/heads/agent/expat-deb-attestation",
        ):
            with self.subTest(ref=ref):
                first, second = dict(a), dict(b)
                for rows in (first, second):
                    receipt = json.loads(rows["run.json"])
                    receipt["GITHUB_REF"] = ref
                    rows["run.json"] = json.dumps(receipt).encode()
                result = self.compare_rows(first, second, expected_ref=ref)
                self.assertTrue(result["byte_equal"])
                self.assertFalse(result["product_qualified"])
                self.assertFalse(result["publication_authorized"])

    def test_manual_main_run_is_diagnostic_and_ref_event_cannot_be_swapped(self):
        a, b = self.fixture()
        def main_dispatch(rows):
            changed = dict(rows)
            receipt = json.loads(changed["run.json"])
            receipt["GITHUB_REF"] = "refs/heads/main"
            receipt["GITHUB_EVENT_NAME"] = "workflow_dispatch"
            changed["run.json"] = json.dumps(receipt).encode()
            return changed

        main_a, main_b = main_dispatch(a), main_dispatch(b)
        result = self.compare_rows(main_a, main_b,
                                   expected_ref="refs/heads/main",
                                   expected_event="workflow_dispatch")
        self.assertTrue(result["byte_equal"])
        self.assertFalse(result["source_to_binary_proved"])
        self.assertFalse(result["product_qualified"])
        for ref, event in (
            ("refs/heads/main", "push"),
            ("refs/heads/agent/expat4-linux-qualification", "workflow_dispatch"),
            ("refs/heads/attacker", "workflow_dispatch"),
        ):
            with self.assertRaises(ValueError):
                self.compare_rows(main_a, main_b, expected_ref=ref,
                                  expected_event=event)
        pushed = dict(main_a)
        receipt = json.loads(pushed["run.json"])
        receipt["GITHUB_EVENT_NAME"] = "push"
        pushed["run.json"] = json.dumps(receipt).encode()
        with self.assertRaisesRegex(ValueError, "controller_event_ref"):
            self.compare_rows(pushed, main_b, expected_ref="refs/heads/main",
                              expected_event="push")

    def test_candidate_dispatch_is_diagnostic_and_push_is_refused(self):
        branch = "refs/heads/agent/expat-causal-proof-20261209"
        a, b = self.fixture()

        def candidate(rows, event):
            changed = dict(rows)
            receipt = json.loads(changed["run.json"])
            receipt["GITHUB_REF"] = branch
            receipt["GITHUB_EVENT_NAME"] = event
            changed["run.json"] = json.dumps(receipt).encode()
            return changed

        manual_a = candidate(a, "workflow_dispatch")
        manual_b = candidate(b, "workflow_dispatch")
        result = self.compare_rows(manual_a, manual_b,
                                   expected_ref=branch,
                                   expected_event="workflow_dispatch")
        self.assertTrue(result["byte_equal"])
        for key in ("source_to_binary_proved", "product_qualified",
                    "fixed4_admitted", "publication_authorized"):
            self.assertFalse(result[key])

        with self.assertRaisesRegex(ValueError, "controller_event_ref"):
            self.compare_rows(candidate(a, "push"), candidate(b, "push"),
                              expected_ref=branch, expected_event="push")
        with self.assertRaisesRegex(ValueError, "artifact_run_receipt"):
            self.compare_rows(manual_a, manual_b, expected_ref="refs/heads/main",
                              expected_event="workflow_dispatch")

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
                        {name: body for name, body in b.items() if name != "independent.log"},
                        {name: body for name, body in b.items() if name != "cleanup.json"},
                        {**b, "binaries.sha256": b"other\n"},
                        {**b, "full-packages.txt": b"other\n"},
                        {**b, "toolchain.txt": b"other\n"}):
            with self.subTest(changed=set(changed)), self.assertRaises(ValueError):
                self.compare_rows(a, changed)

    def test_failed_or_unknown_second_build_diagnostics_never_qualify(self):
        a, b = self.fixture()
        for changed in (
            {**b, "build-status.json": b'{"build_succeeded":false,"frontend_exit":1}'},
            {**b, "cleanup.json": b'{"state":"UNKNOWN","product_qualified":false}'},
            {**b, "cleanup.json": b'{"schema":"pamolive.expat-independent-cleanup/1",'
                                    b'"state":"REMOVED_ACKNOWLEDGED_CID",'
                                    b'"oom_killed":true,"child_exit":137,'
                                    b'"running_before_cleanup":false,'
                                    b'"product_qualified":false}'},
            {**b, "independent.log": b"changed-log\n"},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.compare_rows(a, changed)

    def test_equal_but_malformed_binary_inventory_refused(self):
        a, b = self.fixture()
        for value in (b"", b"0" * 64 + b"  /usr/bin/gcc\n",
                      a["binaries.sha256"].replace(b"/usr/bin/gcc", b"/usr/bin/evil")):
            with self.subTest(value=value[:32]), self.assertRaises(ValueError):
                self.compare_rows({**a, "binaries.sha256": value},
                                  {**b, "binaries.sha256": value})

    def test_exact_libexec_cc1_inventory_accepted_and_old_lib_path_refused(self):
        a, b = self.fixture()
        current = b"/usr/libexec/gcc/x86_64-linux-gnu/14/cc1"
        old = b"/usr/lib/gcc/x86_64-linux-gnu/14/cc1"
        self.assertIn(current, a["binaries.sha256"])
        self.assertNotIn(old, a["binaries.sha256"])
        cmp.binary_inventory(a["binaries.sha256"])
        self.assertTrue(self.compare_rows(a, b)["byte_equal"])
        with self.assertRaisesRegex(ValueError, "binary_inventory_identity"):
            cmp.binary_inventory(a["binaries.sha256"].replace(current, old))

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

    def test_duplicate_keys_in_nested_context_run_and_status_refused(self):
        a, b = self.fixture()
        altered_context = self.context.replace(
            b'"recipe_bound":false', b'"recipe_bound":true,"recipe_bound":false'
        )
        with self.assertRaisesRegex(ValueError, "json_duplicate_key"):
            cmp.recipe_binding(altered_context, self.inputs, self.SHA)
        altered_run = a["run.json"].replace(
            b'"GITHUB_JOB": "expat4-linux"',
            b'"GITHUB_JOB": "expat4-independent", "GITHUB_JOB": "expat4-linux"',
        )
        with self.assertRaisesRegex(ValueError, "json_duplicate_key"):
            self.compare_rows({**a, "run.json": altered_run}, b)
        altered_status = (
            b'{"build_succeeded":false,"build_succeeded":true,'
            b'"product_qualified":false}'
        )
        with self.assertRaisesRegex(ValueError, "json_duplicate_key"):
            self.compare_rows(a, {**b, "build-status.json": altered_status})

    def test_cli_metadata_parser_refuses_nested_duplicates_and_nonfinite(self):
        valid = b'{"id":41,"workflow_run":{"id":123,"head_sha":"synthetic"}}'
        self.assertEqual(cmp.strict_json(valid)["workflow_run"]["id"], 123)
        for raw in (
            b'{"id":41,"id":42}',
            b'{"id":41,"\\u0069d":42}',
            b'{"workflow_run":{"id":123,"id":456}}',
            b'{"id":NaN}', b'{"id":Infinity}', b'{"id":-Infinity}',
            b'{"id":1e999}', b'{"size_in_bytes":0.5}',
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                cmp.strict_json(raw)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "artifact-meta.json"
            path.write_bytes(valid)
            self.assertEqual(cmp.cli_metadata(path)["id"], 41)
            for raw in (b'{"id":41,"id":42}',
                        b'{"workflow_run":{"id":123,"id":456}}',
                        b'{"id":NaN}', b'{"size_in_bytes":1e999}'):
                path.write_bytes(raw)
                with self.subTest(cli_raw=raw), self.assertRaises(ValueError):
                    cmp.cli_metadata(path)


if __name__ == "__main__":
    unittest.main()
