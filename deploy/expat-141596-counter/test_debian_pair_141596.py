"""Pure contracts for the private Debian pair, without package builds."""

import contextlib
import inspect
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "expat-remediation"))

import build_debian  # noqa: E402
import debian_pair_141596 as pair  # noqa: E402
import new_advisory_candidate as recent  # noqa: E402
import verify_debian_pair_141596 as verifier  # noqa: E402


def trees():
    red = {f"synthetic/file-{index:03d}.txt": "file:" + "a" * 64
           for index in range(100)}
    green = red.copy()
    for name, pins in recent.PATCH_STEPS[2]["files"].items():
        red[name] = "file:" + pins["pre_sha256"]
        green[name] = "file:" + pins["post_sha256"]
    return red, green


def role(role):
    libraries = {
        name: {"path": "/expat-packages/installed/usr/lib/x86_64-linux-gnu/"
                + ("libexpat" if name == "narrow" else "libexpatw")
                + ".so.1.13.1", "sha256": ("a" if role == "red" else "b") * 64}
        for name in ("narrow", "wide")
    }
    observations = []
    for name in ("narrow", "wide"):
        difference = "parser status or error mismatch"
        stderr = f"CVE-2026-141596 wellformed: {difference}"
        row = {"variant": name, "library_path": libraries[name]["path"],
               "library_sha256": libraries[name]["sha256"],
               "binary_sha256": "d" * 64,
               "process": {"spawn_attempted": True, "pid": 101,
                           "exception_type": None, "killed_owned_child": False,
                           "owned_child_reaped": True, "drains_complete": True,
                           "cleanup_exception_type": None,
                           "stdout_bytes": 0 if role == "red" else 100,
                           "stderr_bytes": len(stderr) + 1 if role == "red" else 0,
                           "returncode": 1 if role == "red" else 0,
                           "reason": "nonzero_exit" if role == "red" else None}}
        if role == "red":
            row |= {"case": "wellformed", "difference": difference,
                    "oracle_stderr": stderr}
        else:
            row |= {"cases": verifier.EXPECTED,
                    "oracle_library_path": libraries[name]["path"]}
        observations.append(row)
    return {"schema": verifier.SCHEMA, "role": role,
            "builder": "build_debian.build_package",
            "source_path": verifier.SOURCE_PATH,
            "authenticated_materials": True,
            "patch_1545_sha256": recent.PATCH_STEPS[2]["sha256"],
            "patch_1545_applied": role == "green",
            "red_changelog_reuses_production_seven_patch_text": role == "red",
            "package_sha256": {"libexpat1": ("1" if role == "red" else "2") * 64,
                               "libexpat1-dev": ("3" if role == "red" else "4") * 64},
            "libraries": libraries, "observations": observations,
            "oracle_sha256": "e" * 64,
            "diagnostic_only": True, "source_to_binary_proved": False,
            "product_qualified": False, "advisory_admitted": False,
            "publication_authorized": False}


class DebianPairContracts(unittest.TestCase):
    def test_oracle_linker_argv_uses_debian_library_stems(self):
        root = Path("/synthetic")
        installed = root / "installed"
        directory = installed / "usr/lib/x86_64-linux-gnu"
        for variant, library in (("narrow", "-lexpat"), ("wide", "-lexpatw")):
            binary = root / ("debian-oracle-" + variant)
            expected = ["/usr/bin/gcc", "-std=c11", "-O1", "-Wall", "-Wextra",
                        "-Werror"]
            if variant == "wide":
                expected.append("-DXML_UNICODE")
            expected += ["-I" + str(installed / "usr/include"),
                         "-I" + str(installed / "usr/include/x86_64-linux-gnu"),
                         str(pair.counter.ORACLE), "-o", str(binary),
                         "-L" + str(directory), "-Wl,--disable-new-dtags",
                         "-Wl,-rpath," + str(directory), "-Wl,-z,now",
                         library, "-ldl"]
            self.assertEqual(pair.oracle_compile_args(installed, directory,
                                                      binary, variant), expected)

    def test_compiler_failure_emits_only_bounded_sanitized_tail(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            log = root / "narrow-compile"
            self.assertEqual(pair.compiler_failure_diagnostic(log), "unavailable")
            log.mkdir()
            (log / "stderr").write_bytes(b"A" * 2000 + b"\x00\x1b public GCC error\n")
            diagnostic = pair.compiler_failure_diagnostic(log)
            self.assertLessEqual(len(diagnostic), 1024)
            self.assertIn("public GCC error", diagnostic)
            self.assertNotIn("\x00", diagnostic)
            self.assertNotIn("\x1b", diagnostic)
            with (
                mock.patch.object(pair, "library_row", return_value=(root, root / "fake.so")),
                mock.patch.object(pair, "command",
                                  side_effect=ValueError("child_failed_or_unknown")),
            ):
                emitted = io.StringIO()
                with contextlib.redirect_stderr(emitted):
                    with self.assertRaises(SystemExit) as stopped:
                        pair.build_oracle(root, root, "narrow")
            self.assertEqual(stopped.exception.code, 1)
            self.assertIn("debian_pair_gcc_failure variant=narrow", emitted.getvalue())
            self.assertIn("public GCC error", emitted.getvalue())
            self.assertLessEqual(len(emitted.getvalue()), 1200)
            self.assertTrue(emitted.getvalue().splitlines()[-1].startswith(
                "debian_pair_gcc_failure variant=narrow diagnostic="))
            self.assertNotIn("Traceback", emitted.getvalue())

    def test_debian_source_tree_accepts_regular_file_larger_than_oracle_budget(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for index in range(100):
                (root / f"file-{index:03d}").write_bytes(b"x")
            large = root / "large.xml"
            with large.open("wb") as stream:
                stream.truncate(8 * 1024**2 + 1)
            tree = pair.debian_tree_digest(root)
            self.assertEqual(len(tree), 101)
            self.assertEqual(tree["large.xml"], "file:" + verifier.digest(large.read_bytes()))

    def test_debian_source_tree_fails_closed_at_file_and_total_bounds(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for index in range(100):
                (root / f"file-{index:03d}").write_bytes(b"x")
            huge = root / "large.xml"
            with huge.open("wb") as stream:
                stream.truncate(pair.MAX_SOURCE_FILE_BYTES + 1)
            with self.assertRaisesRegex(ValueError, "debian_pair_tree_file_budget"):
                pair.debian_tree_digest(root)
            huge.write_bytes(b"x" * 1025)
            with mock.patch.object(pair, "MAX_SOURCE_TOTAL_BYTES", 1024):
                with self.assertRaisesRegex(ValueError, "debian_pair_tree_total_budget"):
                    pair.debian_tree_digest(root)

    def test_debian_source_tree_refuses_more_than_bounded_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for index in range(101):
                (root / f"file-{index:03d}").write_bytes(b"x")
            with mock.patch.object(pair, "MAX_SOURCE_NODES", 100):
                with self.assertRaisesRegex(ValueError, "debian_pair_tree_count"):
                    pair.debian_tree_digest(root)

    def test_shared_changelog_keeps_production_bytes_and_call_order(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder) / "debian"
            directory.mkdir()
            changelog = directory / "changelog"
            changelog.write_bytes(b"expat (2.10.0-1) trixie; urgency=medium\n")
            build_debian.write_local_changelog(Path(folder))
            expected = (
                b"expat (2.10.0-1+pamolive5) trixie; urgency=high\n\n"
                b"  * Local reconstruction of authenticated 2.10.0 plus seven explicit "
                b"security backports.\n\n"
                b" -- PamOlive Build <build@example.invalid>  Sun, 06 Dec 2026 00:00:00 +0000\n\n"
                b"expat (2.10.0-1) trixie; urgency=medium\n"
            )
            self.assertEqual(changelog.read_bytes(), expected)
        source = inspect.getsource(build_debian.main)
        self.assertLess(source.index("apply_short_read_backport("),
                        source.index("write_local_changelog(source)"))
        self.assertLess(source.index("write_local_changelog(source)"),
                        source.index("build_package(source,"))
        self.assertIn("build_debian.write_local_changelog(source)",
                      inspect.getsource(pair.prepare_source))
        self.assertIn("build_debian.build_package(source, package_build_log)",
                      inspect.getsource(pair.build_role))

    def test_only_pinned_patch_targets_differ(self):
        red, green = trees()
        result = verifier.compare_trees(red, green)
        self.assertEqual(result["changed"], sorted(verifier.DIFFERENCES))
        self.assertEqual(result["files"], 103)
        green["synthetic/file-000.txt"] = "file:" + "b" * 64
        with self.assertRaisesRegex(ValueError, "pair_source_only_1545"):
            verifier.compare_trees(red, green)

    def test_patch_preimage_and_missing_tree_are_rejected(self):
        red, green = trees()
        red["expat/lib/xmlparse.c"] = "file:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "pair_source_target_pin"):
            verifier.compare_trees(red, green)
        red, green = trees()
        del green["synthetic/file-000.txt"]
        with self.assertRaisesRegex(ValueError, "pair_source_tree_closure"):
            verifier.compare_trees(red, green)

    def test_role_rejects_authority_and_library_substitution(self):
        row = role("green")
        verifier.verify_role(row, "green")
        row["publication_authorized"] = True
        with self.assertRaisesRegex(ValueError, "pair_authority"):
            verifier.verify_role(row, "green")
        row = role("green")
        row["observations"][0]["library_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "pair_observation_library"):
            verifier.verify_role(row, "green")

    def test_green_oracle_accepts_only_canonical_or_matching_soname_alias(self):
        row = role("green")
        aliases = {
            "narrow": "/expat-packages/installed/usr/lib/x86_64-linux-gnu/libexpat.so.1",
            "wide": "/expat-packages/installed/usr/lib/x86_64-linux-gnu/libexpatw.so.1",
        }
        for observation in row["observations"]:
            observation["oracle_library_path"] = aliases[observation["variant"]]
        verifier.verify_role(row, "green")
        row["observations"][0]["oracle_library_path"] = aliases["wide"]
        with self.assertRaisesRegex(ValueError, "pair_green_semantics"):
            verifier.verify_role(row, "green")
        row["observations"][0]["oracle_library_path"] = "/attacker/libexpat.so.1"
        with self.assertRaisesRegex(ValueError, "pair_green_semantics"):
            verifier.verify_role(row, "green")

    def test_red_stderr_must_match_case_difference_and_process_bytes(self):
        row = role("red")
        verifier.verify_role(row, "red")
        item = row["observations"][0]
        del item["oracle_stderr"]
        with self.assertRaisesRegex(ValueError, "pair_red_semantics"):
            verifier.verify_role(row, "red")
        item["oracle_stderr"] = "CVE-2026-141596 malformed: parser status or error mismatch"
        with self.assertRaisesRegex(ValueError, "pair_red_semantics"):
            verifier.verify_role(row, "red")
        item["oracle_stderr"] = "CVE-2026-141596 wellformed: parser status or error mismatch"
        item["process"]["stderr_bytes"] = 0
        with self.assertRaisesRegex(ValueError, "pair_red_semantics"):
            verifier.verify_role(row, "red")

    def test_observation_rejects_missing_binary_identity_or_incomplete_process(self):
        row = role("green")
        del row["observations"][0]["binary_sha256"]
        with self.assertRaisesRegex(ValueError, "pair_observation_library"):
            verifier.verify_role(row, "green")
        row = role("green")
        row["observations"][0]["process"]["cleanup_exception_type"] = "OSError"
        with self.assertRaisesRegex(ValueError, "pair_process_incomplete"):
            verifier.verify_role(row, "green")

    def test_green_package_bytes_and_elf_hash_must_match(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            names = ("libexpat1", "libexpat1-dev")
            row = role("green")
            for name in names:
                body = ("synthetic-" + name).encode()
                (root / f"{name}_{build_debian.VERSION}_amd64.deb").write_bytes(body)
                row["package_sha256"][name] = verifier.digest(body)
            runtime = {}
            sdk = {}
            for base in ("libexpat", "libexpatw"):
                target = base + ".so.1.13.1"
                runtime[verifier.ELF_DIR + target] = {
                    "type": "file", "sha256": "b" * 64}
                runtime[verifier.ELF_DIR + base + ".so.1"] = {
                    "type": "symlink", "target": target}
                sdk[verifier.ELF_DIR + base + ".so"] = {
                    "type": "symlink", "target": target}
            with mock.patch.object(verifier, "package", side_effect=[runtime, sdk,
                                                                      runtime, sdk]):
                verifier.verify_green_packages(row, root)
                row["libraries"]["wide"]["sha256"] = "c" * 64
                with self.assertRaisesRegex(ValueError, "pair_green_elf_bytes"):
                    verifier.verify_green_packages(row, root)

    def test_receipt_rejects_duplicate_keys_and_large_input(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "receipt.json"
            path.write_text('{"schema":"' + verifier.SCHEMA + '","role":1,"role":2}')
            with self.assertRaisesRegex(ValueError, "pair_duplicate_json_key"):
                verifier.load_receipt(path)
            path.write_bytes(b" " * (256 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "pair_receipt_budget"):
                verifier.load_receipt(path)

    def test_workflow_never_exports_red_packages_or_changes_scan_policy(self):
        workflow = (HERE.parents[1] / ".github/workflows/expat-141596-debian-pair.yml")
        body = workflow.read_text(encoding="utf-8")
        self.assertIn("--network none", body)
        self.assertIn("for role in red green; do", body)
        self.assertIn("--tmpfs \"/expat-packages:", body)
        self.assertNotIn("docker push", body)
        self.assertNotIn("--privileged", body)
        artifact = body.split("      - uses: actions/upload-artifact@", 1)[1]
        self.assertIn("${{ env.EVIDENCE }}/red/red.json", artifact)
        self.assertIn("${{ env.EVIDENCE }}/green/libexpat1_", artifact)
        self.assertNotIn("${{ env.EVIDENCE }}/red/libexpat1_", artifact)


if __name__ == "__main__":
    unittest.main()
