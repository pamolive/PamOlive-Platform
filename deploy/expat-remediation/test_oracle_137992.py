"""Pure guards for the test-only CVE-2026-137992 native oracle."""

import io
import re
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from xml.parsers import expat

import new_advisory_candidate as candidate
import oracle_137992 as oracle
from common import sha


def result(n, highwater):
    return {"n": n, "highwater": highwater, "elements": 1, "attributes": 0}


class Oracle137992Tests(unittest.TestCase):
    def test_synthetic_dtd_fixture_parses_in_streaming_chunks(self):
        source = (oracle.HERE / "expat_137992_oracle.c").read_text(encoding="utf-8")
        parts = re.findall(r'parse\(parser, "([^"\\]+)", [01]\);', source)
        self.assertEqual(len(parts), 3)
        invalid = parts[1].replace(" CDATA", "")
        self.assertNotEqual(invalid, parts[1])
        broken = expat.ParserCreate()
        broken.Parse(parts[0], False)
        with self.assertRaises(expat.ExpatError):
            broken.Parse(invalid, False)
        for n in (16, 256):
            with self.subTest(n=n):
                seen = []
                parser = expat.ParserCreate()
                parser.StartElementHandler = lambda name, attrs: seen.append((name, attrs))
                parser.Parse(parts[0], False)
                for _ in range(n):
                    parser.Parse(parts[1], False)
                parser.Parse(parts[2], True)
                self.assertEqual(seen, [("r", {})])

    def test_mount_preflight_requires_separate_exec_work_and_noexec_receipts(self):
        def verify(output_flags=14, work_flags=6, output_blocks=128,
                   work_blocks=384, same_device=False):
            mounts = {"receipts": SimpleNamespace(f_flag=output_flags,
                                                   f_blocks=output_blocks,
                                                   f_frsize=1024**2),
                      "work": SimpleNamespace(f_flag=work_flags,
                                               f_blocks=work_blocks,
                                               f_frsize=1024**2)}
            with mock.patch.object(oracle.os, "name", "posix"), mock.patch.multiple(
                oracle.os, ST_RDONLY=1, ST_NOSUID=2, ST_NODEV=4,
                ST_NOEXEC=8, create=True
            ), mock.patch.object(oracle.os, "statvfs", side_effect=mounts.get,
                                 create=True), mock.patch.object(
                                     oracle.os, "stat", side_effect=lambda path:
                                     SimpleNamespace(st_dev=1 if path == "receipts"
                                                     or same_device else 2)):
                return oracle.verified_mounts("receipts", "work")

        receipt = verify()
        self.assertTrue(receipt["output"]["noexec"])
        self.assertFalse(receipt["workspace"]["noexec"])
        self.assertTrue(receipt["separate_device"])
        for kwargs in ({"output_flags": 6}, {"work_flags": 14},
                       {"work_flags": 2}, {"output_blocks": 129},
                       {"work_blocks": 385}, {"same_device": True}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(
                ValueError, "oracle_mount_policy"
            ):
                verify(**kwargs)

    def test_upstream_archive_has_configure_and_rejects_bad_members(self):
        def archive(*, configure=True, alias=False):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
                for n in range(100):
                    name = f"expat-2.10.0/{'configure' if n == 0 else f'file-{n}'}"
                    if n == 0 and not configure:
                        name = "expat-2.10.0/not-configure"
                    row = tarfile.TarInfo(name)
                    body = b"#!/bin/sh\n" if n == 0 else b"same"
                    row.size, row.mode = len(body), 0o755 if n == 0 else 0o644
                    if n == 1 and alias:
                        row.type, row.linkname, row.size = tarfile.SYMTYPE, "outside", 0
                        tar.addfile(row)
                    else:
                        tar.addfile(row, io.BytesIO(body))
            return buffer.getvalue()

        good = archive()
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            candidate, "RELEASE_SHA256", sha(good)
        ):
            source = oracle.extract_upstream(good, Path(temporary) / "before")
            self.assertTrue((source / "configure").is_file())
            self.assertEqual(len([p for p in source.iterdir() if p.is_file()]), 100)
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            candidate, "RELEASE_SHA256", sha(good)
        ):
            with self.assertRaisesRegex(ValueError, "oracle_release_pin"):
                oracle.extract_upstream(good + b"mutation", Path(temporary) / "bad")
        for raw, error in ((archive(configure=False), "oracle_configure_missing"),
                           (archive(alias=True), "oracle_tar_type")):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as temporary:
                with mock.patch.object(candidate, "RELEASE_SHA256", sha(raw)):
                    with self.assertRaisesRegex(ValueError, error):
                        oracle.extract_upstream(raw, Path(temporary) / "bad")

    def test_exact_pinned_patch_is_the_only_transformation(self):
        before = b"one\ntwo\n"
        after = b"one\nthree\n"
        patch = (b"--- a/expat/lib/xmlparse.c\n+++ b/expat/lib/xmlparse.c\n"
                 b"@@ -2,1 +2,1 @@\n-two\n+three\n")
        step = {"name": oracle.PATCH, "sha256": sha(patch),
                "files": {oracle.TARGET: {"pre_sha256": sha(before),
                                          "post_sha256": sha(after)}}}
        with mock.patch.object(candidate, "PATCH_STEPS", (step,)), mock.patch.dict(
            candidate.PATCHES, {oracle.PATCH: sha(patch)}
        ):
            self.assertEqual(oracle.patched_pair(before, patch), after)
            with self.assertRaisesRegex(ValueError, "oracle_preimage"):
                oracle.patched_pair(before + b"x", patch)
            with self.assertRaisesRegex(ValueError, "oracle_patch_pin"):
                oracle.patched_pair(before, patch + b"x")

    def test_identical_test_only_instrumentation_is_unique(self):
        source = oracle.DEFINITION + b"\nfoo\n" + oracle.INCREMENT + b"\n"
        observed = oracle.instrument(source)
        self.assertIn(oracle.GLOBAL, observed)
        self.assertIn(oracle.COUNT, observed)
        with self.assertRaisesRegex(ValueError, "oracle_instrument_already_present"):
            oracle.instrument(observed)
        with self.assertRaisesRegex(ValueError, "oracle_instrument_anchor"):
            oracle.instrument(source + oracle.INCREMENT)

    def test_build_rechecks_instrumented_source_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / oracle.TARGET
            path.parent.mkdir(parents=True)
            path.write_bytes(b"expected")
            oracle.require_instrumented_source(root, sha(b"expected"))
            path.write_bytes(b"mutated")
            with self.assertRaisesRegex(ValueError, "oracle_build_source_changed"):
                oracle.require_instrumented_source(root, sha(b"expected"))

    def test_exact_source_closure_and_unrelated_mutation_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            before, after = root / "before", root / "after"
            before.mkdir()
            after.mkdir()
            for n in range(99):
                for tree in (before, after):
                    (tree / f"file-{n}").write_bytes(b"same")
            for tree, raw in ((before, b"pre"), (after, b"post")):
                target = tree / oracle.TARGET
                target.parent.mkdir(parents=True)
                target.write_bytes(raw)
            step = {"files": {oracle.TARGET: {"pre_sha256": sha(b"pre"),
                                                      "post_sha256": sha(b"post")}}}
            with mock.patch.object(candidate, "PATCH_STEPS", (step,)):
                self.assertEqual(oracle.source_closure(before, after)["files"], 100)
                (after / "file-0").write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "oracle_only_one_source_delta"):
                    oracle.source_closure(before, after)

    def test_growth_requires_all_cases_and_exact_integer_facts(self):
        rows = {"before": {n: result(n, n) for n in (16, 256)},
                "after": {n: result(n, 1) for n in (16, 256)}}
        self.assertEqual(oracle.validate_results(rows),
                         {"before": [16, 256], "after": [1, 1]})
        rows["after"][256] = result(256, 2)
        with self.assertRaisesRegex(ValueError, "oracle_default_att_growth"):
            oracle.validate_results(rows)
        rows["after"][256] = result(256, True)
        with self.assertRaisesRegex(ValueError, "oracle_case_shape"):
            oracle.validate_results(rows)
        del rows["after"][16]
        with self.assertRaisesRegex(ValueError, "oracle_case_closure"):
            oracle.validate_results(rows)

    def test_build_wires_real_configure_and_capped_compiler(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            expat = root / "source" / "expat"
            expat.mkdir(parents=True)
            (expat / "configure").write_bytes(b"#!/bin/sh\n")
            logs = root / "logs"
            with mock.patch.object(oracle, "bounded_build_command") as invoked:
                oracle.build(root / "source", logs)
                self.assertTrue(logs.is_dir())
                self.assertEqual(invoked.call_count, 3)
                configure, make, compiler = [call.args[0] for call in invoked.call_args_list]
                self.assertEqual(configure[:2], ["/bin/sh", str(expat / "configure")])
                self.assertIn("/bin/sh", oracle.TOOL_PATHS)
                self.assertEqual(make[:2], ["/usr/bin/make", "-j1"])
                self.assertEqual(compiler[0], "/usr/bin/gcc")
                self.assertIn(str(oracle.HERE / "expat_137992_oracle.c"), compiler)
                self.assertEqual([call.kwargs["seconds"] for call in invoked.call_args_list],
                                 [120, 300, 60])
                self.assertEqual([call.kwargs["cap"] for call in invoked.call_args_list],
                                 [2 * 1024**2, 8 * 1024**2, 2 * 1024**2])
                self.assertTrue(all(call.args[2].parent == logs
                                    for call in invoked.call_args_list))

    def test_prlimit_bounds_compiler_and_refuses_unbounded_budget(self):
        with mock.patch.object(oracle, "command", return_value=b"") as invoked:
            oracle.bounded_build_command(["/usr/bin/gcc", "-v"], Path("/private"),
                                         Path("/private/log"), seconds=60, cap=16384)
            args = invoked.call_args.args[0]
            self.assertEqual(args[:4], ["/usr/bin/prlimit",
                                        f"--as={oracle.BUILD_AS_BYTES}", "--cpu=60", "--"])
            self.assertEqual(args[4:], ["/usr/bin/gcc", "-v"])
            self.assertEqual(invoked.call_args.kwargs["seconds"], 60)
            self.assertEqual(invoked.call_args.kwargs["cap"], 16384)
            self.assertEqual(invoked.call_args.kwargs["env"]["UBSAN_OPTIONS"],
                             "halt_on_error=1:print_stacktrace=0")
            with self.assertRaisesRegex(ValueError, "oracle_command_budget"):
                oracle.bounded_build_command(["/usr/bin/gcc"], Path("/private"),
                                             Path("/private/log2"), seconds=301,
                                             cap=16384)
            self.assertEqual(invoked.call_count, 1)

    def test_main_refuses_debian_upstream_mismatch_before_extraction(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            oracle, "authenticate"
        ), mock.patch.object(oracle, "verified_mounts", return_value={
            "schema": "pamolive.expat-137992-mounts/1"
        }), mock.patch.object(oracle.source_audit, "audit", return_value={
            "equal_source_hashes": {"lib/xmlparse.c": "0" * 64}
        }), mock.patch.object(oracle, "extract_upstream") as extracted:
            with self.assertRaisesRegex(ValueError, "oracle_debian_upstream_equivalence"):
                oracle.main(Path(temporary) / "materials", Path(temporary) / "output",
                            Path(temporary) / "workspace")
            extracted.assert_not_called()

    def test_workspace_must_be_separate_from_receipts(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            with self.assertRaisesRegex(ValueError, "oracle_work_separation"):
                oracle.main(Path(temporary) / "materials", output, output / "work")


if __name__ == "__main__":
    unittest.main()
