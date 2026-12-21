"""Pure guards for the private CVE-2026-141596 counter-witness workflow."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(
    0,
    str(Path("/opt/expat4") if Path(__file__).resolve().parent == Path("/counter")
        else Path(__file__).resolve().parent.parent / "expat-remediation"),
)

import new_advisory_candidate as recent
import oracle_counter_141596 as counter
from common import sha


def result(*, returncode=1, stderr=b"", stdout=b"", reason="nonzero_exit",
           reaped=True, drained=True):
    return SimpleNamespace(returncode=returncode, stderr=stderr, stdout=stdout,
                           reason=reason, owned_child_reaped=reaped,
                           drains_complete=drained)


class Counter141596Tests(unittest.TestCase):
    def test_only_exact_semantic_mismatch_counts(self):
        for case in ("wellformed", "malformed"):
            for difference in ("parser status or error mismatch",
                               "callback text mismatch"):
                with self.subTest(case=case, difference=difference):
                    observed = result(stderr=(f"CVE-2026-141596 {case}: "
                                              f"{difference}\n").encode())
                    self.assertEqual(counter.semantic_divergence(observed),
                                     {"case": case, "difference": difference})

    def test_exit_crash_timeout_setup_and_unrelated_failure_are_not_evidence(self):
        semantic = b"CVE-2026-141596 wellformed: callback text mismatch\n"
        invalid = (
            result(returncode=0, stderr=semantic),
            result(returncode=-11, stderr=semantic),
            result(returncode=42, stderr=semantic),
            result(stderr=semantic, stdout=b"unexpected"),
            result(stderr=semantic, reason="timeout"),
            result(stderr=semantic, reason=None),
            result(stderr=semantic, reaped=False),
            result(stderr=semantic, drained=False),
            result(stderr=b"CVE-2026-141596 invocation: unexpected Expat version\n"),
            result(stderr=b"CVE-2026-141596 library: XML_Parse location unavailable\n"),
            result(stderr=b"CVE-2026-141596 wellformed: resume bound exceeded\n"),
            result(stderr=b"CVE-2026-141596 wellformed: callback or suspension mismatch\n"),
            result(stderr=semantic + b"second line\n"),
        )
        for index, observed in enumerate(invalid):
            with self.subTest(index=index), self.assertRaises(ValueError):
                counter.semantic_divergence(observed)

    @unittest.skipUnless(os.name == "posix", "owned-session process test requires POSIX")
    def test_real_bounded_child_exit_one_is_semantic_divergence(self):
        diagnostic = "CVE-2026-141596 wellformed: callback text mismatch\n"
        with tempfile.TemporaryDirectory() as temporary:
            observed = counter.bounded_io.run_capped(
                [sys.executable, "-c",
                 "import sys; sys.stderr.write(" + repr(diagnostic) + "); sys.exit(1)"],
                cwd=temporary, env={"PATH": "/usr/bin:/bin"}, timeout=5,
                work_timeout=3, stdout_cap=4096, stderr_cap=4096,
                total_cap=8192, owned_session=True,
            )
        self.assertEqual(observed.reason, "nonzero_exit")
        self.assertEqual(observed.returncode, 1)
        self.assertEqual(counter.semantic_divergence(observed),
                         {"case": "wellformed", "difference": "callback text mismatch"})

    def test_green_requires_both_exact_cases_and_one_clean_json_line(self):
        facts = counter.GREEN_EXPECTED | {"library": "/private/green/lib/.libs/libexpat.so.1"}
        good = (json.dumps(facts, sort_keys=True) + "\n").encode()
        self.assertEqual(counter.green_success(result(returncode=0, reason=None,
                                                      stdout=good)), facts)
        altered = [
            result(returncode=1, stdout=good),
            result(returncode=0, reason="nonzero_exit", stdout=good),
            result(returncode=0, reason=None, stdout=good, stderr=b"warning\n"),
            result(returncode=0, reason=None, stdout=good[:-1]),
            result(returncode=0, reason=None, stdout=good + good),
            result(returncode=0, reason=None,
                   stdout=(b'{"wellformed":' + json.dumps(facts["wellformed"]).encode()
                           + b',' + good[1:])),
            result(returncode=0, reason=None, stdout=b"{}\n"),
            result(returncode=0, reason=None,
                   stdout=(json.dumps(facts | {"wellformed": {"status": "ok"}})
                           + "\n").encode()),
            result(returncode=0, reason=None,
                   stdout=(json.dumps(facts | {"library": "relative/libexpat.so"})
                           + "\n").encode()),
        ]
        for index, observed in enumerate(altered):
            with self.subTest(index=index), self.assertRaises(ValueError):
                counter.green_success(observed)

    def test_green_clone_applies_only_pinned_1545_and_closes_full_diff(self):
        names = ("lib/entities.h", "lib/xmlparse.c", "tests/misc_tests.c")
        with tempfile.TemporaryDirectory() as temporary:
            red, green = Path(temporary) / "red", Path(temporary) / "green"
            red.mkdir()
            targets, made = {}, {}
            for name in names:
                path = red / name
                path.parent.mkdir(parents=True, exist_ok=True)
                before, after = ("old:" + name).encode(), ("new:" + name).encode()
                path.write_bytes(before)
                targets[name] = {"pre_sha256": sha(before),
                                 "post_sha256": sha(after)}
                made["expat/" + name] = after
            (red / "unchanged").write_bytes(b"same")

            def digest(root):
                return {path.relative_to(root).as_posix(): "file:" + sha(path.read_bytes())
                        for path in root.rglob("*") if path.is_file()}

            with (mock.patch.object(counter, "GREEN_TARGETS", targets),
                  mock.patch.object(counter, "GREEN_PINS", {}),
                  mock.patch.object(counter.oracle_137992, "tree_digest",
                                    side_effect=digest),
                  mock.patch.object(counter.source_audit, "transform_pinned_sequence",
                                    return_value=made) as transform,
                  mock.patch.object(counter, "require_source_pins", return_value={})):
                pair = counter.make_green_source(red, green)
            files, patches, steps = transform.call_args.args
            self.assertEqual(set(files), {"expat/" + name for name in names})
            self.assertEqual(set(patches), {recent.PATCH_STEPS[2]["name"]})
            self.assertEqual(steps, (recent.PATCH_STEPS[2],))
            self.assertEqual(pair["changed"], sorted(names))
            self.assertEqual((green / "unchanged").read_bytes(), b"same")
            for name in names:
                self.assertEqual((red / name).read_bytes(), ("old:" + name).encode())
                self.assertEqual((green / name).read_bytes(), ("new:" + name).encode())

    def test_closed_pair_rejects_unrelated_or_missing_delta(self):
        left = {name: "file:" + pins["pre_sha256"]
                for name, pins in counter.GREEN_TARGETS.items()}
        left["unchanged"] = "file:" + sha(b"same")
        right = left | {name: "file:" + pins["post_sha256"]
                        for name, pins in counter.GREEN_TARGETS.items()}
        for altered in (right | {"unchanged": "file:" + sha(b"changed")},
                        {name: value for name, value in right.items()
                         if name != "lib/entities.h"},
                        right | {"lib/entities.h": left["lib/entities.h"]}):
            with self.subTest(altered=altered), mock.patch.object(
                counter.oracle_137992, "tree_digest", side_effect=[left, altered]
            ), self.assertRaises(ValueError):
                counter.closed_pair(Path("/red"), Path("/green"))

    def test_loader_listing_must_have_one_absolute_private_candidate(self):
        listing = (b"linux-vdso.so.1 (0x1234)\n"
                   b"libexpat.so.1 => /private/wide/lib/.libs/libexpat.so.1 (0x5678)\n"
                   b"libc.so.6 => /lib/libc.so.6 (0x9999)\n")
        self.assertEqual(counter.parse_loader_path(listing),
                         "/private/wide/lib/.libs/libexpat.so.1")
        for bad in (b"", b"libexpat.so.1 => not-found\n",
                    b"libexpat.so.1 => relative/libexpat.so.1 (0x1)\n",
                    listing + listing, b"x" * 8193):
            with self.subTest(bad=bad[:40]), self.assertRaises(ValueError):
                counter.parse_loader_path(bad)

    def test_loader_binds_narrow_and_wide_sonames_to_exact_library(self):
        narrow = Path("/private/libexpat.so.1.13.1")
        wide = Path("/private/libexpatw.so.1.13.1")
        narrow_listing = b"libexpat.so.1 => /private/libexpat.so.1.13.1 (0x1234)\n"
        wide_listing = b"libexpatw.so.1 => /private/libexpatw.so.1.13.1 (0x5678)\n"
        self.assertEqual(counter.parse_loader_path(narrow_listing),
                         "/private/libexpat.so.1.13.1")
        self.assertEqual(counter.parse_loader_path(wide_listing, "libexpatw.so.1"),
                         "/private/libexpatw.so.1.13.1")
        with mock.patch.object(Path, "resolve", lambda self, strict=False: self):
            self.assertEqual(counter.require_loader_path(narrow_listing, narrow), narrow)
            self.assertEqual(counter.require_loader_path(wide_listing, wide), wide)
            for listing, expected in (
                (narrow_listing, wide), (wide_listing, narrow),
                (narrow_listing + wide_listing, narrow),
                (narrow_listing + wide_listing, wide),
            ):
                with self.subTest(listing=listing, expected=expected), \
                     self.assertRaises(ValueError):
                    counter.require_loader_path(listing, expected)
            substituted = (b"libexpatw.so.1 => "
                           b"/attacker/libexpatw.so.1.13.1 (0x9999)\n")
            with self.assertRaisesRegex(ValueError, "counter_loader_wrong_library"):
                counter.require_loader_path(substituted, wide)

    def test_first_two_recent_patches_only_touch_their_declared_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            for name in ("lib/xmlparse.c", "tests/basic_tests.c",
                         "lib/entities.h", "tests/misc_tests.c"):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            made = {"expat/lib/xmlparse.c": b"xmlparse-after-two",
                    "expat/tests/basic_tests.c": b"basic-after-two"}
            with mock.patch.object(counter.source_audit, "transform_pinned_sequence",
                                   return_value=made) as transform:
                counter.apply_prior_recent(source)
            files, patches, steps = transform.call_args.args
            self.assertEqual(set(files), set(made))
            self.assertEqual(tuple(step["name"] for step in steps),
                             tuple(step["name"] for step in recent.PATCH_STEPS[:2]))
            self.assertEqual(set(patches), {step["name"] for step in steps})
            self.assertNotIn(recent.PATCH_STEPS[2]["name"], patches)
            self.assertEqual((source / "lib/entities.h").read_bytes(), b"lib/entities.h")
            self.assertEqual((source / "tests/misc_tests.c").read_bytes(),
                             b"tests/misc_tests.c")
            self.assertEqual((source / "lib/xmlparse.c").read_bytes(),
                             made["expat/lib/xmlparse.c"])

    def test_source_pins_reject_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            (source / "lib").mkdir()
            path = source / "lib/xmlparse.c"
            path.write_bytes(b"expected")
            with mock.patch.object(counter, "SOURCE_PINS",
                                   {"lib/xmlparse.c": sha(b"expected")}):
                self.assertEqual(counter.require_source_pins(source),
                                 {"lib/xmlparse.c": sha(b"expected")})
                path.write_bytes(b"wrong")
                with self.assertRaisesRegex(ValueError, "counter_source_pin"):
                    counter.require_source_pins(source)

    def test_surviving_source_pins_are_explicit(self):
        self.assertEqual(set(counter.SOURCE_PINS), {
            "lib/xmlparse.c", "lib/entities.h", "tests/basic_tests.c",
            "tests/misc_tests.c", "lib/xmltok.c", "lib/random_dev_urandom.c",
            "xmlwf/xmltchar.h", "xmlwf/xmlwf.c",
        })
        self.assertEqual(counter.SOURCE_PINS["lib/xmlparse.c"],
                         recent.PATCH_STEPS[1]["files"]["expat/lib/xmlparse.c"]["post_sha256"])
        self.assertEqual(counter.SOURCE_PINS["lib/entities.h"],
                         recent.PATCH_STEPS[2]["files"]["expat/lib/entities.h"]["pre_sha256"])
        self.assertEqual(counter.SOURCE_PINS["tests/misc_tests.c"],
                         recent.PATCH_STEPS[2]["files"]["expat/tests/misc_tests.c"]["pre_sha256"])
        self.assertEqual({name for name in counter.SOURCE_PINS
                          if counter.SOURCE_PINS[name] != counter.GREEN_PINS[name]},
                         set(counter.GREEN_TARGETS))
        for name, pins in counter.GREEN_TARGETS.items():
            self.assertEqual(counter.SOURCE_PINS[name], pins["pre_sha256"])
            self.assertEqual(counter.GREEN_PINS[name], pins["post_sha256"])

    def test_build_commands_have_cpu_memory_and_output_limits(self):
        with mock.patch.object(counter, "command", return_value=b"") as invoked:
            counter.capped_command(["/usr/bin/gcc", "-v"], Path("/private"),
                                   Path("/private/log"), seconds=60, cap=4096)
        args = invoked.call_args.args[0]
        self.assertEqual(args[:4], ["/usr/bin/prlimit",
                                    f"--as={counter.AS_LIMIT}", "--cpu=60", "--"])
        self.assertEqual(args[4:], ["/usr/bin/gcc", "-v"])
        self.assertEqual(invoked.call_args.kwargs["seconds"], 60)
        self.assertEqual(invoked.call_args.kwargs["cap"], 4096)
        for seconds, cap in ((181, 4096), (60, 2 * 1024**2 + 1)):
            with self.subTest(seconds=seconds, cap=cap), self.assertRaises(ValueError):
                counter.capped_command(["/usr/bin/gcc"], Path("/private"),
                                       Path("/private/log"), seconds=seconds, cap=cap)

    def test_narrow_and_utf16_commands_link_only_the_private_library(self):
        source, build, libdir = (Path("/private/source"), Path("/private/build"),
                                 Path("/private/build/lib/.libs"))
        for variant in ("narrow", "wide"):
            with self.subTest(variant=variant):
                args = counter.compiler_args(source, build, libdir,
                                             Path("/private/oracle"), variant)
                self.assertEqual(args[0], "/usr/bin/gcc")
                self.assertIn("-std=c11", args)
                self.assertIn("-Wall", args)
                self.assertIn("-Wextra", args)
                self.assertIn("-Werror", args)
                self.assertEqual("-DXML_UNICODE" in args, variant == "wide")
                self.assertIn("-L" + str(libdir), args)
                self.assertIn("-Wl,-rpath," + str(libdir), args)
                self.assertEqual(args[-2:], ["-lexpat", "-ldl"])


if __name__ == "__main__":
    unittest.main()
