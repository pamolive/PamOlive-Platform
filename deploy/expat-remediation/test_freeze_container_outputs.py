"""Synthetic boundary tests for post-container no-follow snapshots."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import freeze_container_outputs as freeze
import verify_package_export as pkg


class FreezeContainerOutputsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.scratch = root / "scratch"
        self.controller = root / "controller"
        self.scratch.mkdir(mode=0o700)
        self.controller.mkdir(mode=0o700)
        for name, body in (("toolchain.txt", b"pinned-toolchain\n"),
                           ("full-packages.txt", b"synthetic\t1\n"),
                           ("binaries.sha256", b"0" * 64 + b"  /bin/synthetic\n")):
            (self.scratch / name).write_bytes(body)

    def receipts(self, mode, exit_code=0, cleanup="REMOVED_ACKNOWLEDGED_CID"):
        prefix = "authentication-" if mode == "authentication" else ""
        (self.controller / (prefix + "cleanup.json")).write_text(json.dumps({
            "schema": f"pamolive.expat-{mode}-cleanup/1", "state": cleanup,
            "oom_killed": False, "child_exit": 0,
            "running_before_cleanup": False, "product_qualified": False,
        }))
        if prefix:
            (self.controller / "authentication-status.json").write_text(json.dumps({
                "frontend_exit": exit_code, "product_qualified": False,
            }))
        else:
            log = b"synthetic-independent-build\n"
            (self.controller / "independent.log").write_bytes(log)
            (self.controller / "build-status.json").write_text(json.dumps({
                "schema": "pamolive.expat-independent-build-status/1",
                "build_succeeded": exit_code == 0, "frontend_exit": exit_code,
                "log_bytes": len(log), "log_over_budget": False,
                "product_qualified": False,
            }))

    def independent(self):
        bodies = {"libexpat1_2.10.0-1+pamolive5_amd64.deb": b"runtime",
                  "libexpat1-dev_2.10.0-1+pamolive5_amd64.deb": b"sdk"}
        pin = {name: (len(body), pkg.digest(body)) for name, body in bodies.items()}
        patch = mock.patch.object(pkg, "PINS", pin)
        patch.start()
        self.addCleanup(patch.stop)
        (self.scratch / "packages.tar").write_bytes(pkg.canonical_package_tar(bodies))
        (self.scratch / "causal-probe.json").write_bytes(b'{"synthetic":true}')
        (self.scratch / "causal-marked-DO-NOT-INSTALL.data").write_bytes(
            b"synthetic-diagnostic-package")
        (self.scratch / "causal-libexpat.so").write_bytes(b"synthetic-elf-narrow")
        (self.scratch / "causal-libexpatw.so").write_bytes(b"synthetic-elf-wide")
        self.receipts("independent")

    def test_independent_freezes_exact_bytes_after_cleanup(self):
        self.independent()
        row = freeze.freeze("independent", self.scratch, self.controller)
        self.assertEqual(row["state"], "FROZEN_AFTER_ACKNOWLEDGED_REMOVAL")
        self.assertFalse(row["product_qualified"])
        for name in freeze.INDEPENDENT_FILES:
            self.assertEqual((self.scratch / name).read_bytes(),
                             (self.controller / name).read_bytes())
        self.assertEqual(json.loads((self.controller / "snapshot.json").read_bytes()), row)

    def test_authentication_journal_allowlist_excludes_inputs_and_home(self):
        self.receipts("authentication")
        session = self.scratch / "session"
        session.mkdir(mode=0o700)
        (session / "AUTHENTICATED.json").write_bytes(b'{"synthetic":true}')
        (session / "debian-cleartext").write_bytes(b"Source: expat\n")
        (self.scratch / "pure.json").write_bytes(b'{"tests":143}')
        (self.scratch / "python-config.json").write_bytes(b'{"version":"synthetic"}')
        (session / "inputs").mkdir(mode=0o700)
        (session / "inputs" / "private.asc").write_bytes(b"not-exported")
        (session / "debian-home").mkdir(mode=0o700)
        (session / "debian-home" / "keyring").write_bytes(b"not-exported")
        for folder in freeze.JOURNAL_DIRS:
            journal = session / folder
            journal.mkdir(mode=0o700)
            for name in freeze.JOURNAL_FILES:
                (journal / name).write_bytes(b"" if name in {"stdout", "stderr"} else b"{}")
        row = freeze.freeze("authentication", self.scratch, self.controller)
        raw = (self.controller / "authentication-journals.tar").read_bytes()
        self.assertNotIn(b"not-exported", raw)
        self.assertIn(b'"tests":143', raw)
        self.assertIn(b'"version":"synthetic"', raw)
        self.assertIn("authentication-journals.tar", row["files"])

    def test_cleanup_unknown_refuses_any_snapshot(self):
        self.independent()
        self.receipts("independent", cleanup="UNKNOWN")
        with self.assertRaisesRegex(ValueError, "container_not_acknowledged_removed"):
            freeze.freeze("independent", self.scratch, self.controller)
        self.assertFalse((self.controller / "toolchain.txt").exists())

    def test_child_oom_or_nonzero_never_qualifies_snapshot(self):
        self.independent()
        path = self.controller / "cleanup.json"
        for field, value in (("oom_killed", True), ("child_exit", 137),
                             ("running_before_cleanup", True)):
            row = json.loads(path.read_text())
            row[field] = value
            path.write_text(json.dumps(row))
            with self.subTest(field=field), self.assertRaisesRegex(
                ValueError, "container_frontend_or_child_failed"
            ):
                freeze.freeze("independent", self.scratch, self.controller)
            self.assertFalse((self.controller / "snapshot.json").exists())
            for name in freeze.INDEPENDENT_FILES:
                (self.controller / name).unlink(missing_ok=True)
            row[field] = 0 if field == "child_exit" else False
            path.write_text(json.dumps(row))

    def test_symlink_and_hardlink_outputs_refused(self):
        self.independent()
        target = self.scratch / "toolchain.txt"
        target.unlink()
        os.link(self.scratch / "full-packages.txt", target)
        with self.assertRaises(ValueError):
            freeze.freeze("independent", self.scratch, self.controller)
        target.unlink()
        try:
            target.symlink_to(self.scratch / "full-packages.txt")
        except (OSError, NotImplementedError):
            # The direct lstat guard remains tested through a substituted path object.
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(ValueError):
                    freeze.freeze("independent", self.scratch, self.controller)
        else:
            with self.assertRaises(ValueError):
                freeze.freeze("independent", self.scratch, self.controller)
        self.assertFalse((self.controller / "snapshot.json").exists())

    def test_path_replaced_between_lstat_and_open_refused(self):
        self.independent()
        target = self.scratch / "toolchain.txt"
        original_open = os.open

        def substitute(path, flags, *args, **kwargs):
            if Path(path) == target and flags & os.O_RDONLY == os.O_RDONLY:
                target.unlink()
                target.write_bytes(b"substitute")
            return original_open(path, flags, *args, **kwargs)

        with mock.patch.object(pkg.os, "open", side_effect=substitute):
            with self.assertRaises(ValueError):
                freeze.freeze("independent", self.scratch, self.controller)
        self.assertFalse((self.controller / "snapshot.json").exists())

    def test_existing_destination_or_missing_package_refused(self):
        self.independent()
        (self.controller / "toolchain.txt").write_bytes(b"old")
        with self.assertRaisesRegex(ValueError, "snapshot_target_exists"):
            freeze.freeze("independent", self.scratch, self.controller)
        (self.controller / "toolchain.txt").unlink()
        (self.scratch / "packages.tar").unlink()
        with self.assertRaisesRegex(ValueError, "missing_success_output"):
            freeze.freeze("independent", self.scratch, self.controller)

    def test_marked_diagnostic_is_required_and_bounded_before_freeze(self):
        self.independent()
        marked = self.scratch / "causal-marked-DO-NOT-INSTALL.data"
        marked.unlink()
        with self.assertRaisesRegex(ValueError, "missing_success_output"):
            freeze.freeze("independent", self.scratch, self.controller)
        self.assertFalse((self.controller / "snapshot.json").exists())
        marked.write_bytes(b"x" * (1024**2 + 1))
        with self.assertRaises(ValueError):
            freeze.freeze("independent", self.scratch, self.controller)
        self.assertFalse((self.controller / "snapshot.json").exists())

    def test_controller_log_or_status_mutation_refused(self):
        self.independent()
        (self.controller / "independent.log").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "independent_status_schema"):
            freeze.freeze("independent", self.scratch, self.controller)
        self.assertFalse((self.controller / "snapshot.json").exists())
