"""Preparation-only contracts. These do not execute a browser, Django or SQL."""

import ast
import hashlib
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from qualification.p1g_headless import lab_support as lab


def environment():
    return {
        "GITHUB_ACTIONS": "true",
        "PAMOLIVE_P1G_DISPOSABLE": "1",
        "GITHUB_REPOSITORY": "pamolive/PamOlive-Platform",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/agent/p1-g-headless",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
        "DATABASE_URL": "postgresql://p1g:synthetic-only@127.0.0.1:15432/pamolive_p1g",
        "PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser",
    }


def reviewed_chrome_env_line(workflow, manifest_sha):
    """Find the reviewed pin in the actual disposable P1G step environment."""
    lines = workflow.splitlines()
    step_marker = "      - name: Probe absolute local APT cache with a public scriptless fixture"
    steps = [index for index, line in enumerate(lines) if line == step_marker]
    if len(steps) != 1:
        raise ValueError("p1g_chrome_step")
    start = steps[0]
    end = next(
        (index for index in range(start + 1, len(lines))
         if lines[index].startswith("      - name: ")),
        len(lines),
    )
    env_headers = [
        index for index in range(start + 1, end) if lines[index] == "        env:"
    ]
    if len(env_headers) != 1:
        raise ValueError("p1g_chrome_env")
    env_start = env_headers[0] + 1
    env_end = next(
        (index for index in range(env_start, end)
         if lines[index].startswith("        ")
         and not lines[index].startswith("          ")
         and lines[index].strip()),
        end,
    )
    key_pattern = re.compile(
        r"^\s*(?:P1G_CHROME_PINS_SHA|['\"]P1G_CHROME_PINS_SHA['\"])\s*:"
    )
    keys = [
        index for index, line in enumerate(lines)
        if key_pattern.match(line)
    ]
    if len(keys) != 1:
        raise ValueError("p1g_chrome_pin_key")
    index = keys[0]
    if not (env_start <= index < env_end
            and lines[index] == f"          P1G_CHROME_PINS_SHA: {manifest_sha}"):
        raise ValueError("p1g_chrome_pin_value")
    return index + 1


class Contracts(unittest.TestCase):
    def test_chrome_manifest_sha_and_reviewed_digest_match_ci_inputs(self):
        root = Path(__file__).resolve().parents[2]
        pins_path = root / "qualification/p1g_headless/chrome-bootstrap-pins.json"
        pins_raw = pins_path.read_bytes()
        pins = json.loads(pins_raw)
        manifest_sha = hashlib.sha256(pins_raw).hexdigest()
        workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count(manifest_sha), 3)
        source_name = "qualification/p1g_headless/lab_support.py"
        self.assertEqual(
            pins["source_files"][source_name],
            hashlib.sha256((root / source_name).read_bytes()).hexdigest(),
        )
        baseline = json.loads((root / ".secrets.baseline").read_bytes())
        reviewed = [
            row
            for row in baseline["results"]["qualification/p1g_headless/chrome-bootstrap-pins.json"]
            if row["line_number"] == 48
        ]
        self.assertEqual(len(reviewed), 1)
        self.assertEqual(reviewed[0]["type"], "Hex High Entropy String")
        self.assertEqual(reviewed[0]["hashed_secret"], hashlib.sha1(
            pins["source_files"][source_name].encode("ascii")
        ).hexdigest())
        self.assertIs(reviewed[0]["is_secret"], False)
        workflow_pin_line = reviewed_chrome_env_line(workflow, manifest_sha)
        workflow_pin = [
            row for row in baseline["results"][".github/workflows/ci.yml"]
            if row["type"] == "Hex High Entropy String"
            and row["line_number"] == workflow_pin_line
        ]
        self.assertEqual(len(workflow_pin), 1)
        self.assertEqual(workflow_pin[0]["hashed_secret"], hashlib.sha1(
            manifest_sha.encode("ascii")
        ).hexdigest())
        self.assertIs(workflow_pin[0]["is_secret"], False)

    def test_chrome_pin_must_be_unique_in_the_real_step_env(self):
        root = Path(__file__).resolve().parents[2]
        manifest_sha = hashlib.sha256(
            (root / "qualification/p1g_headless/chrome-bootstrap-pins.json").read_bytes()
        ).hexdigest()
        workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        pin = f"          P1G_CHROME_PINS_SHA: {manifest_sha}"
        self.assertEqual(workflow.count(pin), 1)
        self.assertGreater(reviewed_chrome_env_line(workflow, manifest_sha), 0)
        wrong = workflow.replace(pin, "          P1G_CHROME_PINS_SHA: " + "0" * 64, 1)
        wrong += f"\n# P1G_CHROME_PINS_SHA: {manifest_sha}\n"
        with self.assertRaisesRegex(ValueError, "p1g_chrome_pin_value"):
            reviewed_chrome_env_line(wrong, manifest_sha)
        duplicate_inside = workflow.replace(pin, pin + "\n" + pin, 1)
        with self.assertRaisesRegex(ValueError, "p1g_chrome_pin_key"):
            reviewed_chrome_env_line(duplicate_inside, manifest_sha)
        quoted_duplicate = workflow.replace(
            pin, pin + '\n          "P1G_CHROME_PINS_SHA": ' + manifest_sha, 1
        )
        with self.assertRaisesRegex(ValueError, "p1g_chrome_pin_key"):
            reviewed_chrome_env_line(quoted_duplicate, manifest_sha)
        duplicate_outside = workflow + (
            "\n      - name: Synthetic duplicate\n        env:\n" + pin + "\n"
        )
        with self.assertRaisesRegex(ValueError, "p1g_chrome_pin_key"):
            reviewed_chrome_env_line(duplicate_outside, manifest_sha)
        missing = workflow.replace(pin, "", 1)
        with self.assertRaisesRegex(ValueError, "p1g_chrome_pin_key"):
            reviewed_chrome_env_line(missing, manifest_sha)

    def test_request_submission_diagnostic_discards_private_form_content(self):
        private = "SYNTHETIC_PRIVATE_URL_TOKEN_OR_ERROR"
        packet = lab.closed_request_submission(
            "binding_revoke" + private,
            True,
            True,
            True,
            ["ends_at", "reason", private],
            True,
        )
        self.assertEqual(
            packet,
            {
                "case": "other",
                "status": None,
                "form_present": True,
                "non_field_error": True,
                "field_errors": ["ends_at", "reason"],
                "other_field_error": True,
            },
        )
        self.assertNotIn(private, json.dumps(packet))
        valid = lab.closed_request_submission("binding_revoke", 200, False, False, [], False)
        self.assertEqual(valid["case"], "binding_revoke")
        self.assertEqual(valid["status"], 200)
        self.assertFalse(valid["form_present"])

    def test_request_diagnostic_PR_runs_native_five_case_lab_only_in_same_repository(self):
        from qualification.p1g_headless import run_lab

        env = environment()
        env.update(
            GITHUB_EVENT_NAME="pull_request",
            GITHUB_REF="refs/pull/148/merge",
            GITHUB_HEAD_REF=lab.REQUEST_DIAGNOSTIC_BRANCH,
            P1G_HEAD_REPOSITORY="pamolive/PamOlive-Platform",
            P1G_NATIVE_DISPOSABLE="1",
            PAMOLIVE_TEST_DATABASE_NAME="test_pamolive_p1g_browser_ssh",
        )
        lab.guard(env, platform="linux", uid=1001)
        self.assertEqual(
            run_lab.test_database_name(native=True, head_ref=lab.REQUEST_DIAGNOSTIC_BRANCH),
            "test_pamolive_p1g_browser_ssh",
        )
        self.assertEqual(run_lab.expected_tests(native=True), 5)
        for change in (
            {"P1G_HEAD_REPOSITORY": "foreign/fork"},
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
            {"P1G_NATIVE_DISPOSABLE": "0"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                lab.guard({**env, **change}, platform="linux", uid=1001)

    def test_test_error_hint_is_closed_and_never_exports_message(self):
        for raw, expected in (
            (
                "Traceback\nplatform_core.models.AccountSecurity.DoesNotExist: SYNTHETIC_PRIVATE",
                "DoesNotExist",
            ),
            ("Traceback\nValueError: SYNTHETIC_PRIVATE", "ValueError"),
            (
                "Traceback\ndjango.core.exceptions.SynchronousOnlyOperation: SYNTHETIC_PRIVATE",
                "SynchronousOnlyOperation",
            ),
            ("Traceback\nPrivateError: SYNTHETIC_PRIVATE", "other"),
            ("Traceback\nValueError: first\n::error::SYNTHETIC_PRIVATE", "other"),
            (None, "other"),
        ):
            with self.subTest(expected=expected):
                result = lab.closed_test_error_type(raw)
                self.assertEqual(result, expected)
                self.assertNotIn("PRIVATE", result)

    def test_chrome_refusal_codes_are_exact_closed_and_phase_exclusive(self):
        class PrivateValueError(ValueError):
            def __str__(self):
                raise AssertionError("no_exception_stringification")

        codes = {
            "tool_alias_refused",
            "tool_type_owner_mode",
            "tool_parent_writable_or_alias",
            "tool_fd_identity",
            "tool_byte_budget",
            "tool_changed_or_not_ELF",
        }
        with mock.patch.object(Path, "lstat", side_effect=OSError) as read:
            for code in codes:
                packet = lab.chrome_tool_diagnostic(ValueError(code), phase="chrome_tool_preflight")
                self.assertEqual(packet["code"], code)
                self.assertEqual(packet["leaf"]["state"], "unknown")
            for error in (
                ValueError("tool_alias_refused\n::error::SYNTHETIC_PRIVATE"),
                ValueError("SYNTHETIC_PRIVATE"),
                ValueError(True),
                ValueError({"secret": "SYNTHETIC_PRIVATE"}),
                ValueError("tool_alias_refused", "SYNTHETIC_PRIVATE"),
                RuntimeError("tool_alias_refused"),
                PrivateValueError("tool_alias_refused"),
            ):
                packet = lab.chrome_tool_diagnostic(error, phase="chrome_tool_preflight")
                self.assertEqual(packet["code"], "unknown")
                self.assertNotIn("SYNTHETIC_PRIVATE", json.dumps(packet))
            read.reset_mock()
            for phase in ("source_binding", "resource_preflight", "TLS_setup", "browser_increment"):
                self.assertIsNone(
                    lab.chrome_tool_diagnostic(ValueError(next(iter(codes))), phase=phase)
                )
            read.assert_not_called()

    def test_chrome_leaf_projection_has_fixed_path_closed_types_and_no_target(self):
        row = SimpleNamespace(st_mode=0o100755, st_uid=0, st_gid=1, st_nlink=2, st_size=1234)
        fixed = lab.SECURE_TARGET
        with (
            mock.patch.object(Path, "lstat", return_value=row) as read,
            mock.patch.object(Path, "resolve", return_value=Path("/synthetic/target")),
            mock.patch.object(Path, "open", side_effect=AssertionError("no_content_read")),
        ):
            packet = lab.chrome_tool_diagnostic(
                ValueError("tool_type_owner_mode"), phase="chrome_tool_preflight"
            )
        read.assert_called_once_with()
        self.assertEqual(
            packet["leaf"],
            {
                "state": "observed",
                "type": "regular",
                "uid": 0,
                "gid": 1,
                "mode": 0o755,
                "nlink": 2,
                "size_bytes": 1234,
                "alias": True,
            },
        )
        self.assertNotIn("/synthetic/target", json.dumps(packet))
        for mode, kind in ((0o120777, "symlink"), (0o40755, "directory"), (0o10600, "other")):
            row.st_mode = mode
            with (
                mock.patch.object(Path, "lstat", return_value=row),
                mock.patch.object(Path, "resolve", return_value=fixed),
            ):
                leaf = lab.chrome_tool_diagnostic(ValueError(), phase="chrome_tool_preflight")[
                    "leaf"
                ]
                self.assertEqual(leaf["type"], kind)
                self.assertIs(leaf["alias"], False)
        # The metadata path is a source literal, never an exception argument.
        body = (Path(__file__).parent / "lab_support.py").read_text(encoding="utf-8")
        tree = ast.parse(body)
        function = next(
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "chrome_tool_diagnostic"
        )
        paths = [
            n
            for n in ast.walk(function)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "Path"
        ]
        self.assertEqual(paths, [])
        self.assertIn("path = SECURE_TARGET", ast.unparse(function))

    def test_chrome_leaf_absent_or_bad_numeric_metadata_remains_unknown(self):
        original = dict(st_mode=0o100755, st_uid=0, st_gid=0, st_nlink=1, st_size=8)
        for key, bad in (
            ("st_mode", True),
            ("st_mode", 0o200000),
            ("st_uid", "0"),
            ("st_gid", -1),
            ("st_uid", 2**32),
            ("st_nlink", 2**32),
            ("st_nlink", False),
            ("st_size", 2**63),
            ("st_size", -1),
        ):
            with (
                self.subTest(key=key, bad=bad),
                mock.patch.object(
                    Path, "lstat", return_value=SimpleNamespace(**(original | {key: bad}))
                ),
                mock.patch.object(Path, "resolve", side_effect=AssertionError("not_validated")),
            ):
                packet = lab.chrome_tool_diagnostic(ValueError(), phase="chrome_tool_preflight")
                self.assertEqual(packet["leaf"]["state"], "unknown")
                self.assertTrue(
                    all(
                        packet["leaf"][k] is None
                        for k in ("uid", "gid", "mode", "nlink", "size_bytes", "alias")
                    )
                )
        for error, state in ((FileNotFoundError(), "absent"), (PermissionError(), "unknown")):
            with mock.patch.object(Path, "lstat", side_effect=error):
                self.assertEqual(
                    lab.chrome_tool_diagnostic(ValueError(), phase="chrome_tool_preflight")["leaf"][
                        "state"
                    ],
                    state,
                )
        with (
            mock.patch.object(Path, "lstat", return_value=SimpleNamespace(**original)),
            mock.patch.object(Path, "resolve", side_effect=OSError),
        ):
            leaf = lab.chrome_tool_diagnostic(ValueError(), phase="chrome_tool_preflight")["leaf"]
            self.assertEqual(leaf["state"], "observed")
            self.assertIsNone(leaf["alias"])

    def test_actual_worker_only_chrome_phase_publishes_the_enum(self):
        from qualification.p1g_headless import run_lab as controller

        for fail_at in ("source_binding", "resources", "tool_pin"):
            with self.subTest(fail_at=fail_at), tempfile.TemporaryDirectory() as tmp:
                private = Path(tmp)
                written = {}
                info = SimpleNamespace(st_mode=0o40700, st_uid=1001)

                def lstat(path):
                    if path == private:
                        return info
                    raise PermissionError

                with (
                    mock.patch.object(Path, "lstat", lstat),
                    mock.patch.object(Path, "resolve", lambda path, strict=False: path),
                    mock.patch.object(os, "getuid", return_value=1001, create=True),
                    mock.patch.object(
                        os, "environ", {**os.environ, "RUNNER_TEMP": tmp, "GITHUB_SHA": "a" * 40}
                    ),
                    mock.patch.object(lab, "source_binding", return_value={}),
                    mock.patch.object(lab, "resources", return_value={}),
                    mock.patch.object(lab, "tool_pin", return_value={}),
                    mock.patch.object(lab, fail_at, side_effect=ValueError("tool_alias_refused")),
                    mock.patch.object(
                        lab, "prepare_tls", side_effect=AssertionError("not_reached")
                    ),
                    mock.patch.object(
                        lab,
                        "fresh_write",
                        side_effect=lambda path, raw: written.update({path.name: json.loads(raw)}),
                    ),
                ):
                    self.assertEqual(controller.worker(private), 42)
                packet = written["worker-report.json"]
                self.assertEqual(packet["state"], "FAILED_OR_UNKNOWN")
                self.assertEqual(packet["tests"], 0)
                self.assertFalse(packet["full_P1G_qualified"])
                if fail_at == "tool_pin":
                    self.assertEqual(packet["phase"], "chrome_tool_preflight")
                    self.assertEqual(packet["chrome_tool_diagnostic"]["code"], "tool_alias_refused")
                else:
                    self.assertNotIn("chrome_tool_diagnostic", packet)

    def source_fixture(self, root):
        pins, files = {}, {}
        for index in range(30):
            name = f"template-{index:02d}.txt"
            (root / name).write_bytes(b"synthetic UI source")
            pins[name] = files[name] = hashlib.sha256(b"synthetic UI source").hexdigest()
        name = "qualification/p1g_headless/ui-input-pins.json"
        manifest = root / name
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps(pins), encoding="utf-8")
        files[name] = hashlib.sha256(manifest.read_bytes()).hexdigest()
        receipt = root / "context.json"
        receipt.write_text(
            json.dumps(
                {
                    "schema": "pamolive.committed-build-context.v1",
                    "revision": "a" * 40,
                    "files": files,
                }
            ),
            encoding="utf-8",
        )
        return pins, manifest, receipt

    def test_checked_in_UI_pins_match_all_thirty_source_files(self):
        root = Path(__file__).resolve().parents[2]
        manifest = root / "qualification/p1g_headless/ui-input-pins.json"
        pins = json.loads(manifest.read_bytes())
        self.assertEqual(len(pins), 30)
        for name, expected in pins.items():
            with self.subTest(name=name):
                path = root / name
                self.assertTrue(path.is_file() and not path.is_symlink())
                self.assertLessEqual(path.stat().st_size, 1024**2)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)

    def test_pin_manifest_cannot_hide_mutated_or_omitted_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pins, manifest, receipt = self.source_fixture(root)
            reader = SimpleNamespace(read_regular=lambda path, cap: path.read_bytes())
            with mock.patch.object(lab, "bounded", return_value=reader):
                self.assertEqual(
                    len(lab.source_binding(root, receipt, "a" * 40)["reviewed_UI_inputs"]), 30
                )
                (root / "template-01.txt").write_bytes(b"mutated source")
                del pins["template-01.txt"]
                manifest.write_text(json.dumps(pins), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "UI_pin_manifest_drift"):
                    lab.source_binding(root, receipt, "a" * 40)

    def test_reviewed_input_count_cannot_shrink_with_a_matching_manifest_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pins, manifest, receipt = self.source_fixture(root)
            pins.pop("template-01.txt")
            manifest.write_text(json.dumps(pins), encoding="utf-8")
            value = json.loads(receipt.read_text(encoding="utf-8"))
            value["files"]["qualification/p1g_headless/ui-input-pins.json"] = hashlib.sha256(
                manifest.read_bytes()
            ).hexdigest()
            receipt.write_text(json.dumps(value), encoding="utf-8")
            with mock.patch.object(
                lab,
                "bounded",
                return_value=SimpleNamespace(read_regular=lambda p, cap: p.read_bytes()),
            ):
                with self.assertRaisesRegex(ValueError, "UI_input_pin_budget"):
                    lab.source_binding(root, receipt, "a" * 40)

    def test_exact_disposable_push_and_same_repository_PR(self):
        env = environment()
        lab.guard(env, platform="linux", uid=1001)
        main = {
            **env,
            "GITHUB_REF": "refs/heads/main",
            "P1G_HEAD_REPOSITORY": "pamolive/PamOlive-Platform",
        }
        lab.guard(main, platform="linux", uid=1001)
        for override in (
            {"P1G_HEAD_REPOSITORY": "foreign/fork"},
            {"GITHUB_HEAD_REF": lab.MAIN_GATE_BRANCH},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                lab.guard({**main, **override}, platform="linux", uid=1001)
        env.update(
            GITHUB_EVENT_NAME="pull_request",
            GITHUB_HEAD_REF="agent/p1-g-headless",
            P1G_HEAD_REPOSITORY="pamolive/PamOlive-Platform",
        )
        lab.guard(env, platform="linux", uid=1001)
        env["GITHUB_HEAD_REF"] = "agent/p1g-evidence-navigation-main"
        lab.guard(env, platform="linux", uid=1001)
        env["GITHUB_HEAD_REF"] = "agent/p1fg-convergence-main"
        lab.guard(env, platform="linux", uid=1001)
        env["GITHUB_HEAD_REF"] = "agent/p1g-native-browser-flow"
        lab.guard(env, platform="linux", uid=1001)
        env["GITHUB_HEAD_REF"] = lab.MAIN_GATE_BRANCH
        env["GITHUB_REF"] = "refs/pull/42/merge"
        lab.guard(env, platform="linux", uid=1001)
        with self.assertRaises(ValueError):
            lab.guard({**env, "GITHUB_REF": "refs/heads/main"}, platform="linux", uid=1001)
        env["GITHUB_HEAD_REF"] = "agent/unreviewed"
        with self.assertRaises(ValueError):
            lab.guard(env, platform="linux", uid=1001)
        env["GITHUB_HEAD_REF"] = "agent/p1fg-convergence-main"
        env["P1G_HEAD_REPOSITORY"] = "foreign/fork"
        with self.assertRaises(ValueError):
            lab.guard(env, platform="linux", uid=1001)

    def test_paint_decoder_review_branch_is_same_repo_PR_with_disposable_rdp_only(self):
        env = environment()
        env.update(
            GITHUB_EVENT_NAME="pull_request",
            GITHUB_REF="refs/pull/160/merge",
            GITHUB_HEAD_REF=lab.PAINT_DECODER_BRANCH,
            P1G_HEAD_REPOSITORY="pamolive/PamOlive-Platform",
            P1G_RDP_DISPOSABLE="1",
            PAMOLIVE_TEST_DATABASE_NAME="test_pamolive_p1g_browser_rdp",
        )
        lab.guard(env, platform="linux", uid=1001)
        for change in (
            {"GITHUB_REF": "refs/heads/main"},
            {"P1G_HEAD_REPOSITORY": "foreign/fork"},
            {"P1G_RDP_DISPOSABLE": "0"},
            {"PAMOLIVE_TEST_DATABASE_NAME": "test_pamolive_p1g_browser"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                lab.guard({**env, **change}, platform="linux", uid=1001)

    def test_rdp_worker_receives_only_owned_private_paint_decoder(self):
        from qualification.p1g_headless import run_lab as controller

        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / "paint-probe"
            env = {"RUNNER_TEMP": tmp, "PAMOLIVE_PAINT_PROOF_HELPER": str(helper)}
            row = SimpleNamespace(st_mode=0o100700, st_uid=1001)
            with (
                mock.patch.object(Path, "resolve", lambda path, strict=False: path),
                mock.patch.object(Path, "lstat", return_value=row),
                mock.patch.object(os, "getuid", return_value=1001, create=True),
            ):
                self.assertEqual(controller.checked_paint_helper(env), str(helper))
                for bad_env in ({**env, "PAMOLIVE_PAINT_PROOF_HELPER": ""},
                                {**env, "PAMOLIVE_PAINT_PROOF_HELPER": str(Path(tmp) / "other")}):
                    with self.subTest(bad_env=bad_env), self.assertRaisesRegex(
                        ValueError, "owned_paint_decoder_required"
                    ):
                        controller.checked_paint_helper(bad_env)
                for mode, owner in ((0o120700, 1001), (0o100755, 1001), (0o100700, 1002)):
                    row.st_mode, row.st_uid = mode, owner
                    with self.subTest(mode=mode, owner=owner), self.assertRaisesRegex(
                        ValueError, "owned_paint_decoder_required"
                    ):
                        controller.checked_paint_helper(env)

    def test_PC_root_unknown_event_repo_branch_refused(self):
        for platform, uid in (("win32", 1001), ("linux", 0)):
            with self.subTest(platform=platform, uid=uid), self.assertRaises(ValueError):
                lab.guard(environment(), platform=platform, uid=uid)
        for key, value in (
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_REF", "refs/heads/unreviewed"),
            ("GITHUB_REPOSITORY", "foreign/repo"),
            ("PAMOLIVE_P1G_DISPOSABLE", "0"),
            ("GITHUB_SHA", "not_a_commit"),
        ):
            env = environment()
            env[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                lab.guard(env, platform="linux", uid=1001)

    def test_no_existing_database_or_external_host_profile(self):
        for url in (
            "postgresql://p1g:p@nas.example:5432/pamolive_p1g",
            "postgresql://root:p@127.0.0.1:5432/pamolive_p1g",
            "postgresql://p1g:p@127.0.0.1:5432/existing",
            "postgresql://p1g:p@127.0.0.1:5432/pamolive_p1g?sslmode=disable",
        ):
            env = environment()
            env["DATABASE_URL"] = url
            with self.subTest(url=url), self.assertRaises(ValueError):
                lab.guard(env, platform="linux", uid=1001)

    def test_application_origin_has_no_suffix_scheme_or_credentials_escape(self):
        origin = "https://pam.example.test:12345"
        self.assertTrue(lab.same_origin(origin + "/static/app.js", origin))
        for url in (
            "http://pam.example.test:12345/",
            "https://pam.example.test:1/",
            "https://pam.example.test.evil:12345/",
            "https://u:p@pam.example.test:12345/",
        ):
            with self.subTest(url=url):
                self.assertFalse(lab.same_origin(url, origin))

    def test_atime_change_does_not_invalidate_unchanged_data_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "ELF-DATA-only"
            path.write_bytes(b"\x7fELF" + b"x" * 32)
            real = path.stat()
            names = (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_uid",
                "st_gid",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
                "st_atime_ns",
            )
            attrs = {key: getattr(real, key) for key in names}
            attrs["st_mode"] &= ~0o6022
            before = SimpleNamespace(**attrs)
            attrs["st_atime_ns"] += 1
            after = SimpleNamespace(**attrs)
            with (
                mock.patch.object(Path, "lstat", side_effect=[before, after]),
                mock.patch.object(os, "fstat", return_value=before),
                mock.patch.object(os, "getuid", return_value=before.st_uid, create=True),
            ):
                pin = lab.tool_pin(path, root_owner=False)
            self.assertEqual(pin["bytes"], 36)

    def test_actual_NSS_supervisor_incomplete_child_retains_UNKNOWN(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = SimpleNamespace(
                ok=True,
                spawn_attempted=True,
                pid=123,
                returncode=0,
                reason=None,
                owned_child_reaped=False,
                drains_complete=True,
                killed_owned_child=False,
                exception_type=None,
                cleanup_exception_type=None,
                stdout=b"",
                stderr=b"",
                facts=lambda: {"owned_child_reaped": False},
            )

            def run(*args, **kwargs):
                self.assertEqual(
                    json.loads((root / "command/intent.json").read_bytes())["state"], "PENDING"
                )
                self.assertEqual(set(kwargs["env"]), {"PATH", "HOME", "LANG", "LC_ALL"})
                self.assertEqual(kwargs["timeout"], 15)
                self.assertEqual(kwargs["work_timeout"], 10)
                kwargs["on_spawn"](123)
                return result

            io = SimpleNamespace(run_capped=run)
            with mock.patch.object(lab, "tool_pin", return_value={"sha256": "a" * 64}):
                with self.assertRaisesRegex(ValueError, "failed_or_unknown"):
                    lab.public_command(io, ["/usr/bin/certutil", "-N"], root, root / "command")
            self.assertEqual(
                json.loads((root / "command/UNKNOWN.json").read_bytes())["state"], "UNKNOWN"
            )

    def test_source_has_real_WebAuthn_JS_no_login_or_TLS_shortcut(self):
        root = Path(__file__).resolve().parent
        body = (root / "browser_case.py").read_text(encoding="utf-8")
        tree = ast.parse(body)
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        launch = [
            node
            for node in calls
            if isinstance(node.func, ast.Attribute) and node.func.attr == "launch"
        ]
        self.assertEqual(len(launch), 1)
        options = {item.arg: item.value for item in launch[0].keywords}
        self.assertTrue(ast.literal_eval(options["chromium_sandbox"]))
        self.assertNotIn("--no-sandbox", body)
        self.assertNotIn("ignore_https_errors=True", body)
        self.assertNotIn("force_login", body)
        self.assertNotIn("DJANGO_ALLOW_ASYNC_UNSAFE", body)
        self.assertNotIn("storage_state=", body)
        self.assertNotIn('session["mfa_verified_at"]', body)
        self.assertIn("WebAuthn.addVirtualAuthenticator", body)
        self.assertIn("self.trust.update", body)
        self.assertIn("verify_authorization_evidence", body)
        self.assertIn('reverse("grant-review"', body)
        self.assertIn('name="Retirer le droit"', body)
        self.assertNotIn("review_grant(", body)
        constants = {
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        }
        self.assertIn('#pam-trust-form button[type="submit"]', constants)

    def test_controller_capture_precedes_failure_gate_and_full_P1G_stays_open(self):
        body = (Path(__file__).resolve().parent / "run_lab.py").read_text(encoding="utf-8")
        tree = ast.parse(body)
        capture_line = next(
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and node.value == "worker-data.json"
        )
        refusal_line = next(
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "need"
            and any(
                isinstance(child, ast.Attribute) and child.attr == "ok" for child in ast.walk(node)
            )
        )
        self.assertLess(capture_line, refusal_line)
        self.assertIn("test_pamolive_p1g_browser", body)
        self.assertIn("before[2] is None", body)
        self.assertIn('"VM_teardown_is_not_cleanup_evidence": True', body)
        self.assertIn('"full_P1G_qualified": False', body)
