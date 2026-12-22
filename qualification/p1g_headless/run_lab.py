"""Explicit disposable CI owner; public typed facts only, private logs never uploaded."""

import argparse
import io
import json
import os
import re
import secrets
import stat
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from qualification.p1g_headless import lab_support as support  # noqa: E402


def worker_schema(*, native=False, rdp=False, scim=False):
    if scim:
        return "pamolive.p1g-scim-browser-worker/5"
    if rdp:
        return "pamolive.p1g-rdp-browser-worker/2"
    return "pamolive.p1g-native-browser-worker/5" if native else "pamolive.p1g-browser-worker/1"


def success_state(*, native=False, rdp=False, scim=False):
    if scim:
        return "OBSERVED_SYNTHETIC_SCIM_BROWSER_JOURNEYS"
    if rdp:
        return "OBSERVED_SYNTHETIC_NATIVE_RDP"
    return (
        "OBSERVED_SYNTHETIC_NATIVE_SSH_REVOCATIONS_AND_EXPIRY"
        if native
        else "OBSERVED_SYNTHETIC_INCREMENT_ONLY"
    )


def checked_paint_helper(environment):
    """Pass only the compiled, private test decoder to the disposable worker."""
    expected = Path(environment["RUNNER_TEMP"]).resolve(strict=True) / "paint-probe"
    actual = Path(environment.get("PAMOLIVE_PAINT_PROOF_HELPER", ""))
    row = expected.lstat()
    support.need(
        actual == expected
        and stat.S_ISREG(row.st_mode)
        and stat.S_IMODE(row.st_mode) == 0o700
        and row.st_uid == os.getuid(),
        "owned_paint_decoder_required",
    )
    return str(expected)


def scim_facts_complete(value):
    return (
        value.get("single_intent_end_to_end") is True
        and value.get("synthetic_SCIM_add_remove_confirmed") is True
        and value.get("synthetic_SCIM_joiner_leaver_confirmed") is True
        and value.get("synthetic_SCIM_mover_confirmed") is True
        and value.get("synthetic_SCIM_cutover_confirmed") is True
        and value.get("synthetic_SCIM_explicit_deny_confirmed") is True
        and value.get("synthetic_SCIM_expired_vote_refused") is True
    )


def expected_tests(*, native=False, rdp=False, scim=False):
    return 6 if scim else 5 if native else 2 if rdp else 1


def test_database_name(*, native=False, rdp=False, scim=False, head_ref="", main_push=False):
    if scim:
        return "test_pamolive_p1g_browser_scim"
    if rdp:
        return "test_pamolive_p1g_browser_rdp"
    if native and (
        main_push
        or head_ref in {
            support.SCIM_CUTOVER_BRANCH,
            support.CONVERGENCE_REVIEW_BRANCH,
            support.MAIN_GATE_BRANCH,
            support.MANDATE_REVIEW_BRANCH,
            support.REQUEST_DIAGNOSTIC_BRANCH,
        }
    ):
        return "test_pamolive_p1g_browser_ssh"
    return "test_pamolive_p1g_browser"


def admitted_report(report, *, native=False, rdp=False, scim=False):
    return (
        isinstance(report, dict)
        and report.get("schema") == worker_schema(native=native, rdp=rdp, scim=scim)
        and report.get("state") == success_state(native=native, rdp=rdp, scim=scim)
        and report.get("tests") == expected_tests(native=native, rdp=rdp, scim=scim)
        and report.get("full_P1G_qualified") is False
    )


def paths(*, native=False, rdp=False, scim=False):
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    name = os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
    suffix = "-scim" if scim else "-rdp" if rdp else "-native" if native else ""
    return (
        root / ("p1g-private" + suffix + "-" + name),
        root / ("p1g-headless" + suffix + "-" + name),
    )


def worker(private, *, native=False, rdp=False, scim=False):
    need = support.need
    row = private.lstat()
    need(
        stat.S_ISDIR(row.st_mode)
        and stat.S_IMODE(row.st_mode) == 0o700
        and row.st_uid == os.getuid()
        and private.resolve(strict=True) == private,
        "private_worker_directory",
    )
    value = {
        "schema": worker_schema(native=native, rdp=rdp, scim=scim),
        "state": "FAILED_OR_UNKNOWN",
        "phase": "TLS_setup",
        "tests": 0,
        "failures": 0,
        "errors": 0,
        "skips": 0,
        "full_P1G_qualified": False,
        "OS_or_VM_resources_released": False,
    }
    result = None
    try:
        value["phase"] = "source_binding"
        value["source"] = support.source_binding(
            REPO, Path(os.environ["RUNNER_TEMP"]) / "p1g-source.json", os.environ["GITHUB_SHA"]
        )
        value["phase"] = "resource_preflight"
        value["resources_before_browser"] = support.resources(private)
        value["phase"] = "chrome_tool_preflight"
        chrome_preflight = support.tool_pin(support.SECURE_TARGET)
        value["phase"] = "TLS_setup"
        tls = support.prepare_tls(private, REPO)
        tls["browser_binary_pin"] = chrome_preflight
        os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
        import django

        django.setup()
        from django.db import connections
        from django.test.runner import DiscoverRunner

        from qualification.p1g_headless import browser_case

        browser_case.TLS.update(tls)
        if scim:
            from qualification.p1g_headless.scim_browser_case import P1GBrowserSCIM
            from qualification.p1g_headless.scim_cutover_browser_case import P1GBrowserScimCutover
            from qualification.p1g_headless.scim_decision_browser_case import (
                P1GBrowserScimDenied,
                P1GBrowserScimExpired,
            )
            from qualification.p1g_headless.scim_joiner_browser_case import P1GBrowserScimJoiner
            from qualification.p1g_headless.scim_mover_browser_case import P1GBrowserScimMover

            cases = (
                P1GBrowserSCIM,
                P1GBrowserScimJoiner,
                P1GBrowserScimMover,
                P1GBrowserScimCutover,
                P1GBrowserScimDenied,
                P1GBrowserScimExpired,
            )
        elif rdp:
            from qualification.p1g_headless.rdp_browser_case import (
                NativeP1GBrowserRDP,
                NativeP1GBrowserRDPMandateRevoke,
            )

            cases = (NativeP1GBrowserRDP, NativeP1GBrowserRDPMandateRevoke)
        elif native:
            from qualification.p1g_headless.native_browser_case import (
                NativeP1GBrowser,
                NativeP1GBrowserBindingRevoke,
                NativeP1GBrowserEndpointDisable,
                NativeP1GBrowserLeaseExpiry,
                NativeP1GBrowserMandateRevoke,
            )

            cases = (
                NativeP1GBrowser,
                NativeP1GBrowserEndpointDisable,
                NativeP1GBrowserBindingRevoke,
                NativeP1GBrowserLeaseExpiry,
                NativeP1GBrowserMandateRevoke,
            )
        else:
            cases = (browser_case.P1GBrowser,)
        value["phase"] = "fresh_PostgreSQL_precondition"
        connection = connections["default"]

        def database_state():
            with connection.cursor() as cursor:
                cursor.execute("SHOW server_version_num")
                version = cursor.fetchone()[0]
                cursor.execute("SELECT oid FROM pg_database WHERE datname = %s", ["pamolive_p1g"])
                original = cursor.fetchone()
                cursor.execute(
                    "SELECT oid FROM pg_database WHERE datname = %s",
                    [
                        test_database_name(
                            native=native,
                            rdp=rdp,
                            scim=scim,
                            head_ref=os.environ.get("GITHUB_HEAD_REF", ""),
                            main_push=(
                                os.environ.get("GITHUB_EVENT_NAME") == "push"
                                and os.environ.get("GITHUB_REF") == "refs/heads/main"
                            ),
                        )
                    ],
                )
                exists = cursor.fetchone()
            return version, original, exists

        before = database_state()
        need(
            before[0] == "170012" and before[1] is not None and before[2] is None,
            "fresh_database_or_version_refused",
        )
        connection.close()

        class PrivateRunner(unittest.TextTestRunner):
            def __init__(self, **kwargs):
                kwargs["stream"] = io.StringIO()
                super().__init__(**kwargs)

            def run(self, suite):
                nonlocal result
                result = super().run(suite)
                return result

        runner = DiscoverRunner(verbosity=0, interactive=False, keepdb=False)
        runner.test_runner = PrivateRunner
        value["phase"] = (
            "browser_synthetic_SCIM_journey"
            if scim
            else "browser_native_RDP"
            if rdp
            else "browser_native_SSH"
            if native
            else "browser_increment"
        )
        failed = runner.run_tests([f"{case.__module__}.{case.__name__}" for case in cases])
        value.update(browser_case.FACTS)
        value["tests"], value["failures"], value["errors"], value["skips"] = (
            result.testsRun,
            len(result.failures),
            len(result.errors),
            len(result.skipped),
        )
        value["failure_source_lines"] = sorted(
            {
                int(line)
                for _, text in result.failures + result.errors
                for line in re.findall(
                    r"(?:native_|rdp_|scim_joiner_|scim_mover_|scim_cutover_|scim_decision_|scim_)?"
                    r'browser_case\.py["\x27], line ([0-9]{1,5})',
                    text,
                )
            }
        )
        value["test_error_type_hints"] = sorted(
            {support.closed_test_error_type(text) for _, text in result.failures + result.errors}
        )
        after = database_state()
        value["fresh_test_database_absent_after_runner"] = after[2] is None
        value["base_database_OID_preserved"] = before[1] == after[1]
        value["TLS"] = {"CA_DER_SHA256": tls["CA_DER_SHA256"], "NSS_commands": tls["NSS_commands"]}
        value["live_server_thread_closed"] = all(
            not case.server_thread.is_alive() for case in cases
        )
        need(
            failed == 0
            and value["tests"] == len(cases) == expected_tests(native=native, rdp=rdp, scim=scim)
            and not value["skips"]
            and value["SDK_cleanup_completed"] is True
            and value["browser_E2E_executed"] is True
            and (
                not native
                or (
                    value["native_PAM_transport_observed"] is True
                    and value["browser_native_stop_and_recording_verified"] is True
                    and value["browser_native_endpoint_disable_verified"] is True
                    and value["browser_native_binding_revoke_verified"] is True
                    and value["browser_native_real_clock_lease_expiry_verified"] is True
                    and value["browser_native_same_mandate_withdrawal_verified"] is True
                )
            )
            and (
                not rdp
                or (
                    value["native_RDP_transport_observed"] is True
                    and value["browser_native_RDP_stop_recording_verified"] is True
                    and value["browser_native_RDP_same_mandate_withdrawal_verified"] is True
                )
            )
            and (not scim or scim_facts_complete(value))
            and value["live_server_thread_closed"] is True
            and value["fresh_test_database_absent_after_runner"] is True
            and value["base_database_OID_preserved"] is True,
            "increment_not_complete",
        )
        value["state"] = success_state(native=native, rdp=rdp, scim=scim)
    except BaseException as error:
        value["error_class"] = type(error).__name__
        diagnostic = support.chrome_tool_diagnostic(error, phase=value["phase"])
        if diagnostic is not None:
            value["chrome_tool_diagnostic"] = diagnostic
        # No exception text/DOM/traceback/password/TOTP/private key or signed proof is public.
        existing = sys.modules.get("qualification.p1g_headless.browser_case")
        if existing is not None and existing.FACTS["phase"] != "not_started":
            value.update(existing.FACTS)
    support.fresh_write(private / "worker-report.json", json.dumps(value, indent=2).encode())
    expected_state = success_state(native=native, rdp=rdp, scim=scim)
    return 0 if value["state"] == expected_state else 42


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--native", action="store_true")
    parser.add_argument("--rdp", action="store_true")
    parser.add_argument("--scim", action="store_true")
    args = parser.parse_args()
    support.need(sum((args.native, args.rdp, args.scim)) <= 1, "one_browser_transport_required")
    support.guard(os.environ)
    if args.native or args.rdp:
        support.need(os.environ.get("P1G_NATIVE_DISPOSABLE") == "1", "native_disposable_required")
    if args.rdp:
        support.need(os.environ.get("P1G_RDP_DISPOSABLE") == "1", "rdp_disposable_required")
        checked_paint_helper(os.environ)
        expected = (
            Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
            / (
                "p1g-rdp-peer-"
                + os.environ["GITHUB_RUN_ID"]
                + "-"
                + os.environ["GITHUB_RUN_ATTEMPT"]
            )
            / "peer.sock"
        )
        actual = Path(os.environ.get("P1G_RDP_SOCKET", ""))
        parent = expected.parent.lstat()
        socket_row = expected.lstat()
        support.need(
            actual == expected
            and stat.S_ISDIR(parent.st_mode)
            and stat.S_IMODE(parent.st_mode) == 0o700
            and parent.st_uid == os.getuid()
            and stat.S_ISSOCK(socket_row.st_mode)
            and stat.S_IMODE(socket_row.st_mode) == 0o600
            and socket_row.st_uid == os.getuid(),
            "private_rdp_socket_required",
        )
    if args.scim:
        support.need(os.environ.get("P1G_SCIM_DISPOSABLE") == "1", "scim_disposable_required")
    os.umask(0o077)
    private, public = paths(native=args.native, rdp=args.rdp, scim=args.scim)
    support.need(
        REPO == Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "p1g-source",
        "committed_source_directory_required",
    )
    if args.worker:
        return worker(private, native=args.native, rdp=args.rdp, scim=args.scim)
    private.mkdir(mode=0o700)
    public.mkdir(mode=0o700)
    worker_home = private / "worker-home"
    worker_home.mkdir(mode=0o700)
    io_helper = support.bounded(REPO)
    keys = {
        "GITHUB_ACTIONS",
        "GITHUB_REPOSITORY",
        "GITHUB_EVENT_NAME",
        "GITHUB_REF",
        "GITHUB_HEAD_REF",
        "GITHUB_SHA",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "P1G_HEAD_REPOSITORY",
        "PAMOLIVE_P1G_DISPOSABLE",
        "P1G_NATIVE_DISPOSABLE",
        "P1G_RDP_DISPOSABLE",
        "P1G_RDP_SOCKET",
        "PAMOLIVE_PAINT_PROOF_HELPER",
        "P1G_SCIM_DISPOSABLE",
        "PAMOLIVE_TEST_DATABASE_NAME",
        "DATABASE_URL",
        "RUNNER_TEMP",
    }
    env = {key: os.environ[key] for key in keys if key in os.environ}
    env.update(
        PATH="/usr/bin:/bin",
        LANG="C.UTF-8",
        LC_ALL="C.UTF-8",
        HOME=str(worker_home),
        SECRET_KEY=secrets.token_urlsafe(48),
        PAMOLIVE_ENCRYPTION_KEY=secrets.token_urlsafe(48),
    )
    support.fresh_write(
        public / "intent.json",
        json.dumps(
            {
                "state": "PENDING",
                "revision": env["GITHUB_SHA"],
                "work_seconds": 600,
                "cleanup_reserve_seconds": 60,
                "scope": (
                    "six_synthetic_browser_SCIM_journeys_not_full_P1G"
                    if args.scim
                    else "one_synthetic_browser_WSS_RDP_case_not_full_P1G"
                    if args.rdp
                    else "four_synthetic_browser_WSS_SSH_cases_not_full_P1G"
                    if args.native
                    else "one_synthetic_UI_increment_not_full_P1G"
                ),
            }
        ).encode(),
    )
    try:
        outcome = io_helper.run_capped(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).resolve()),
                "--worker",
                *(["--native"] if args.native else []),
                *(["--rdp"] if args.rdp else []),
                *(["--scim"] if args.scim else []),
            ],
            env=env,
            cwd=str(REPO),
            timeout=660,
            work_timeout=600,
            stdout_cap=262144,
            stderr_cap=262144,
            total_cap=524288,
            owned_session=True,
            on_spawn=lambda pid: support.fresh_write(
                public / "pid.json", json.dumps({"pid": pid}).encode()
            ),
        )
        support.fresh_write(private / "stdout.private", outcome.stdout)
        support.fresh_write(private / "stderr.private", outcome.stderr)
        facts = outcome.facts()
        support.fresh_write(public / "process.json", json.dumps(facts, indent=2).encode())
        # Failure diagnostics must be captured before outcome.ok refuses them.
        worker_path = private / "worker-report.json"
        if worker_path.exists():
            raw = io_helper.read_regular(worker_path, 65536)
            packet = json.loads(raw)
            support.need(
                packet.get("schema")
                == worker_schema(native=args.native, rdp=args.rdp, scim=args.scim)
                and packet.get("state")
                in {
                    "FAILED_OR_UNKNOWN",
                    success_state(native=args.native, rdp=args.rdp, scim=args.scim),
                },
                "worker_diagnostic_shape",
            )
            support.fresh_write(public / "worker-data.json", raw)
        support.need(
            outcome.ok
            and outcome.spawn_attempted
            and not outcome.killed_owned_child
            and outcome.exception_type is None
            and outcome.cleanup_exception_type is None,
            "worker_failed_or_unknown",
        )
        raw = io_helper.read_regular(private / "worker-report.json", 65536)
        report = json.loads(raw)
        support.need(
            admitted_report(report, native=args.native, rdp=args.rdp, scim=args.scim),
            "worker_packet_refused",
        )
        support.fresh_write(public / "report.json", raw)
        return 0
    except BaseException as error:
        support.fresh_write(
            public / "UNKNOWN.json",
            json.dumps(
                {
                    "state": "FAILED_OR_UNKNOWN",
                    "error_class": type(error).__name__,
                    "all_descendants_closed": False,
                    "full_P1G_qualified": False,
                    "VM_teardown_is_not_cleanup_evidence": True,
                }
            ).encode(),
        )
        return 42


if __name__ == "__main__":
    raise SystemExit(main())
