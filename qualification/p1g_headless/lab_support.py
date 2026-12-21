"""Closed CI inputs and ephemeral TLS/NSS setup. No operation at import."""

import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

HOST = "pam.example.test"
BRANCH = "agent/p1-g-headless"
MAIN_BRANCH = "main"
MAIN_GATE_BRANCH = "agent/p1g-main-headless-gate"
MANDATE_REVIEW_BRANCH = "agent/p1g-mandate-withdrawal"
EVIDENCE_REVIEW_BRANCH = "agent/p1g-evidence-navigation-main"
CONVERGENCE_REVIEW_BRANCH = "agent/p1fg-convergence-main"
NATIVE_FLOW_BRANCH = "agent/p1g-native-browser-flow"
NATIVE_RDP_BRANCH = "agent/p1g-native-browser-rdp"
SCIM_JOURNEY_BRANCH = "agent/p1g-browser-scim-journey"
SCIM_JOINER_BRANCH = "agent/p1g-browser-scim-joiner"
SCIM_MOVER_BRANCH = "agent/p1g-browser-scim-mover"
SCIM_CUTOVER_BRANCH = "agent/p1g-browser-scim-cutover"
SCIM_DECISION_BRANCH = "agent/p1g-browser-approval-expiry"
SCIM_EXPIRY_BRANCH = "agent/scim-expiry-inflight-compensation"
REQUEST_DIAGNOSTIC_BRANCH = "agent/p1g-request-diagnostic"
SECURE_PREFIX = Path("/usr/lib/pamolive-ci-browser")
SECURE_TARGET = SECURE_PREFIX / "opt/google/chrome/chrome"
BOUNDED_SHA = "72b778ad6e441744e8bd9ac84ba7f47b1f6b577b7885a2e0daf3b4584cc0150a"
SDK_VERSION = "1.65.2"
SDK_NODE_BYTES = 150_348_872
SDK_NODE_SHA256 = "d931c649850ffa7155b8ceffb400dc916ef325866e509cc52ae36e33e8fbb9a9"
TEST_ERROR_TYPES = frozenset(
    {
        "AssertionError",
        "DatabaseError",
        "DoesNotExist",
        "IntegrityError",
        "OperationalError",
        "ProgrammingError",
        "SynchronousOnlyOperation",
        "TimeoutError",
        "ValueError",
    }
)

REQUEST_FIELDS = frozenset(
    {
        "identity",
        "account",
        "resource",
        "method",
        "fulfillment",
        "reason",
        "reference",
        "starts_at",
        "ends_at",
    }
)
REQUEST_CASES = frozenset(
    {"operator_stop", "endpoint_disable", "binding_revoke", "lease_expiry", "mandate_revoke"}
)


def closed_request_submission(
    case, status, form_present, non_field_error, field_errors, other_field_error
):
    """Record only bounded public form outcome; discard page text, values and URLs."""
    return {
        "case": case if case in REQUEST_CASES else "other",
        "status": status if type(status) is int and 100 <= status <= 599 else None,
        "form_present": form_present is True,
        "non_field_error": non_field_error is True,
        "field_errors": sorted(REQUEST_FIELDS.intersection(field_errors)),
        "other_field_error": other_field_error is True,
    }


def closed_test_error_type(traceback_text):
    """Export only a fixed exception category, never its message or traceback."""
    if not isinstance(traceback_text, str):
        return "other"
    lines = traceback_text[-1024:].splitlines()
    if not lines:
        return "other"
    name = lines[-1].partition(":")[0].strip().rsplit(".", 1)[-1]
    return name if name in TEST_ERROR_TYPES else "other"


def need(value, code):
    if not value:
        raise ValueError(code)


def is_main_target_pr(env):
    """Accept only an internal PR merge ref targeting the protected branch."""
    return (
        env.get("GITHUB_EVENT_NAME") == "pull_request"
        and env.get("GITHUB_BASE_REF") == MAIN_BRANCH
        and bool(env.get("GITHUB_HEAD_REF"))
        and env.get("P1G_HEAD_REPOSITORY") == "pamolive/PamOlive-Platform"
        and re.fullmatch(r"refs/pull/[1-9][0-9]{0,9}/merge", env.get("GITHUB_REF", ""))
        is not None
    )


def guard(env, *, platform=sys.platform, uid=None):
    uid = os.getuid() if uid is None and platform == "linux" else uid
    need(platform == "linux" and type(uid) is int and uid > 0, "linux_nonroot_required")
    need(
        env.get("GITHUB_ACTIONS") == "true"
        and env.get("PAMOLIVE_P1G_DISPOSABLE") == "1"
        and env.get("GITHUB_REPOSITORY") == "pamolive/PamOlive-Platform",
        "disposable_repository_required",
    )
    event = env.get("GITHUB_EVENT_NAME")
    main_target_pr = is_main_target_pr(env)
    main_push = (
        event == "push"
        and env.get("GITHUB_REF") == "refs/heads/" + MAIN_BRANCH
        and not env.get("GITHUB_HEAD_REF")
        and env.get("P1G_HEAD_REPOSITORY") == "pamolive/PamOlive-Platform"
    )
    main_gate_pr = (
        event == "pull_request"
        and env.get("GITHUB_HEAD_REF") == MAIN_GATE_BRANCH
        and env.get("P1G_HEAD_REPOSITORY") == "pamolive/PamOlive-Platform"
        and re.fullmatch(r"refs/pull/[1-9][0-9]{0,9}/merge", env.get("GITHUB_REF", ""))
        is not None
    )
    mandate_pr = (
        event == "pull_request"
        and env.get("GITHUB_HEAD_REF") == MANDATE_REVIEW_BRANCH
        and env.get("P1G_HEAD_REPOSITORY") == "pamolive/PamOlive-Platform"
        and re.fullmatch(r"refs/pull/[1-9][0-9]{0,9}/merge", env.get("GITHUB_REF", ""))
        is not None
    )
    allowed = event == "push" and not env.get("GITHUB_HEAD_REF") and env.get("GITHUB_REF") in {
        "refs/heads/" + BRANCH,
        "refs/heads/" + MAIN_BRANCH,
    }
    if event == "push" and env.get("GITHUB_REF") == "refs/heads/" + MAIN_BRANCH:
        allowed = main_push
    allowed |= (
        event == "pull_request"
        and env.get("GITHUB_HEAD_REF")
        in {
            BRANCH,
            MAIN_GATE_BRANCH,
            MANDATE_REVIEW_BRANCH,
            EVIDENCE_REVIEW_BRANCH,
            CONVERGENCE_REVIEW_BRANCH,
            NATIVE_FLOW_BRANCH,
            NATIVE_RDP_BRANCH,
            SCIM_JOURNEY_BRANCH,
            SCIM_JOINER_BRANCH,
            SCIM_MOVER_BRANCH,
            SCIM_CUTOVER_BRANCH,
            SCIM_DECISION_BRANCH,
            SCIM_EXPIRY_BRANCH,
            REQUEST_DIAGNOSTIC_BRANCH,
        }
        and env.get("P1G_HEAD_REPOSITORY") == "pamolive/PamOlive-Platform"
    )
    allowed |= main_target_pr
    if event == "pull_request" and env.get("GITHUB_HEAD_REF") == MAIN_GATE_BRANCH:
        allowed = main_gate_pr
    if event == "pull_request" and env.get("GITHUB_HEAD_REF") == MANDATE_REVIEW_BRANCH:
        allowed = mandate_pr
    need(
        allowed and re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", "")) is not None,
        "closed_event_ref_required",
    )
    need(
        all(
            re.fullmatch(r"[1-9][0-9]{0,19}", env.get(key, "")) is not None
            for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")
        ),
        "closed_run_identity",
    )
    url = urlsplit(env.get("DATABASE_URL", ""))
    need(
        url.scheme == "postgresql"
        and url.hostname == "127.0.0.1"
        and url.username == "p1g"
        and bool(url.password)
        and url.path == "/pamolive_p1g"
        and url.port is not None
        and 1024 <= url.port <= 65535
        and not url.query
        and not url.fragment,
        "loopback_disposable_database_required",
    )
    rdp_disposable = env.get("P1G_RDP_DISPOSABLE") == "1"
    scim_disposable = env.get("P1G_SCIM_DISPOSABLE") == "1"
    need(
        (
            rdp_disposable
            and not scim_disposable
            and (
                main_push
                or main_target_pr
                or main_gate_pr
                or mandate_pr
                or (
                    event == "pull_request"
                    and env.get("GITHUB_HEAD_REF") in {
                        NATIVE_RDP_BRANCH, SCIM_CUTOVER_BRANCH, CONVERGENCE_REVIEW_BRANCH
                    }
                )
            )
            and env.get("PAMOLIVE_TEST_DATABASE_NAME") == "test_pamolive_p1g_browser_rdp"
        )
        or (
            scim_disposable
            and not rdp_disposable
            and (
                main_push
                or main_target_pr
                or main_gate_pr
                or (
                    event == "pull_request"
                    and env.get("GITHUB_HEAD_REF")
                    in {
                        SCIM_JOURNEY_BRANCH,
                        SCIM_JOINER_BRANCH,
                        SCIM_MOVER_BRANCH,
                        SCIM_CUTOVER_BRANCH,
                        SCIM_DECISION_BRANCH,
                        SCIM_EXPIRY_BRANCH,
                        CONVERGENCE_REVIEW_BRANCH,
                    }
                )
            )
            and env.get("PAMOLIVE_TEST_DATABASE_NAME") == "test_pamolive_p1g_browser_scim"
        )
        or (
            not rdp_disposable
            and not scim_disposable
            and (
                main_push
                or main_target_pr
                or main_gate_pr
                or mandate_pr
                or (
                    event == "pull_request"
                    and env.get("GITHUB_HEAD_REF") in {
                        SCIM_CUTOVER_BRANCH,
                        CONVERGENCE_REVIEW_BRANCH,
                        REQUEST_DIAGNOSTIC_BRANCH,
                    }
                )
            )
            and env.get("P1G_NATIVE_DISPOSABLE") == "1"
            and env.get("PAMOLIVE_TEST_DATABASE_NAME") == "test_pamolive_p1g_browser_ssh"
        )
        or (
            not rdp_disposable
            and not scim_disposable
            and not (
                (main_push or main_target_pr or main_gate_pr or mandate_pr)
                and env.get("P1G_NATIVE_DISPOSABLE") == "1"
            )
            and not (
                env.get("GITHUB_HEAD_REF") in {
                    SCIM_CUTOVER_BRANCH,
                    CONVERGENCE_REVIEW_BRANCH,
                    REQUEST_DIAGNOSTIC_BRANCH,
                }
                and env.get("P1G_NATIVE_DISPOSABLE") == "1"
            )
            and env.get("PAMOLIVE_TEST_DATABASE_NAME") == "test_pamolive_p1g_browser"
        ),
        "fresh_test_database_required",
    )


def same_origin(url, origin):
    try:
        parsed, base = urlsplit(url), urlsplit(origin)
        return (
            parsed.scheme == base.scheme == "https"
            and parsed.hostname == base.hostname == HOST
            and parsed.port == base.port
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


def source_binding(repo, receipt, revision):
    reader = bounded(repo)
    raw = reader.read_regular(receipt, 2 * 1024**2)
    value = json.loads(raw)
    need(
        value.get("schema") == "pamolive.committed-build-context.v1"
        and value.get("revision") == revision
        and isinstance(value.get("files"), dict),
        "source_revision",
    )
    pin_name = "qualification/p1g_headless/ui-input-pins.json"
    pin_raw = reader.read_regular(repo / pin_name, 32768)
    need(
        hashlib.sha256(pin_raw).hexdigest() == value["files"].get(pin_name),
        "UI_pin_manifest_drift",
    )
    pins = json.loads(pin_raw)
    need(isinstance(pins, dict) and len(pins) == 30, "UI_input_pin_budget")
    result = {}
    for name, expected in pins.items():
        path = Path(name)
        need(
            not path.is_absolute()
            and ".." not in path.parts
            and str(path.as_posix()) == name
            and len(name) <= 256,
            "UI_input_path",
        )
        source = repo / name
        need(
            not source.is_symlink() and source.is_file() and source.stat().st_size <= 1024**2,
            "UI_input_file",
        )
        digest = hashlib.sha256(reader.read_regular(source, 1024**2)).hexdigest()
        need(digest == expected == value["files"].get(name), "UI_input_drift")
        result[name] = digest
    return {
        "revision": revision,
        "context_receipt_SHA256": hashlib.sha256(raw).hexdigest(),
        "reviewed_UI_inputs": result,
    }


def fresh_write(path, body, mode=0o600):
    with path.open("xb") as stream:
        need(stream.write(body) == len(body), "short_write")
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)


def resources(root):
    with Path("/proc/meminfo").open("rb") as stream:
        body = stream.read(65537)
    need(len(body) <= 65536, "meminfo_budget")
    match = re.findall(rb"(?m)^MemAvailable:\s+([0-9]+) kB$", body)
    need(len(match) == 1, "meminfo_shape")
    available = int(match[0]) * 1024
    disk = os.statvfs(root)
    free = disk.f_bavail * disk.f_frsize
    need(available >= 3072 * 1024**2 and free >= 8 * 1024**3, "browser_resource_minimum")
    return {
        "MemAvailable_bytes": available,
        "workspace_free_bytes": free,
        "reservation_or_continued_availability_claimed": False,
    }


def tool_pin(path, *, root_owner=True, cap=512 * 1024**2):
    need(path.is_absolute() and path.resolve(strict=True) == path, "tool_alias_refused")
    before = path.lstat()

    def identity(row):
        return (
            row.st_dev,
            row.st_ino,
            row.st_mode,
            row.st_uid,
            row.st_gid,
            row.st_nlink,
            row.st_size,
            row.st_mtime_ns,
            row.st_ctime_ns,
        )

    need(
        stat.S_ISREG(before.st_mode)
        and before.st_nlink == 1
        and not before.st_mode & 0o6022
        and 0 < before.st_size <= cap
        and before.st_uid == (0 if root_owner else os.getuid()),
        "tool_type_owner_mode",
    )
    if root_owner:
        for parent in path.parents:
            row = parent.lstat()
            need(
                stat.S_ISDIR(row.st_mode) and row.st_uid == 0 and not row.st_mode & 0o022,
                "tool_parent_writable_or_alias",
            )
    digest, count, magic = hashlib.sha256(), 0, b""
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        need(identity(opened) == identity(before), "tool_fd_identity")
        while chunk := stream.read(min(1024**2, cap + 1 - count)):
            count += len(chunk)
            need(count <= cap, "tool_byte_budget")
            if not magic:
                magic = chunk[:4]
            digest.update(chunk)
    after = path.lstat()
    need(
        identity(before) == identity(after) and count == before.st_size and magic == b"\x7fELF",
        "tool_changed_or_not_ELF",
    )
    return {
        "sha256": digest.hexdigest(),
        "bytes": count,
        "uid": before.st_uid,
        "mode": stat.S_IMODE(before.st_mode),
    }


def chrome_tool_diagnostic(error, *, phase):
    """Last fixed-path metadata only; neither admission nor the failed stat itself."""
    if phase != "chrome_tool_preflight":
        return None
    codes = {
        "tool_alias_refused",
        "tool_type_owner_mode",
        "tool_parent_writable_or_alias",
        "tool_fd_identity",
        "tool_byte_budget",
        "tool_changed_or_not_ELF",
    }
    code = "unknown"
    if (
        type(error) is ValueError
        and len(error.args) == 1
        and type(error.args[0]) is str
        and error.args[0] in codes
    ):
        code = error.args[0]
    leaf = {
        "state": "unknown",
        "type": "unknown",
        "uid": None,
        "gid": None,
        "mode": None,
        "nlink": None,
        "size_bytes": None,
        "alias": None,
    }
    path = SECURE_TARGET
    try:
        info = path.lstat()
        fields = (
            (info.st_mode, 0o177777),
            (info.st_uid, 2**32 - 1),
            (info.st_gid, 2**32 - 1),
            (info.st_nlink, 2**32 - 1),
            (info.st_size, 2**63 - 1),
        )
        if all(type(value) is int and 0 <= value <= bound for value, bound in fields):
            kind = (
                "regular"
                if stat.S_ISREG(info.st_mode)
                else "directory"
                if stat.S_ISDIR(info.st_mode)
                else "symlink"
                if stat.S_ISLNK(info.st_mode)
                else "other"
            )
            leaf.update(
                state="observed",
                type=kind,
                uid=info.st_uid,
                gid=info.st_gid,
                mode=stat.S_IMODE(info.st_mode),
                nlink=info.st_nlink,
                size_bytes=info.st_size,
            )
            try:
                leaf["alias"] = path.resolve(strict=True) != path
            except (OSError, RuntimeError, ValueError):
                pass
    except FileNotFoundError:
        leaf.update(state="absent", type="absent")
    except (OSError, RuntimeError, ValueError, AttributeError):
        pass
    return {"schema": "pamolive.p1g-chrome-tool-diagnostic/1", "code": code, "leaf": leaf}


def bounded(repo):
    path = repo / "deploy/expat-remediation/bounded_io.py"
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == BOUNDED_SHA, "bounded_helper_pin")
    spec = importlib.util.spec_from_file_location("p1g_bounded", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def public_command(io, args, home, journal, *, seconds=10, cap=65536):
    before = tool_pin(Path(args[0]))
    journal.mkdir(mode=0o700)
    fresh_write(journal / "intent.json", json.dumps({"state": "PENDING", "tool": before}).encode())
    try:
        result = io.run_capped(
            args,
            env={"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C", "LC_ALL": "C"},
            cwd=str(home),
            timeout=seconds + 5,
            work_timeout=seconds,
            stdout_cap=cap,
            stderr_cap=cap,
            total_cap=2 * cap,
            on_spawn=lambda pid: fresh_write(
                journal / "pid.json", json.dumps({"pid": pid}).encode()
            ),
            owned_session=True,
        )
        fresh_write(journal / "result.json", json.dumps(result.facts()).encode())
        need(
            result.ok
            and result.spawn_attempted is True
            and type(result.pid) is int
            and result.pid > 0
            and type(result.returncode) is int
            and result.returncode == 0
            and result.reason is None
            and result.owned_child_reaped is True
            and result.drains_complete is True
            and result.killed_owned_child is False
            and result.exception_type is None
            and result.cleanup_exception_type is None
            and not result.stderr,
            "public_command_failed_or_unknown",
        )
        need(tool_pin(Path(args[0])) == before, "public_tool_changed")
    except BaseException:
        fresh_write(journal / "UNKNOWN.json", b'{"state":"UNKNOWN"}\n')
        raise
    return result.stdout, {"tool": before, "process": result.facts()}


def prepare_tls(private, repo):
    """Only in the explicitly admitted disposable Linux job, never on preparation PC."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(UTC)
    ca_key, leaf_key = (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "PamOlive P1G synthetic TLS root")]
    )
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), True
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(ca_key, hashes.SHA256())
    )
    fresh_write(private / "ca.der", ca.public_bytes(serialization.Encoding.DER))
    fresh_write(private / "server.pem", leaf.public_bytes(serialization.Encoding.PEM))
    fresh_write(
        private / "server.key",
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    # No CA private key is written. Server key and empty NSS DB stay private, never artifacts.
    home = private / "browser-home"
    home.mkdir(mode=0o700)
    database = home / ".local/share/pki/nssdb"
    database.mkdir(mode=0o700, parents=True)
    io = bounded(repo)
    base = ["/usr/bin/certutil", "-d", "sql:" + str(database)]
    receipts = []
    for index, args in enumerate(
        (
            base + ["-N", "--empty-password"],
            base
            + [
                "-A",
                "-n",
                "PamOlive P1G synthetic TLS root",
                "-t",
                "C,,",
                "-i",
                str(private / "ca.der"),
            ],
        )
    ):
        out, facts = public_command(io, args, home, private / f"nss-{index}")
        need(out == b"", "nss_unexpected_stdout")
        receipts.append(facts)
    der, facts = public_command(
        io, base + ["-L", "-n", "PamOlive P1G synthetic TLS root", "-r"], home, private / "nss-2"
    )
    need(der == ca.public_bytes(serialization.Encoding.DER), "nss_CA_export_changed")
    receipts.append(facts)
    listing, facts = public_command(io, base + ["-L"], home, private / "nss-3")
    need(
        len(re.findall(rb"(?m)^PamOlive P1G synthetic TLS root\s+C,,\s*$", listing)) == 1,
        "nss_CA_trust_wrong",
    )
    receipts.append(facts)
    return {
        "CA_DER_SHA256": hashlib.sha256(der).hexdigest(),
        "NSS_commands": receipts,
        "browser_home": str(home),
        "server_certificate": str(private / "server.pem"),
        "server_key": str(private / "server.key"),
    }
