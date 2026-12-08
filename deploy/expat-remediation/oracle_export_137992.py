"""Export only bounded public H1 receipts from the private 137992 oracle run."""

import io
import json
import re
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import need, read, sha

MAX_FILE = 8 * 1024**2
MAX_TOTAL = 64 * 1024**2
H1_NAMES = ("intent.json", "pid.json", "result.json", "stdout", "stderr")
H1_DIRS = (
    "authentication/debian-verify",
    "authentication/expat-verify",
    "authentication/python-verify",
    "before-build/configure", "before-build/build", "before-build/compile",
    "after-build/configure", "after-build/build", "after-build/compile",
    "before-16", "before-256", "after-16", "after-256",
)
PUBLIC = (
    "ORACLE-137992.json", "SOURCE-EQUIVALENCE.json", "LOCAL-BACKPORTS.json",
    "MOUNTS.json",
    "authentication/AUTHENTICATED.json",
) + tuple(f"{directory}/{name}" for directory in H1_DIRS for name in H1_NAMES)
BUILD_FAILURE_STEPS = (
    "before-build/configure", "before-build/build", "before-build/compile",
    "after-build/configure", "after-build/build", "after-build/compile",
)
NATIVE_FAILURE_STEPS = ("before-16", "before-256", "after-16", "after-256")
FAILURE_STEPS = BUILD_FAILURE_STEPS + NATIVE_FAILURE_STEPS
FAILURE_NAMES = H1_NAMES + ("unknown.json",)
FAILURE_STREAM_CAP = 128 * 1024
FAILURE_JSON_CAP = 16 * 1024


def validate_mounts(raw):
    receipt = json.loads(raw)
    need(type(receipt) is dict and
         set(receipt) == {"schema", "output", "workspace",
                          "separate_device", "product_qualified"}
         and receipt["schema"] == "pamolive.expat-137992-mounts/1"
         and receipt["separate_device"] is True
         and receipt["product_qualified"] is False,
         "oracle_mount_receipt")
    for name, noexec, cap in (("output", True, 128 * 1024**2),
                              ("workspace", False, 384 * 1024**2)):
        row = receipt[name]
        need(type(row) is dict and
             set(row) == {"readonly", "nosuid", "nodev", "noexec", "capacity_bytes"}
             and row["readonly"] is False and row["nosuid"] is True
             and row["nodev"] is True and row["noexec"] is noexec
             and type(row["capacity_bytes"]) is int
             and 0 < row["capacity_bytes"] <= cap,
             "oracle_mount_receipt")


def failure_payload(root):
    """Export only one failed build or native case's bounded H1 files."""
    root = Path(root).resolve(strict=True)
    need(root.is_dir(), "oracle_failure_root")
    failed = [step for step in FAILURE_STEPS
              if (root / step / "unknown.json").exists()]
    need(len(failed) == 1, "oracle_failure_step_closure")
    step = failed[0]
    payload = {}
    for name in FAILURE_NAMES:
        path = step + "/" + name
        cap = FAILURE_STREAM_CAP if name in ("stdout", "stderr") else FAILURE_JSON_CAP
        payload[path] = read(root / path, cap)
    validate_failure(payload, step)
    payload["MOUNTS.json"] = read(root / "MOUNTS.json", FAILURE_JSON_CAP)
    validate_mounts(payload["MOUNTS.json"])
    payload["FAILURE.json"] = (json.dumps({
        "schema": "pamolive.expat-137992-failure-diagnostic/1",
        "step": step, "product_qualified": False, "advisory_admitted": False,
        "private_sources_exported": False,
    }, sort_keys=True, indent=2) + "\n").encode()
    return payload


def validate_failure(payload, step):
    need(step in FAILURE_STEPS and
         set(payload) == {step + "/" + name for name in FAILURE_NAMES},
         "oracle_failure_member_closure")
    intent = json.loads(payload[step + "/intent.json"])
    pid = json.loads(payload[step + "/pid.json"])
    result = json.loads(payload[step + "/result.json"])
    unknown = json.loads(payload[step + "/unknown.json"])
    argv = intent.get("argv") if type(intent) is dict else None
    correct_command = False
    if step in BUILD_FAILURE_STEPS:
        phase, stage = step.split("-build/")
        cpu = {"configure": 120, "build": 300, "compile": 60}[stage]
        root = f"/oracle-work/run/{phase}/expat"
        expected_configure = ["/bin/sh", root + "/configure", "--disable-shared",
                              "--enable-static", "--disable-maintainer-mode"]
        if type(argv) is list and len(argv) >= 5:
            correct_command = (argv[:4] == ["/usr/bin/prlimit", "--as=1073741824",
                                            f"--cpu={cpu}", "--"]
                               and (argv[4:] == expected_configure
                                    if stage == "configure"
                                    else argv[4:] == ["/usr/bin/make", "-j1"]
                                    if stage == "build" else argv[4] == "/usr/bin/gcc")
                               and intent.get("tool_target") == "/usr/bin/prlimit")
    else:
        phase, n = step.split("-", 1)
        binary = f"/oracle-work/run/{phase}/expat/oracle-137992"
        correct_command = (type(intent) is dict and argv == [binary, n]
                           and intent.get("tool_target") == binary)
    need(type(intent) is dict and intent.get("state") == "PENDING"
         and correct_command
         and type(intent.get("tool_sha256")) is str
         and re.fullmatch(r"[0-9a-f]{64}", intent["tool_sha256"])
         and type(pid) is dict and type(pid.get("pid")) is int and pid["pid"] > 0
         and type(result) is dict and type(result.get("pid")) is int
         and result["pid"] == pid["pid"]
         and (result.get("returncode") is None
              or type(result.get("returncode")) is int)
         and (result.get("reason") is None
              or type(result.get("reason")) is str)
         and type(result.get("owned_child_reaped")) is bool
         and type(result.get("drains_complete")) is bool
         and not (result["returncode"] == 0 and result["reason"] is None
                  and result["owned_child_reaped"] and result["drains_complete"])
         and type(result.get("stdout_bytes")) is int
         and type(result.get("stderr_bytes")) is int
         and result["stdout_bytes"] == len(payload[step + "/stdout"])
         and result["stderr_bytes"] == len(payload[step + "/stderr"])
         and len(payload[step + "/stdout"]) <= FAILURE_STREAM_CAP
         and len(payload[step + "/stderr"]) <= FAILURE_STREAM_CAP
         and type(unknown) is dict and unknown == {"state": "UNKNOWN"},
         "oracle_failure_H1")


def validate_semantics(payload):
    """Replay the same success predicates before and after archive transport."""
    validate_mounts(payload["MOUNTS.json"])
    receipt = json.loads(payload["ORACLE-137992.json"])
    growth = receipt.get("growth") if type(receipt) is dict else None
    valid_growth = (type(growth) is dict and set(growth) == {"before", "after"}
                    and all(type(growth[phase]) is list
                            and len(growth[phase]) == 2
                            and all(type(value) is int for value in growth[phase])
                            for phase in ("before", "after"))
                    and growth == {"before": [16, 256], "after": [1, 1]})
    need(type(receipt) is dict and
         receipt.get("schema") == "pamolive.expat-137992-native-oracle/1"
         and receipt.get("product_qualified") is False
         and receipt.get("advisory_admitted") is False
         and valid_growth,
         "oracle_export_receipt")
    authentication = json.loads(payload["authentication/AUTHENTICATED.json"])
    signatures = authentication.get("signatures") if type(authentication) is dict else None
    need(type(signatures) is list and len(signatures) == 3
         and [row.get("purpose") for row in signatures if type(row) is dict]
         == ["debian", "expat", "python"]
         and authentication.get("trust")
         == "Root-approved exact publisher keys and purposes; not WOT/build attestation",
         "oracle_export_authentication")
    for directory in H1_DIRS:
        prefix = directory + "/"
        intent = json.loads(payload[prefix + "intent.json"])
        pid = json.loads(payload[prefix + "pid.json"])
        result = json.loads(payload[prefix + "result.json"])
        need(type(intent) is dict and intent.get("state") == "PENDING"
             and type(intent.get("argv")) is list
             and type(intent.get("tool_sha256")) is str
             and re.fullmatch(r"[0-9a-f]{64}", intent["tool_sha256"])
             and type(pid) is dict and type(pid.get("pid")) is int
             and type(result) is dict and type(result.get("pid")) is int
             and pid["pid"] == result["pid"]
             and type(result.get("returncode")) is int
             and result.get("returncode") == 0
             and result.get("reason") is None
             and result.get("owned_child_reaped") is True
             and result.get("drains_complete") is True
             and type(result.get("stdout_bytes")) is int
             and type(result.get("stderr_bytes")) is int
             and result.get("stdout_bytes") == len(payload[prefix + "stdout"])
             and result.get("stderr_bytes") == len(payload[prefix + "stderr"]),
             "oracle_export_H1")


def collect(root):
    """Validate complete success evidence before emitting a single archive byte."""
    root = Path(root).resolve(strict=True)
    need(root.is_dir() and len(PUBLIC) == len(set(PUBLIC)), "oracle_export_root")
    payload, total = {}, 0
    for name in PUBLIC:
        need(re.fullmatch(r"[A-Za-z0-9._/-]+", name) is not None
             and ".." not in Path(name).parts, "oracle_export_path")
        raw = read(root / name, MAX_FILE)
        total += len(raw)
        need(total <= MAX_TOTAL, "oracle_export_budget")
        payload[name] = raw
    validate_semantics(payload)
    manifest = {
        "schema": "pamolive.expat-137992-public-export/1",
        "files": {name: {"bytes": len(raw), "sha256": sha(raw)}
                  for name, raw in payload.items()},
        "private_sources_exported": False,
        "product_qualified": False,
    }
    payload["PUBLIC-MANIFEST.json"] = (json.dumps(manifest, sort_keys=True,
                                                   indent=2) + "\n").encode()
    need(sum(map(len, payload.values())) <= MAX_TOTAL, "oracle_export_budget")
    return payload


def write_canonical_tar(payload, output):
    """One deterministic TAR encoding; every header and padding byte matters."""
    with tarfile.open(fileobj=output, mode="w|") as archive:
        for name in sorted(payload):
            raw = payload[name]
            row = tarfile.TarInfo(name)
            row.size, row.mode, row.mtime = len(raw), 0o644, 0
            row.uid = row.gid = 0
            archive.addfile(row, io.BytesIO(raw))


def canonical_tar(payload):
    output = io.BytesIO()
    write_canonical_tar(payload, output)
    return output.getvalue()


def stream(root, output):
    write_canonical_tar(collect(root), output)


def verify_archive(path):
    raw = read(path, 96 * 1024**2)
    payload = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for row in archive:
            need(row.isfile() and row.name in set(PUBLIC) | {"PUBLIC-MANIFEST.json"}
                 and row.name not in payload and 0 <= row.size <= MAX_FILE,
                 "oracle_export_member")
            body = archive.extractfile(row).read(MAX_FILE + 1)
            need(len(body) == row.size, "oracle_export_member_size")
            payload[row.name] = body
    need(set(payload) == set(PUBLIC) | {"PUBLIC-MANIFEST.json"},
         "oracle_export_member_closure")
    data_end = sum(512 + ((len(body) + 511) // 512) * 512
                   for body in payload.values())
    archive_bytes = ((data_end + 1024 + 10239) // 10240) * 10240
    need(len(raw) == archive_bytes and raw[data_end:] == b"\0" * (archive_bytes - data_end),
         "oracle_export_trailing_data")
    need(raw == canonical_tar(payload), "oracle_export_canonical_tar")
    manifest_raw = payload.pop("PUBLIC-MANIFEST.json")
    manifest = json.loads(manifest_raw)
    need(type(manifest) is dict and
         manifest.get("schema") == "pamolive.expat-137992-public-export/1"
         and manifest.get("private_sources_exported") is False
         and manifest.get("product_qualified") is False
         and manifest.get("files") == {
             name: {"bytes": len(body), "sha256": sha(body)}
             for name, body in payload.items()
         }, "oracle_export_manifest")
    validate_semantics(payload)
    return {"schema": manifest["schema"], "archive_sha256": sha(raw),
            "files": len(payload), "product_qualified": False}


def stream_failure(root, output):
    payload = failure_payload(root)
    manifest = {
        "schema": "pamolive.expat-137992-failure-export/1",
        "files": {name: {"bytes": len(raw), "sha256": sha(raw)}
                  for name, raw in payload.items()},
        "private_sources_exported": False,
        "product_qualified": False,
    }
    payload["PUBLIC-MANIFEST.json"] = (json.dumps(manifest, sort_keys=True,
                                                   indent=2) + "\n").encode()
    need(sum(map(len, payload.values())) <= 512 * 1024, "oracle_failure_budget")
    write_canonical_tar(payload, output)


def verify_failure_archive(path):
    raw = read(path, 1024**2)
    payload, total = {}, 0
    allowed = {"FAILURE.json", "PUBLIC-MANIFEST.json", "MOUNTS.json"} | {
        step + "/" + name for step in FAILURE_STEPS for name in FAILURE_NAMES
    }
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for row in archive:
            cap = (FAILURE_STREAM_CAP if row.name.endswith(("/stdout", "/stderr"))
                   else FAILURE_JSON_CAP)
            need(row.isfile() and row.name in allowed and row.name not in payload
                 and 0 <= row.size <= cap,
                 "oracle_failure_member")
            total += row.size
            need(total <= 512 * 1024, "oracle_failure_budget")
            body = archive.extractfile(row).read(cap + 1)
            need(len(body) == row.size, "oracle_failure_member_size")
            payload[row.name] = body
    need("FAILURE.json" in payload and "PUBLIC-MANIFEST.json" in payload,
         "oracle_failure_member_closure")
    failure = json.loads(payload["FAILURE.json"])
    step = failure.get("step") if type(failure) is dict else None
    need(type(failure) is dict and step in FAILURE_STEPS
         and failure.get("schema") == "pamolive.expat-137992-failure-diagnostic/1"
         and failure.get("product_qualified") is False
         and failure.get("advisory_admitted") is False
         and failure.get("private_sources_exported") is False,
         "oracle_failure_receipt")
    need(set(payload) == {"FAILURE.json", "PUBLIC-MANIFEST.json", "MOUNTS.json"}
         | {step + "/" + name for name in FAILURE_NAMES},
         "oracle_failure_member_closure")
    archive_payload = dict(payload)
    manifest_raw = payload.pop("PUBLIC-MANIFEST.json")
    manifest = json.loads(manifest_raw)
    need(type(manifest) is dict
         and manifest.get("schema") == "pamolive.expat-137992-failure-export/1"
         and manifest.get("private_sources_exported") is False
         and manifest.get("product_qualified") is False
         and manifest.get("files") == {
             name: {"bytes": len(body), "sha256": sha(body)}
             for name, body in payload.items()}, "oracle_failure_manifest")
    validate_mounts(payload["MOUNTS.json"])
    validate_failure({name: body for name, body in payload.items()
                      if name not in ("FAILURE.json", "MOUNTS.json")}, step)
    data_end = sum(512 + ((len(body) + 511) // 512) * 512
                   for body in (*payload.values(), manifest_raw))
    archive_bytes = ((data_end + 1024 + 10239) // 10240) * 10240
    need(len(raw) == archive_bytes and raw[data_end:] == b"\0" * (archive_bytes - data_end),
         "oracle_failure_trailing_data")
    need(raw == canonical_tar(archive_payload), "oracle_failure_canonical_tar")
    return {"schema": manifest["schema"], "archive_sha256": sha(raw),
            "step": step, "returncode": json.loads(payload[step + "/result.json"])["returncode"],
            "product_qualified": False}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--failure":
        stream_failure(sys.argv[2], sys.stdout.buffer)
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-failure":
        print(json.dumps(verify_failure_archive(sys.argv[2]), sort_keys=True))
    elif len(sys.argv) == 2:
        stream(sys.argv[1], sys.stdout.buffer)
    else:
        need(len(sys.argv) == 3 and sys.argv[1] == "--verify",
             "usage_private_output_root_or_verify_archive")
        print(json.dumps(verify_archive(sys.argv[2]), sort_keys=True))
