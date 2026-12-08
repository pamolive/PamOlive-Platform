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
    "authentication/AUTHENTICATED.json",
) + tuple(f"{directory}/{name}" for directory in H1_DIRS for name in H1_NAMES)


def validate_semantics(payload):
    """Replay the same success predicates before and after archive transport."""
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


def stream(root, output):
    payload = collect(root)
    with tarfile.open(fileobj=output, mode="w|") as archive:
        for name in sorted(payload):
            raw = payload[name]
            row = tarfile.TarInfo(name)
            row.size, row.mode, row.mtime = len(raw), 0o644, 0
            row.uid = row.gid = 0
            archive.addfile(row, io.BytesIO(raw))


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
    manifest = json.loads(payload.pop("PUBLIC-MANIFEST.json"))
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


if __name__ == "__main__":
    if len(sys.argv) == 2:
        stream(sys.argv[1], sys.stdout.buffer)
    else:
        need(len(sys.argv) == 3 and sys.argv[1] == "--verify",
             "usage_private_output_root_or_verify_archive")
        print(json.dumps(verify_archive(sys.argv[2]), sort_keys=True))
