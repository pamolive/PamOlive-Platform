"""Bind the locally built Python wheels to the effective lock and shipped image."""

import argparse
import csv
import hashlib
import io
import json
import re
from pathlib import Path

PROFILE = "deploy/gcc-native-wheels/qualification.json"
PREFIX = "/usr/share/pamolive/python-materials/"
INSTALLED_PROFILE = PREFIX + "gcc-native-wheels.json"
BASE_LOCK = PREFIX + "requirements-python-product-linux.lock"
EFFECTIVE_LOCK = PREFIX + "requirements-python-effective-linux.lock"
SITE = "/usr/local/lib/python3.12/site-packages/"
SCHEMA = "pamolive.rebuilt-native-python/1"
PRODUCT_LOCK_SHA256 = "78cb8e6a78458349ec19cf979d7f1f6bcb7562c58c6e92cb41403268943a6405"
PROJECTS = {
    "bcrypt": ("5.0.0", "bcrypt/_bcrypt", ()),
    "cbor2": ("6.2.1", "cbor2/_cbor2", ("cbor2",)),
    "cffi": ("2.1.1", "_cffi_backend", ("cffi-gen-src",)),
    "websockets": ("17.4", "websockets/speedups", ("websockets",)),
}
RECORDS = {name: SITE + f"{name}-{version}.dist-info/RECORD"
           for name, (version, _, _) in PROJECTS.items()}
READ_PATHS = (INSTALLED_PROFILE, BASE_LOCK, EFFECTIVE_LOCK, *RECORDS.values())
SHA = re.compile(r"[a-f0-9]{64}")
LOCK_ENTRY = re.compile(r"([a-z0-9_.-]+)(==[^ ]+ --hash=sha256:)([a-f0-9]{64})")
FIXED_FILE = {"uid": 0, "gid": 0, "mode": 0o444, "has_capability": False}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_fields(items):
    values = dict(items)
    if len(values) != len(items):
        raise ValueError("Duplicate native wheel qualification field")
    return values


def parse_profile(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= 8192:
        raise ValueError("Native wheel qualification size")
    profile = json.loads(raw, object_pairs_hook=unique_fields)
    if (type(profile) is not dict or profile.keys() != {"schema", "projects"}
            or profile["schema"] != SCHEMA or type(profile["projects"]) is not dict
            or profile["projects"].keys() != PROJECTS.keys()):
        raise ValueError("Native wheel qualification profile")
    for name, row in profile["projects"].items():
        version, extension, console = PROJECTS[name]
        expected = {
            "version": version,
            "native_path": SITE + extension + ".cpython-312-x86_64-linux-gnu.so",
            "record_path": RECORDS[name],
            "console_scripts": list(console),
        }
        digests = {"wheel_sha256", "native_sha256", "record_sha256"}
        if (type(row) is not dict or row.keys() != expected.keys() | digests
                or any(row[key] != value for key, value in expected.items())
                or any(type(row[key]) is not str or not SHA.fullmatch(row[key])
                       for key in digests)):
            raise ValueError(f"Native wheel qualification mismatch: {name}")
    return profile["projects"]


def runtime_lock(original, profile):
    if type(original) is not bytes or sha(original) != PRODUCT_LOCK_SHA256:
        raise ValueError("Unexpected baseline Python product lock")
    lines, replaced = [], set()
    for line in original.decode("ascii").splitlines():
        match = LOCK_ENTRY.fullmatch(line)
        if match and match[1] in profile:
            name, marker, vendor_sha = match.groups()
            row = profile[name]
            if (name in replaced or marker != f"=={row['version']} --hash=sha256:"
                    or vendor_sha == row["wheel_sha256"]):
                raise ValueError(f"Cannot replace reviewed Python wheel: {name}")
            line = f"{name}{marker}{row['wheel_sha256']}"
            replaced.add(name)
        lines.append(line)
    if replaced != PROJECTS.keys():
        raise ValueError("Missing native Python wheel in product lock")
    return ("\n".join(lines) + "\n").encode("ascii")


def packaged_record_sha(raw, row):
    if type(raw) is not bytes or not 0 < len(raw) <= 16 * 1024:
        raise ValueError("Installed native wheel RECORD size")
    try:
        rows = list(csv.reader(io.StringIO(raw.decode("utf-8"), newline=""), strict=True))
    except csv.Error as error:
        raise ValueError("Invalid native wheel RECORD CSV") from error
    if any(len(entry) != 3 for entry in rows) or len({entry[0] for entry in rows}) != len(rows):
        raise ValueError("Invalid or duplicated native wheel RECORD entry")
    installer_entries = {
        row["record_path"].removesuffix("RECORD").removeprefix(SITE) + filename
        for filename in ("INSTALLER", "REQUESTED")
    } | {"../../../bin/" + name for name in row["console_scripts"]}
    packaged = sorted(entry for entry in rows if entry[0] not in installer_entries)
    return sha(json.dumps(packaged, separators=(",", ":"), ensure_ascii=True).encode("ascii"))


def verify_installed(name, row, record, native_sha):
    if (packaged_record_sha(record, row) != row["record_sha256"]
            or native_sha != row["native_sha256"]):
        raise ValueError(f"Installed native wheel differs: {name}")


def inspect_facts(facts, repo):
    path = repo / PROFILE
    installed = not facts[0].isdisjoint((INSTALLED_PROFILE, EFFECTIVE_LOCK))
    if not path.exists() and not path.is_symlink() and not installed:
        return None
    if (path.is_symlink() or not path.is_file() or facts.captured is None
            or facts.entries is None or facts.attributes is None):
        raise ValueError("Missing native wheel qualification or image data")
    raw = bounded_read(path, 8192)
    profile = parse_profile(raw)
    if (facts.captured.get(INSTALLED_PROFILE) != raw
            or any(facts.attributes.get(name) != FIXED_FILE
                   for name in (INSTALLED_PROFILE, EFFECTIVE_LOCK))):
        raise ValueError("Native wheel qualification is absent or not root-owned and read-only")
    effective = runtime_lock(facts.captured.get(BASE_LOCK), profile)
    if effective != facts.captured.get(EFFECTIVE_LOCK):
        raise ValueError("Effective application wheel lock differs from the verified overlay")
    for name, row in profile.items():
        entry = facts.entries.get(row["native_path"], {})
        if (entry.get("type"), entry.get("class"), entry.get("machine")) != ("elf", 64, 62):
            raise ValueError(f"Installed native wheel ELF identity differs: {name}")
        verify_installed(name, row, facts.captured.get(row["record_path"]), entry.get("sha256"))
    return {"schema": SCHEMA, "profile_sha256": sha(raw),
            "effective_lock_sha256": sha(effective), "projects": profile}


def bounded_read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"Input exceeds size budget: {path.name}")
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("lock", "verify-installed"))
    args = parser.parse_args(argv)
    profile = parse_profile(bounded_read(Path(INSTALLED_PROFILE), 8192))
    effective = runtime_lock(bounded_read(Path(BASE_LOCK), 16 * 1024), profile)
    if args.action == "lock":
        path = Path(EFFECTIVE_LOCK)
        with path.open("xb") as output:
            output.write(effective)
        path.chmod(0o444)
        return
    if bounded_read(Path(EFFECTIVE_LOCK), 16 * 1024) != effective:
        raise ValueError("Effective application wheel lock differs from the verified overlay")
    for name, row in profile.items():
        record = bounded_read(Path(row["record_path"]), 16 * 1024)
        with Path(row["native_path"]).open("rb") as binary:
            native_sha = hashlib.file_digest(binary, "sha256").hexdigest()
        verify_installed(name, row, record, native_sha)


if __name__ == "__main__":
    main()
