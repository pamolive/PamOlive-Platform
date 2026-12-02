"""Bind the reviewed GCC consumer payload to the scanned image archive."""

import hashlib
import json
from pathlib import Path

from qualification.debian_138_refresh.verify_refresh import controls

PROFILE = Path("deploy/gcc-consumer-rebuild/qualification.json")
INSTALLED_PROFILE = f"/app/{PROFILE.as_posix()}"
PROFILE_SHA256 = "2360e8042eb549c7f76c2bc60154ba033cb9f8c6fb1228a28dac236fdfe127d4"
STATUS = "/var/lib/dpkg/status"
RUNTIME = {"apt": ("apt", "libapt-pkg7.0"), "icu": ("libicu76",), "harfbuzz": ("libharfbuzz0b",)}


def load_profile(repo=None):
    root = Path(__file__).resolve().parents[1] if repo is None else repo
    path = root / PROFILE
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 16 * 1024:
        raise ValueError("Invalid GCC consumer qualification file")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROFILE_SHA256:
        raise ValueError("The GCC consumer qualification changed")
    profile = json.loads(raw)
    if (profile["schema"] != "pamolive.gcc-consumer-runtime/2"
            or {name: set(packages) for name, packages in profile["packages"].items()}
            != {name: set(packages) for name, packages in RUNTIME.items()}
            or len(profile["installed_elf_sha256"]) != 27
            or len(profile["runtime_aliases"]) != 15):
        raise ValueError("Invalid GCC consumer qualification")
    return profile, raw


def inspect_facts(facts, repo, *, require):
    profile, raw = load_profile(repo)
    require(facts.captured is not None and facts.entries is not None
            and facts.attributes is not None, "gcc_runtime_archive_facts")
    require(facts.captured.get(INSTALLED_PROFILE) == raw
            and facts.attributes.get(INSTALLED_PROFILE) == {
                "uid": 0, "gid": 0, "mode": 0o644, "has_capability": False,
            }, "gcc_runtime_installed_profile")
    status = facts.captured.get(STATUS)
    require(isinstance(status, bytes), "gcc_runtime_missing_dpkg_status")
    expected = {}
    for source, packages in profile["packages"].items():
        for package, record in packages.items():
            prefix, suffix = f"{package}_", "_amd64.deb"
            filename = record["filename"]
            require(filename.startswith(prefix) and filename.endswith(suffix),
                    "gcc_runtime_package_filename")
            expected[package] = (source, filename[len(prefix):-len(suffix)])
    observed = {}
    for row in controls(status):
        package = row.get("Package")
        if package not in expected or row.get("Status") != "install ok installed":
            continue
        source, version = expected[package]
        require(package not in observed and row.get("Version") == version
                and row.get("Architecture") == "amd64"
                and row.get("Source", package) in {source, f"{source} ({version})"},
                "gcc_runtime_package_identity")
        observed[package] = {"source": source, "version": version}
    require(observed.keys() == expected.keys(), "gcc_runtime_package_set")

    for name, digest in profile["installed_elf_sha256"].items():
        row = facts.entries.get(name, {})
        require(row.get("type") in {"elf", "hardlink"} and row.get("class") == 64
                and row.get("machine") == 62 and row.get("sha256") == digest,
                "gcc_runtime_elf_identity")
    for name, target in profile["runtime_aliases"].items():
        require(facts.entries.get(name) == {"path": name, "type": "symlink", "target": target},
                "gcc_runtime_alias_identity")
    return {
        "schema": "pamolive.gcc-consumer-runtime-archive/1",
        "qualification_sha256": PROFILE_SHA256,
        "packages": observed,
        "installed_elf_sha256": profile["installed_elf_sha256"],
        "runtime_aliases": profile["runtime_aliases"],
    }
