"""Bind a reviewed cryptography wheel to the OpenSSL package in the same image."""

import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from urllib.parse import quote

from deploy import embedded_openssl, native_inventory, openssl_trixie_materials, python_materials

SCHEMA = "pamolive.python-native-image/3"
QUALIFICATION_SCHEMA = "pamolive.cryptography-shared-openssl/1"
QUALIFICATION = "deploy/cryptography-shared/qualification.json"
INSTALLED_QUALIFICATION = "/usr/share/pamolive/python-materials/cryptography-shared.json"
RUNTIME_LOCK = "/usr/share/pamolive/python-materials/requirements-python-product-linux.lock"
LIBRARIES = ("libcrypto.so.3", "libssl.so.3")
PROVIDER = "libssl3t64"
ELF_PATHS = openssl_trixie_materials.ELF_BY_PACKAGE[PROVIDER]
READ_PATHS = (INSTALLED_QUALIFICATION, RUNTIME_LOCK, *ELF_PATHS)
ARCHIVE_PROPERTY = "pamolive:sbom:shared-openssl-archive-sha256"
PROFILE_PROPERTY = "pamolive:sbom:shared-openssl-qualification-sha256"
WHEEL_PROPERTY = "pamolive:cryptography:wheel-sha256"
EXTENSION_PROPERTY = "pamolive:cryptography:elf-sha256"
SHA = re.compile(r"[0-9a-f]{64}")
PROFILE_LIMIT = 8192
LIVE_PROBE = """
import hashlib
import json
import ssl
from pathlib import Path

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.bindings import _rust
from OpenSSL import SSL

version = ssl.OPENSSL_VERSION
assert version.startswith("OpenSSL 3.5.10 ") and version == backend.openssl_version_text()
assert SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode("ascii") == version
assert SSL.Context(SSL.TLS_METHOD)
loaded = {line.split(maxsplit=5)[-1] for line in Path("/proc/self/maps").read_text().splitlines()
          if "/libcrypto.so" in line or "/libssl.so" in line}
print(json.dumps({"cryptography": cryptography.__version__, "extension": _rust.__file__,
                  "libraries": {path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
                                for path in sorted(loaded)}}))
"""


def inspect_facts(facts, repo, *, require):
    # The checked-out subject decides which image profile is valid. An image
    # cannot select its own expected library, wheel or receipt hashes.
    path = repo / QUALIFICATION
    installed = facts.captured.get(INSTALLED_QUALIFICATION)
    lock = facts.captured.get(RUNTIME_LOCK)
    require(not path.is_symlink(), "shared_openssl_qualification_alias")
    if not path.exists():
        require(installed is None and lock is None, "unreviewed_shared_openssl")
        return None

    from deploy.qualify_image_scan import json_bytes

    require(
        path.is_file() and path.resolve().is_relative_to(repo.resolve()),
        "shared_openssl_qualification_path",
    )
    with path.open("rb") as stream:
        raw = stream.read(PROFILE_LIMIT + 1)
    require(
        installed == raw
        and facts.attributes.get(INSTALLED_QUALIFICATION)
        == {
            "uid": 0,
            "gid": 0,
            "mode": 0o444,
            "has_capability": False,
        },
        "shared_openssl_installed_qualification",
    )
    profile = json_bytes(raw, maximum=PROFILE_LIMIT)
    sha_fields = {
        "wheel_sha256",
        "extension_sha256",
        "openssl_receipt_sha256",
        "runtime_lock_sha256",
    }
    require(
        type(profile) is dict
        and profile.keys() == sha_fields | {"schema"}
        and profile["schema"] == QUALIFICATION_SCHEMA
        and all(type(profile[key]) is str and SHA.fullmatch(profile[key]) for key in sha_fields),
        "shared_openssl_qualification_schema",
    )
    require(
        type(lock) is bytes
        and 0 < len(lock) <= 16 * 1024
        and python_materials.sha(lock) == profile["runtime_lock_sha256"]
        and facts.attributes.get(RUNTIME_LOCK)
        == {
            "uid": 0,
            "gid": 0,
            "mode": 0o444,
            "has_capability": False,
        },
        "shared_openssl_runtime_lock",
    )
    wheels = [
        line
        for line in (value.strip() for value in lock.decode("ascii").splitlines())
        if re.match(r"(?i)^cryptography[=\s@\[]", line)
    ]
    require(
        wheels
        == [
            f"cryptography=={embedded_openssl.PACKAGE_VERSION}"
            f" --hash=sha256:{profile['wheel_sha256']}"
        ]
        and profile["wheel_sha256"] != embedded_openssl.WHEEL_SHA256,
        "shared_openssl_wheel",
    )

    ssl = openssl_trixie_materials.select(profile["openssl_receipt_sha256"])
    version = ssl.VERSION
    require(version.startswith("3.5.10-"), "shared_openssl_package_version")
    libraries = ssl.load_reviewed()["installed_elf_sha256"]
    library_hashes = {path: libraries[path] for path in ELF_PATHS}
    for path, digest in {
        embedded_openssl.EXTENSION: profile["extension_sha256"],
        **library_hashes,
    }.items():
        attrs = facts.attributes.get(path, {})
        binary = facts.captured.get(path, b"")
        require(
            attrs.get("uid") == 0
            and attrs.get("gid") == 0
            and attrs.get("mode") in (0o644, 0o755)
            and attrs.get("has_capability") is False
            and python_materials.sha(binary) == digest,
            "shared_openssl_elf",
        )
    binary = facts.captured[embedded_openssl.EXTENSION]
    dynamic = native_inventory.elf_dynamic(binary, observe_needed=True)
    markers = set(re.findall(rb"\bOpenSSL ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)\b", binary))
    require(
        dynamic is not None
        and not dynamic["rpath"]
        and not dynamic["runpath"]
        and {name for name in dynamic["needed"] if name.startswith(("libssl.so", "libcrypto.so"))}
        == set(LIBRARIES)
        and markers == {b"3.5.10"},
        "shared_openssl_dynamic_linkage",
    )
    return {
        "qualification_sha256": python_materials.sha(raw),
        "openssl_package_version": version,
        "openssl_receipt_sha256": profile["openssl_receipt_sha256"],
        "libraries": library_hashes,
        "wheel_sha256": profile["wheel_sha256"],
        "extension_sha256": profile["extension_sha256"],
    }


def provider_reference(components, dependencies, observation, *, require):
    version = observation["openssl_package_version"]
    candidates = [row for row in components if row.get("name") == PROVIDER]
    purl = (
        f"pkg:deb/debian/{PROVIDER}@{quote(version, safe='')}"
        "?arch=amd64&distro=debian-13&upstream=openssl"
    )
    require(
        len(candidates) == 1
        and candidates[0].get("type") == "library"
        and candidates[0].get("version") == version
        and candidates[0].get("purl") == purl,
        "shared_openssl_sbom_provider",
    )
    provider = candidates[0]
    require(
        [
            prop.get("value")
            for prop in provider.get("properties", [])
            if prop.get("name") == "pamolive:debian:receipt-sha256"
        ]
        == [observation["openssl_receipt_sha256"]],
        "shared_openssl_sbom_receipt",
    )
    require(observation["libraries"].keys() == set(ELF_PATHS), "shared_openssl_sbom_library_set")
    refs = []
    for path, digest in observation["libraries"].items():
        files = [
            item
            for item in components
            if {"name": "pamolive:native:path", "value": path} in item.get("properties", [])
        ]
        require(
            len(files) == 1
            and files[0].get("type") == "file"
            and files[0].get("name") == PurePosixPath(path).name
            and files[0].get("hashes") == [{"alg": "SHA-256", "content": digest}],
            "shared_openssl_sbom_library",
        )
        refs.append(files[0]["bom-ref"])
    edges = [edge for edge in dependencies if edge.get("ref") == provider["bom-ref"]]
    require(
        len(edges) == 1 and sorted(edges[0].get("dependsOn", [])) == sorted(refs),
        "shared_openssl_sbom_provider_edges",
    )
    return provider["bom-ref"]


def verify_sbom(sbom, observation, archive_sha256, *, require):
    components, dependencies = sbom.get("components", []), sbom.get("dependencies", [])
    owner = embedded_openssl.owner_component(components, require=require)
    require(owner.get("purl") == embedded_openssl.PACKAGE_PURL, "shared_openssl_sbom_owner")
    for name, key in ((WHEEL_PROPERTY, "wheel_sha256"), (EXTENSION_PROPERTY, "extension_sha256")):
        require(
            [prop.get("value") for prop in owner.get("properties", []) if prop.get("name") == name]
            == [observation[key]],
            "shared_openssl_sbom_wheel_identity",
        )
    provider = provider_reference(components, dependencies, observation, require=require)
    edges = [edge for edge in dependencies if edge.get("ref") == owner["bom-ref"]]
    require(
        len(edges) == 1 and edges[0].get("dependsOn", []).count(provider) == 1,
        "shared_openssl_sbom_dependency",
    )
    pending = [sbom]
    references = dict.fromkeys((owner["bom-ref"], provider), 0)
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            require(not embedded_openssl.identifies_component(item), "unexpected_embedded_openssl")
            ref = item.get("bom-ref")
            if ref in references:
                references[ref] += 1
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    require(
        len(references) == 2 and all(count == 1 for count in references.values()),
        "shared_openssl_sbom_reference",
    )
    properties = sbom.get("metadata", {}).get("properties", [])
    for name, value in (
        (ARCHIVE_PROPERTY, archive_sha256),
        (PROFILE_PROPERTY, observation["qualification_sha256"]),
    ):
        require(
            [prop["value"] for prop in properties if prop["name"] == name] == [value],
            "shared_openssl_sbom_binding",
        )
    require(
        not any(
            prop["name"] == "pamolive:sbom:embedded-openssl-archive-sha256" for prop in properties
        ),
        "unexpected_embedded_openssl_sbom_binding",
    )


def verify_live():
    from deploy.util_linux_trixie_materials import has_capability

    repo = Path(__file__).resolve().parents[1]
    captured = {
        path: python_materials.regular(Path(path))
        for path in (
            embedded_openssl.EXTENSION,
            *READ_PATHS,
        )
    }
    attributes = {
        path: {
            "uid": stat.st_uid,
            "gid": stat.st_gid,
            "mode": stat.st_mode & 0o7777,
            "has_capability": has_capability(Path(path)),
        }
        for path in captured
        for stat in (Path(path).stat(),)
    }
    facts = SimpleNamespace(captured=captured, attributes=attributes)
    reviewed = inspect_facts(facts, repo, require=python_materials.require)
    python_materials.require(reviewed is not None, "shared_openssl_qualification_required")
    expected = {
        "cryptography": embedded_openssl.PACKAGE_VERSION,
        "extension": embedded_openssl.EXTENSION,
        "libraries": reviewed["libraries"],
    }
    for package in ("ssl", "OpenSSL"):
        observed = json.loads(
            subprocess.check_output(
                [sys.executable, "-I", "-B", "-c", f"import {package}\n" + LIVE_PROBE],
                timeout=30,
            )
        )
        python_materials.require(observed == expected, "shared_openssl_live_binding")


if __name__ == "__main__":
    verify_live()
