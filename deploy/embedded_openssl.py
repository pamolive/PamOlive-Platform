"""Bind the OpenSSL shipped inside the reviewed cryptography wheel to its image bytes."""

import re

try:
    from deploy import native_inventory, python_materials
except ModuleNotFoundError:  # Direct invocation of native_sbom.py.
    import native_inventory
    import python_materials

MANIFEST = "/usr/share/pamolive/python-materials/python-materials.linux-amd64.json"
EXTENSION = "/usr/local/lib/python3.12/site-packages/cryptography/hazmat/bindings/_rust.abi3.so"
READ_PATHS = (MANIFEST, EXTENSION)
RECEIPT_SCHEMA = "pamolive.python-native-image/2"

# Verified against the wheel RECORD, the installed ELF and the pyca 50.0.2 changelog.
PACKAGE_VERSION = "50.0.2"
PACKAGE_PURL = f"pkg:pypi/cryptography@{PACKAGE_VERSION}"
WHEEL_SHA256 = "9dab55f57c74c3cad24c323bacbbd04be4705ba6eb0d92e920b1fc4837ed5079"
ELF_SHA256 = "1e5d23fa66915204b9b67202a46993844d81cda56f6ad52cead2def37617ee29"
OPENSSL_VERSION = "4.0.3"
REF = f"urn:pamolive:native:cryptography:openssl:{OPENSSL_VERSION}"
PURL = f"pkg:generic/openssl@{OPENSSL_VERSION}"
CPE = f"cpe:2.3:a:openssl:openssl:{OPENSSL_VERSION}:*:*:*:*:*:*:*"


def identity():
    return {
        "package": "cryptography",
        "package_version": PACKAGE_VERSION,
        "wheel_sha256": WHEEL_SHA256,
        "extension": EXTENSION,
        "extension_sha256": ELF_SHA256,
        "openssl_version": OPENSSL_VERSION,
    }


def inspect_facts(facts, manifest, manifest_sha256, *, require):
    installed_manifest = facts.captured.get(MANIFEST, b"")
    require(python_materials.sha(installed_manifest) == manifest_sha256,
            "embedded_openssl_manifest")
    wheels = [row for row in manifest["materials"] if row["name"] == "cryptography"
              and "runtime" in row["roles"]]
    require(len(wheels) == 1 and wheels[0]["kind"] == "wheel"
            and wheels[0]["version"] == PACKAGE_VERSION and wheels[0]["sha256"] == WHEEL_SHA256,
            "embedded_openssl_wheel")
    file = facts.attributes.get(EXTENSION, {})
    binary = facts.captured.get(EXTENSION, b"")
    require(file.get("uid") == 0 and file.get("gid") == 0 and file.get("mode") in (0o644, 0o755)
            and file.get("has_capability") is False and python_materials.sha(binary) == ELF_SHA256,
            "embedded_openssl_elf")
    linkage = native_inventory.observe_elf_needed(binary)
    versions = set(re.findall(rb"\bOpenSSL ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)\b", binary))
    require(linkage["status"] == "observed"
            and not any(name.startswith(("libssl.so", "libcrypto.so"))
                        for name in linkage["needed"])
            and versions == {OPENSSL_VERSION.encode("ascii")}, "embedded_openssl_linkage")
    return identity()


def component(observation, *, require):
    require(observation == identity(), "embedded_openssl_observation")
    return {
        "type": "library", "name": "openssl", "version": OPENSSL_VERSION,
        "bom-ref": REF, "purl": PURL, "cpe": CPE,
        "properties": [
            {"name": "pamolive:embedded-openssl:path", "value": observation["extension"]},
            {"name": "pamolive:embedded-openssl:elf-sha256",
             "value": observation["extension_sha256"]},
            {"name": "pamolive:embedded-openssl:wheel-sha256",
             "value": observation["wheel_sha256"]},
        ],
    }


def owner_component(components, *, require):
    owners = [row for row in components if row.get("name", "").casefold() == "cryptography"]
    require(len(owners) == 1 and owners[0].get("version") == PACKAGE_VERSION
            and owners[0].get("type") == "library"
            and owners[0].get("purl", PACKAGE_PURL) == PACKAGE_PURL
            and isinstance(owners[0].get("bom-ref"), str) and owners[0]["bom-ref"],
            "embedded_openssl_owner")
    return owners[0]


def identifies_component(row):
    return (
        row.get("bom-ref") == REF or row.get("purl") == PURL or row.get("cpe") == CPE
        or (row.get("name", "").casefold() == "openssl" and row.get("version") == OPENSSL_VERSION)
    )


def verify_sbom(sbom, observation, archive_sha256, *, require):
    top = sbom.get("components", [])
    wheel = owner_component(top, require=require)
    require(wheel.get("purl") == PACKAGE_PURL, "embedded_openssl_owner")
    owner = wheel["bom-ref"]
    pending = [sbom]
    matches = []
    owners = 0
    while pending:
        row = pending.pop()
        if isinstance(row, dict):
            owners += row.get("bom-ref") == owner
            if identifies_component(row):
                matches.append(row)
            pending.extend(row.values())
        elif isinstance(row, list):
            pending.extend(row)
    expected = component(observation, require=require)
    require(owners == 1, "embedded_openssl_owner_ref")
    require(matches == [expected] and expected in top, "embedded_openssl_sbom_component")
    edges = [item for item in sbom.get("dependencies", [])
             if REF in item.get("dependsOn", []) or item.get("ref") == owner]
    require(len(edges) == 1 and edges[0].get("ref") == owner
            and edges[0]["dependsOn"].count(REF) == 1, "embedded_openssl_sbom_dependency")
    binding = [p["value"] for p in sbom.get("metadata", {}).get("properties", [])
               if p["name"] == "pamolive:sbom:embedded-openssl-archive-sha256"]
    require(binding == [archive_sha256], "embedded_openssl_sbom_archive")
