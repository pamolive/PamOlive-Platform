"""Verify the qualified Trixie u2 Kerberos backport in the active image.

Package hashes are fixed to two independent Linux builds of the same source.
The qualification receipt records tests; the verifier independently compares
package payloads, installed versions, active ELF bytes and versioned exports.
"""

import argparse
import hashlib
import json
from pathlib import Path

try:
    from deploy import krb5_inventory as legacy
    from deploy import krb5_official as deb
except ModuleNotFoundError:
    import krb5_inventory as legacy
    import krb5_official as deb

VERSION = "1.21.3-5+deb13u2+pamolive2"
BASELINE = "1.21.3-5+deb13u2"
PREFIX = "/usr/share/pamolive/krb5-u2-backport"
MANIFEST_PATH = PREFIX + "/inventory.json"
SCHEMA = "pamolive.krb5-u2-backport-inventory.v1"
REPORT_SCHEMA = "pamolive.krb5-u2-backport-report.v1"
RUNTIME = deb.RUNTIME
ALL = deb.ALL
PACKAGE_SHA256 = {
    "krb5-multidev": "5a3586e9f6c9b7255991f3376ff57fb1fd12898aa85a5405425a1375dd6bb44b",
    "libgssapi-krb5-2": "ef1c691b63b17be87ffa8a8ba6525a81ded6fccd31e882720f411b175758ff07",
    "libgssrpc4t64": "5f6cefd7135c3ca6139fccb1b1da6755ab2ba4d205f54256f467345d3fe6f83d",
    "libk5crypto3": "b61567c109f32a2c83bf511e9d3fed955ed2005c686edab412e3468243b17807",
    "libkadm5clnt-mit12": "1e52b90316915f724d886d12625961a9f3559072b5113507da33fd74b32aa605",
    "libkadm5srv-mit12": "52adbf4ba84b7b1c2ac14d735bde818e08e3984298089f12b790911a37e7dafa",
    "libkdb5-10t64": "a69cdcee00fb872b8c886ec78be9dc75f2c49f7630a744a8546dd3b43ccb0019",
    "libkrb5-3": "e0492e5497775f205320b330efaafb324f0bb9b6fda4f1e181930f3821497d5c",
    "libkrb5-dev": "d95a233195149e295ecb18d42f2b6c6f5f34b00e42a5e88a597ce813d1014128",
    "libkrb5support0": "da60ef57eb11f87435471672f8dbe93ee0d66572c832ce8b5e511b9ca13fd04f",
}
ABI = {
    "libgssapi-krb5-2": (171, "cca26b66225c33cb83da15a516922795df12f292bca90d23d09d3d77181e4a94"),
    "libk5crypto3": (107, "b2cf7cbaa77165d8d6f0bcd7294a4c8476a033e01705627cb760303ed4601215"),
    "libkrb5-3": (657, "f7f635232ccd9ccaa388ad9d3e9e45b09952874cc55055c73fdc8c79df1f0848"),
    "libkrb5support0": (101, "0c86c87a4931a4fd746531b649eafaa5ab8d7efec2b8bc53d9103e8f6753cbd0"),
}
KDC_MARKER = b"*** Success: CVE-2026-137717 regression test\n"
EVIDENCE_SHA256 = {
    "stock.json": "d2691c0626b75d03a380b56680de3616f891e73a0da9f1fd4b3fe6756d548b28",
    "candidate.json": "178338b415e1662c7c53314c748d24332ae6b3f3945f6e6717a080b548076545",
    "skipped-tests.txt": "1d914165246363917ffcc912f1e637b64f86d343db3bad73c7e762519bba1202",
}
EXPECTED_SKIPS = [
    "*** Skipping: keyring collection tests: keyring support not built",
    "*** Skipping: keyring ccache tests: keyring support not built",
    "*** Skipping: LDAP KDB tests: slapd not found",
    "*** Skipping: sn2princ tests: cannot forward resolve ptr-mismatch.kerberos.org",
]


class BackportError(ValueError):
    """Closed error code for build and archive verification."""


def need(condition, code):
    if not condition:
        raise BackportError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def package_path(name):
    need(name in ALL, "package_name")
    return PREFIX + "/" + name + ".deb"


def soname_path(name):
    return deb.soname_path(name)


def qualification(raw, buildinfo_raw, marker_raw):
    need(marker_raw == KDC_MARKER, "kdc_regression_missing")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise BackportError("qualification_json") from exc
    need(isinstance(value, dict) and value.get("schema") ==
         "pamolive.krb5-trixie-backport-qualification/1" and
         value.get("baseline") == BASELINE and value.get("candidate") == VERSION and
         value.get("archives") == PACKAGE_SHA256 and
         value.get("buildinfo_sha256") == sha(buildinfo_raw) and
         value.get("sdk_smoke_verified") is True and
         value.get("kdc_regression_verified") is True and
         value.get("skipped_tests") == EXPECTED_SKIPS, "qualification_identity")
    abi = value.get("abi")
    need(isinstance(abi, dict) and abi.get("all_old_exports_preserved") is True and
         abi.get("candidate_additions") == dict.fromkeys(RUNTIME, []) and
         abi.get("product_admission") is False, "qualification_abi")
    return value


def installed_versions(status_raw, expected):
    versions = {}
    for row in deb.status_paragraphs(status_raw):
        name = row.get("Package")
        if name in expected:
            need(name not in versions and row.get("Status") == "install ok installed" and
                 row.get("Architecture") == "amd64", "installed_package_identity")
            versions[name] = row.get("Version")
    need(versions == dict.fromkeys(expected, VERSION), "installed_package_versions")
    return versions


def validate_manifest(value):
    need(isinstance(value, dict) and set(value) ==
         {"schema", "version", "packages", "libraries", "qualification_sha256"} and
         value["schema"] == SCHEMA and value["version"] == VERSION and
         value["packages"] == dict.fromkeys(RUNTIME, VERSION) and
         isinstance(value["qualification_sha256"], str) and
         legacy.SHA.fullmatch(value["qualification_sha256"]), "manifest_schema")
    rows = value["libraries"]
    need(isinstance(rows, list) and len(rows) == len(RUNTIME) and
         [row.get("package") for row in rows] == list(RUNTIME), "manifest_libraries")
    for row in rows:
        filename, soname = legacy.LIBRARIES[row["package"]]
        need(set(row) == {"package", "version", "path", "sha256", "class", "soname",
                          "exported_symbols", "abi_sha256"} and
             row["version"] == VERSION and row["path"] ==
             "/usr/lib/x86_64-linux-gnu/" + filename and row["class"] == 64 and
             row["soname"] == soname and
             (row["exported_symbols"], row["abi_sha256"]) == ABI[row["package"]] and
             legacy.SHA.fullmatch(row["sha256"]), "manifest_library")
    return value


def verify_bytes(manifest, qualification_raw, buildinfo_raw, marker_raw,
                 evidence_bytes, package_bytes, status_raw, elf_bytes, link_targets):
    validate_manifest(manifest)
    need(sha(qualification_raw) == manifest["qualification_sha256"],
         "qualification_changed")
    qualification(qualification_raw, buildinfo_raw, marker_raw)
    need(set(evidence_bytes) == set(EVIDENCE_SHA256) and all(
        sha(evidence_bytes[name]) == digest for name, digest in EVIDENCE_SHA256.items()),
        "build_evidence_changed")
    installed_versions(status_raw, RUNTIME)
    need(set(package_bytes) == set(ALL), "package_set")
    need(set(elf_bytes) == {row["path"] for row in manifest["libraries"]}, "elf_set")
    need(set(link_targets) == {soname_path(name) for name in RUNTIME}, "link_set")
    for name in ALL:
        need(sha(package_bytes[name]) == PACKAGE_SHA256[name], "package_changed")
    for row in manifest["libraries"]:
        name = row["package"]
        raw_package = package_bytes[name]
        expected_elf = deb.package_elf(name, raw_package)
        active = elf_bytes[row["path"]]
        abi = legacy.elf_abi(active)
        need(active == expected_elf and sha(active) == row["sha256"] and
             all(row[key] == value for key, value in abi.items()), "active_elf_changed")
        need(link_targets[soname_path(name)] == legacy.LIBRARIES[name][0],
             "soname_link_changed")
    return {"schema": REPORT_SCHEMA, "verified": True, "version": VERSION,
            "libraries": len(RUNTIME), "qualification_verified": True,
            "product_admission": False}


def inventory(root=Path("/")):
    qualification_raw = legacy.read_file(root, PREFIX + "/qualification.json", 65536)
    buildinfo_raw = legacy.read_file(root, PREFIX + "/buildinfo", 65536)
    marker_raw = legacy.read_file(root, PREFIX + "/cve-137717-test.txt", 1024)
    qualification(qualification_raw, buildinfo_raw, marker_raw)
    for name, digest in EVIDENCE_SHA256.items():
        need(sha(legacy.read_file(root, PREFIX + "/" + name, 2 * 1024**2)) == digest,
             "build_evidence_changed")
    for name in ALL:
        need(sha(legacy.read_file(root, package_path(name), 2 * 1024**2)) ==
             PACKAGE_SHA256[name], "package_changed")
    status_raw = legacy.read_file(root, "/var/lib/dpkg/status", 8 * 1024**2)
    installed_versions(status_raw, RUNTIME)
    libraries = []
    for name in RUNTIME:
        filename, soname = legacy.LIBRARIES[name]
        path = "/usr/lib/x86_64-linux-gnu/" + filename
        active = legacy.read_file(root, path, 8 * 1024**2)
        raw_package = legacy.read_file(root, package_path(name), 2 * 1024**2)
        expected = deb.package_elf(name, raw_package)
        abi = legacy.elf_abi(active)
        need(active == expected and (abi["exported_symbols"], abi["abi_sha256"]) == ABI[name],
             "active_elf_changed")
        directory = legacy.local(root, "/usr/lib/x86_64-linux-gnu")
        link = directory / soname
        need(link.is_symlink() and link.readlink().as_posix() == filename,
             "soname_link_changed")
        libraries.append({"package": name, "version": VERSION, "path": path,
                          "sha256": sha(active), "class": 64, **abi})
    return validate_manifest({"schema": SCHEMA, "version": VERSION,
        "packages": dict.fromkeys(RUNTIME, VERSION), "libraries": libraries,
        "qualification_sha256": sha(qualification_raw)})


def verify(root=Path("/")):
    manifest = json.loads(legacy.read_file(root, MANIFEST_PATH, 2 * 1024**2))
    need(validate_manifest(manifest) == inventory(root), "inventory_changed")
    return {"schema": REPORT_SCHEMA, "verified": True, "inventory": manifest,
            "qualification_verified": True, "product_admission": False}


def sdk_check(root=Path("/")):
    installed_versions(legacy.read_file(root, "/var/lib/dpkg/status", 8 * 1024**2), ALL)
    return {"verified": True, "version": VERSION, "packages": len(ALL)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("capture", "verify", "sdk-check"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.operation == "sdk-check":
            need(args.output is None, "argument_scope")
            result = sdk_check()
        else:
            need(args.output is not None, "argument_scope")
            result = inventory() if args.operation == "capture" else verify()
            args.output.write_text(canonical(result) + "\n")
    except Exception as exc:
        print(json.dumps({"verified": False, "error": str(exc) if isinstance(
            exc, (BackportError, legacy.Krb5Error, deb.OfficialError)) else
            "krb5_u2_backport_failed"}))
        return 1
    print(json.dumps(result if args.operation == "sdk-check" else
                     {"verified": True, "schema": result["schema"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
