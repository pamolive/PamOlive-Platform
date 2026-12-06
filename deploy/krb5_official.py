"""Acquire and verify the exact Debian security Kerberos runtime and SDK.

The build acquisition authenticates Debian's live InRelease with gpgv, binds
the binary index by SHA-256, and downloads only ten exact-version packages.
The image verifier checks the retained chain and active runtime ELF bytes. It
does not claim to attest the builder or independently rerun Debian's tests.
"""

import argparse
import hashlib
import io
import json
import lzma
import re
import shutil
import subprocess
import tarfile
import urllib.request
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

try:
    from deploy import krb5_inventory as legacy
except ModuleNotFoundError:
    import krb5_inventory as legacy

SCHEMA = "pamolive.krb5-official-provenance.v1"
INVENTORY_SCHEMA = "pamolive.krb5-official-inventory.v1"
REPORT_SCHEMA = "pamolive.krb5-official-report.v1"
VERSION = "1.21.3-5+deb13u2"
SECURITY_SIGNER = "5E04A1E3223A19A20706E20F9904613D4CCE68C6"
SECURITY_SIGNING_SUBKEY = "89C87ACEA5DD6B8E6A7068808E9F831205B4BA95"
BOOKWORM_SECURITY_SIGNER = "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"
BOOKWORM_SIGNING_SUBKEY = "B0CAB9266E8C3929798B3EEEBDE6D2B9216EC7A8"
ALLOWED_SIGNATURES = frozenset({
    (SECURITY_SIGNING_SUBKEY, SECURITY_SIGNER),
    (BOOKWORM_SIGNING_SUBKEY, BOOKWORM_SECURITY_SIGNER),
})
PREFIX = "/usr/share/pamolive/krb5-official"
MANIFEST_PATH = PREFIX + "/inventory.json"
PACKAGE_PREFIX = PREFIX + "/packages"
BASE = "https://security.debian.org/debian-security/"
INDEX_NAME = "main/binary-amd64/Packages.xz"
KEYRING = Path("/usr/share/keyrings/debian-archive-keyring.gpg")
RUNTIME = tuple(sorted(legacy.LIBRARIES))
SDK = tuple(sorted((
    "libkrb5-dev", "krb5-multidev", "libkadm5clnt-mit12",
    "libkadm5srv-mit12", "libkdb5-10t64", "libgssrpc4t64",
)))
ALL = tuple(sorted((*RUNTIME, *SDK)))
SHA = re.compile(r"[0-9a-f]{64}\Z")
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*\Z")


class OfficialError(ValueError):
    """Closed error code; never print downloaded body or command output."""


def need(condition, code):
    if not condition:
        raise OfficialError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def get(url, cap):
    need(url.startswith(BASE) and 0 < cap <= 16 * 1024**2, "url_scope")
    request = urllib.request.Request(url, headers={"User-Agent": "PamOlive-krb5-u2/1"})
    # Refuse redirects before contacting another host, including a mirror chosen
    # by a compromised endpoint. The signed index already pins the exact bytes.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, msg, headers, newurl):
            return None

    with urllib.request.build_opener(NoRedirect()).open(request, timeout=120) as response:
        need(response.status == 200 and response.url == url, "download_identity")
        raw = response.read(cap + 1)
    need(0 < len(raw) <= cap, "download_budget")
    return raw


def release_fields(raw, now=None):
    fields = legacy.cleartext(raw)
    rows = {}
    for line in fields.splitlines():
        if line.startswith(" ") or line.startswith("\t"):
            continue
        if ": " in line:
            key, value = line.split(": ", 1)
            need(key not in rows, "release_duplicate")
            rows[key] = value
    need(rows.get("Origin") == "Debian" and rows.get("Codename") == "trixie-security",
         "release_identity")
    try:
        date = parsedate_to_datetime(rows["Date"])
        until = parsedate_to_datetime(rows["Valid-Until"])
    except (KeyError, ValueError, TypeError) as exc:
        raise OfficialError("release_time") from exc
    need(date.tzinfo is not None and until.tzinfo is not None and date < until,
         "release_time")
    if now is not None:
        need(date <= now < until, "release_freshness")
    return fields


def index_identity(release):
    row = legacy.checksum_section(release, "SHA256").get(INDEX_NAME)
    need(row is not None and SHA.fullmatch(row["sha256"]) and
         0 < row["size"] <= 16 * 1024**2, "index_pin")
    return row


def unpack_index(raw):
    decoder = lzma.LZMADecompressor()
    try:
        body = decoder.decompress(raw, max_length=16 * 1024**2 + 1)
    except lzma.LZMAError as exc:
        raise OfficialError("index_compression") from exc
    need(len(body) <= 16 * 1024**2 and decoder.eof and not decoder.unused_data,
         "index_budget")
    return body


def paragraphs(raw):
    yield from _paragraphs(raw, dpkg_status=False)


def status_paragraphs(raw):
    """Allow dpkg's multiline Conffiles header without relaxing Packages.xz."""
    yield from _paragraphs(raw, dpkg_status=True)


def _paragraphs(raw, *, dpkg_status):
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeError as exc:
        raise OfficialError("status_encoding" if dpkg_status else "index_encoding") from exc
    for paragraph in text.split("\n\n"):
        if not paragraph.strip():
            continue
        row, key = {}, None
        lines = paragraph.splitlines()
        for position, line in enumerate(lines):
            if line.startswith((" ", "\t")):
                need(key is not None and (not dpkg_status or bool(line.strip())),
                     "status_continuation" if dpkg_status else "index_continuation")
                row[key] += " " + line.strip()
            else:
                if dpkg_status and line == "Conffiles:":
                    need(position + 1 < len(lines) and
                         lines[position + 1].startswith((" ", "\t")) and
                         bool(lines[position + 1].strip()), "status_conffiles")
                    name, separator, value = "Conffiles", ":", ""
                else:
                    name, separator, value = line.partition(": ")
                need(separator and name not in row,
                     "status_field" if dpkg_status else "index_field")
                if dpkg_status:
                    need(name != "Conffiles" or line == "Conffiles:", "status_conffiles")
                    need(value or name == "Conffiles", "status_field")
                row[name], key = value, name
        yield row


def select_packages(index):
    found = {}
    for row in paragraphs(unpack_index(index)):
        name = row.get("Package")
        if name not in ALL or row.get("Version") != VERSION:
            continue
        need(name not in found and row.get("Source") == "krb5" and
             row.get("Architecture") == "amd64", "package_identity")
        filename = f"pool/updates/main/k/krb5/{name}_{VERSION}_amd64.deb"
        need(row.get("Filename") == filename and NAME.fullmatch(name) and
             row.get("Size", "").isdigit() and 0 < int(row["Size"]) <= 2 * 1024**2 and
             SHA.fullmatch(row.get("SHA256", "")), "package_record")
        found[name] = {"filename": filename, "sha256": row["SHA256"],
                       "bytes": int(row["Size"]), "version": VERSION,
                       "architecture": "amd64", "source": "krb5"}
    need(set(found) == set(ALL), "package_set")
    return {name: found[name] for name in ALL}


def verify_chain(proof, provenance):
    materials = {}
    for name in (
        "InRelease", "Release", "Packages.xz", "gpgv.status", "debian-archive-keyring.gpg"
    ):
        raw = legacy.read_file(proof, "/" + name, 16 * 1024**2)
        materials[name] = raw
    return verify_chain_materials(materials, provenance)


def signature_status(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 16384, "signature_status")
    try:
        status = raw.decode("ascii")
    except UnicodeError as exc:
        raise OfficialError("signature_status") from exc
    lines = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    need(bool(lines) and not any(len(row) < 2 or row[1] in {
        "BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY",
        "FAILURE",
    } for row in lines), "signature_status")
    valid = []
    for row in lines:
        if row[1] != "VALIDSIG":
            continue
        # GPGV reports the signing subkey first and its primary fingerprint
        # last. Trixie-security is currently co-signed by Bookworm security.
        need(len(row) == 12, "signature_status")
        pair = (row[2], row[-1])
        need(pair in ALLOWED_SIGNATURES and pair not in valid, "signature_status")
        valid.append(pair)
    need((SECURITY_SIGNING_SUBKEY, SECURITY_SIGNER) in valid, "signature_status")
    return SECURITY_SIGNER


def verify_chain_materials(materials, provenance):
    need(provenance.get("schema") == SCHEMA and provenance.get("version") == VERSION and
         set(provenance.get("packages", {})) == set(ALL) and
         provenance.get("authentication") == "gpgv-live-trixie-security" and
         provenance.get("build_attestation") is False, "provenance_schema")
    need(set(materials) == {"InRelease", "Release", "Packages.xz", "gpgv.status",
                            "debian-archive-keyring.gpg"}, "material_set")
    for name, raw in materials.items():
        need(provenance.get("materials", {}).get(name) == digest(raw), "material_hash")
    need(materials["InRelease"].startswith(b"-----BEGIN PGP SIGNED MESSAGE-----") and
         legacy.cleartext(materials["InRelease"]).encode() == materials["Release"],
         "release_binding")
    signature_status(materials["gpgv.status"])
    # A sealed historical image remains verifiable after the signed index's
    # acquisition window closes. Freshness is required at acquisition time.
    release = release_fields(materials["Release"])
    index = index_identity(release)
    need(index == {"sha256": digest(materials["Packages.xz"]),
                   "size": len(materials["Packages.xz"])}, "index_binding")
    need(select_packages(materials["Packages.xz"]) == provenance["packages"],
         "package_binding")
    return materials


def package_path(name):
    need(name in RUNTIME, "runtime_package_name")
    return PACKAGE_PREFIX + "/" + name + "_" + VERSION + "_amd64.deb"


def soname_path(name):
    need(name in RUNTIME, "runtime_package_name")
    return "/usr/lib/x86_64-linux-gnu/" + legacy.LIBRARIES[name][1]


def package_elf(name, raw):
    """Read one expected ELF from a bounded, authenticated Debian ar archive."""
    need(name in RUNTIME and 0 < len(raw) <= 2 * 1024**2 and
         raw.startswith(b"!<arch>\n"), "deb_archive")
    members = {}
    cursor = 8
    while cursor < len(raw):
        need(cursor + 60 <= len(raw), "deb_header")
        header = raw[cursor:cursor + 60]
        need(header[58:] == b"`\n", "deb_header")
        try:
            member_name = header[:16].decode("ascii").strip().rstrip("/")
            size_text = header[48:58].decode("ascii").strip()
        except UnicodeError as exc:
            raise OfficialError("deb_header") from exc
        need(size_text.isdigit() and member_name in
             {"debian-binary", "control.tar.xz", "data.tar.xz"} and
             member_name not in members, "deb_member")
        size = int(size_text)
        start, end = cursor + 60, cursor + 60 + size
        need(0 < size <= 2 * 1024**2 and end <= len(raw), "deb_member_size")
        members[member_name] = raw[start:end]
        cursor = end + size % 2
        need(cursor <= len(raw) and (size % 2 == 0 or raw[end:cursor] == b"\n"),
             "deb_padding")
    need(set(members) == {"debian-binary", "control.tar.xz", "data.tar.xz"} and
         members["debian-binary"] == b"2.0\n", "deb_members")
    filename, soname = legacy.LIBRARIES[name]
    expected = "./usr/lib/x86_64-linux-gnu/" + filename
    expected_link = "./usr/lib/x86_64-linux-gnu/" + soname
    selected = None
    selected_link = False
    total = 0
    count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(members["data.tar.xz"]), mode="r|xz") as stream:
            for item in stream:
                count += 1
                total += item.size
                need(count <= 512 and total <= 16 * 1024**2 and
                     0 <= item.size <= 16 * 1024**2, "deb_tar_budget")
                if item.name == expected_link:
                    need(not selected_link and item.issym() and item.linkname == filename,
                         "deb_soname_link")
                    selected_link = True
                if item.name != expected:
                    continue
                need(selected is None and item.isfile() and
                     64 <= item.size <= 8 * 1024**2, "deb_elf_member")
                source = stream.extractfile(item)
                need(source is not None, "deb_elf_member")
                selected = source.read(item.size + 1)
                need(len(selected) == item.size, "deb_elf_member")
    except (tarfile.TarError, EOFError, lzma.LZMAError, OSError) as exc:
        raise OfficialError("deb_tar") from exc
    need(selected is not None and selected_link, "deb_elf_missing")
    return selected


def package_elves(package_bytes, signed_packages):
    need(set(package_bytes) == set(RUNTIME), "deb_package_set")
    result = {}
    for name in RUNTIME:
        raw = package_bytes[name]
        record = signed_packages[name]
        need(len(raw) == record["bytes"] and digest(raw) == record["sha256"],
             "deb_signed_hash")
        result[name] = package_elf(name, raw)
    return result


def acquire(proof, package_dir, clock=None):
    clock = clock or (lambda: datetime.now(UTC))
    need(not proof.exists() and not package_dir.exists(), "fresh_output")
    proof.mkdir(parents=True, mode=0o700)
    package_dir.mkdir(parents=True, mode=0o700)
    (package_dir / "runtime").mkdir(mode=0o700)
    (package_dir / "sdk").mkdir(mode=0o700)
    (proof / "InRelease").write_bytes(get(BASE + "dists/trixie-security/InRelease", 131072))
    need(KEYRING.is_file() and KEYRING.stat().st_size <= 4 * 1024**2, "keyring")
    shutil.copyfile(KEYRING, proof / "debian-archive-keyring.gpg")
    result = subprocess.run(
        ["/usr/bin/gpgv", "--keyring", str(KEYRING), "--status-fd", "1",
         "--output", str(proof / "Release"), str(proof / "InRelease")],
        capture_output=True, timeout=30, check=False,
    )
    need(result.returncode == 0 and len(result.stdout) <= 16384 and
         len(result.stderr) <= 16384, "gpgv_refused")
    signature_status(result.stdout)
    (proof / "gpgv.status").write_bytes(result.stdout)
    release = release_fields((proof / "Release").read_bytes(), clock())
    index = index_identity(release)
    url = BASE + "dists/trixie-security/main/binary-amd64/by-hash/SHA256/" + index["sha256"]
    raw = get(url, index["size"])
    need(len(raw) == index["size"] and digest(raw) == index["sha256"], "index_hash")
    (proof / "Packages.xz").write_bytes(raw)
    release_fields((proof / "Release").read_bytes(), clock())
    packages = select_packages(raw)
    for name, row in packages.items():
        data = get(BASE + row["filename"], row["bytes"])
        need(len(data) == row["bytes"] and digest(data) == row["sha256"],
             "package_hash")
        group = "runtime" if name in RUNTIME else "sdk"
        (package_dir / group / (name + "_" + VERSION + "_amd64.deb")).write_bytes(data)
    provenance = {"schema": SCHEMA, "version": VERSION, "packages": packages,
                  "materials": {name: digest((proof / name).read_bytes()) for name in
                                ("InRelease", "Release", "Packages.xz", "gpgv.status",
                                 "debian-archive-keyring.gpg")},
                  "authentication": "gpgv-live-trixie-security", "build_attestation": False}
    verify_chain(proof, provenance)
    release_fields((proof / "Release").read_bytes(), clock())
    (proof / "provenance.json").write_text(canonical(provenance) + "\n")
    for path in (*proof.iterdir(), *(package_dir / "runtime").iterdir(),
                 *(package_dir / "sdk").iterdir()):
        path.chmod(0o444)
    proof.chmod(0o755)  # The root-only runtime capture still creates inventory.json.
    (package_dir / "runtime").chmod(0o555)
    (package_dir / "sdk").chmod(0o555)
    package_dir.chmod(0o555)


def sdk_versions(root=Path("/")):
    raw = legacy.read_file(root, "/var/lib/dpkg/status", 8 * 1024**2)
    rows = {}
    for row in status_paragraphs(raw):
        name = row.get("Package")
        if name in ALL:
            need(name not in rows and row.get("Status") == "install ok installed" and
                 row.get("Architecture") == "amd64", "sdk_identity")
            rows[name] = row.get("Version")
    need(rows == dict.fromkeys(ALL, VERSION), "sdk_versions")
    return rows


def installed(root):
    packages = legacy.packages(root)
    need(packages == dict.fromkeys(RUNTIME, VERSION), "runtime_versions")
    libraries = []
    for name, (filename, soname) in sorted(legacy.LIBRARIES.items()):
        path = "/usr/lib/x86_64-linux-gnu/" + filename
        raw = legacy.read_file(root, path)
        abi = legacy.elf_abi(raw)
        need(abi["soname"] == soname, "runtime_soname")
        libraries.append({"package": name, "version": VERSION, "path": path,
                          "sha256": digest(raw), "class": 64, **abi})
    return packages, libraries


def runtime_links(root):
    directory = legacy.local(root, "/usr/lib/x86_64-linux-gnu")
    for name in RUNTIME:
        filename, soname = legacy.LIBRARIES[name]
        link = directory / soname
        need(link.is_symlink() and link.readlink().as_posix() == filename,
             "runtime_soname_link")


def validate_manifest(value):
    need(isinstance(value, dict) and set(value) == {
        "schema", "version", "packages", "libraries", "provenance_sha256"
    } and value["schema"] == INVENTORY_SCHEMA and value["version"] == VERSION and
        value["packages"] == dict.fromkeys(RUNTIME, VERSION) and
        SHA.fullmatch(str(value["provenance_sha256"])), "inventory_schema")
    rows = value["libraries"]
    need(isinstance(rows, list) and len(rows) == len(RUNTIME) and
         [row.get("package") for row in rows] == list(RUNTIME), "inventory_libraries")
    for row in rows:
        filename, soname = legacy.LIBRARIES[row["package"]]
        need(set(row) == {"package", "version", "path", "sha256", "class", "soname",
                          "exported_symbols", "abi_sha256"} and
             row["version"] == VERSION and row["path"] ==
             "/usr/lib/x86_64-linux-gnu/" + filename and row["class"] == 64 and
             row["soname"] == soname and
             type(row["exported_symbols"]) is int and 0 < row["exported_symbols"] < 100000 and
             SHA.fullmatch(str(row["sha256"])) and
             SHA.fullmatch(str(row["abi_sha256"])), "inventory_library")
    return value


def verify_archive_bytes(manifest, provenance_raw, materials, package_bytes,
                         status_raw, elf_bytes, link_targets):
    """Recheck an archive's current bytes; no image-provided code is executed."""
    validate_manifest(manifest)
    need(digest(provenance_raw) == manifest["provenance_sha256"], "archive_provenance")
    try:
        provenance = json.loads(provenance_raw)
    except (ValueError, UnicodeError) as exc:
        raise OfficialError("archive_provenance") from exc
    verify_chain_materials(materials, provenance)
    expected_elf = package_elves(package_bytes, provenance["packages"])
    versions = {}
    for row in status_paragraphs(status_raw):
        name = row.get("Package")
        if name in RUNTIME:
            need(name not in versions and row.get("Status") == "install ok installed" and
                 row.get("Architecture") == "amd64", "archive_dpkg")
            versions[name] = row.get("Version")
    need(versions == manifest["packages"] == dict.fromkeys(RUNTIME, VERSION),
         "archive_versions")
    need(set(elf_bytes) == {row["path"] for row in manifest["libraries"]}, "archive_elf_set")
    need(set(link_targets) == {soname_path(name) for name in RUNTIME},
         "archive_link_set")
    for row in manifest["libraries"]:
        raw = elf_bytes[row["path"]]
        abi = legacy.elf_abi(raw)
        need(digest(raw) == row["sha256"] and all(row[name] == value for name, value in
            abi.items()), "archive_elf")
        need(raw == expected_elf[row["package"]], "archive_deb_binding")
        need(link_targets[soname_path(row["package"])] ==
             legacy.LIBRARIES[row["package"]][0], "archive_soname_link")
    return {"schema": "pamolive.krb5-official-archive.v1", "verified": True,
            "version": VERSION, "libraries": len(RUNTIME), "build_attestation_verified": False}


def inventory(root=Path("/")):
    proof = root / PREFIX.lstrip("/")
    provenance = json.loads(legacy.read_file(root, PREFIX + "/provenance.json", 2 * 1024**2))
    verify_chain(proof, provenance)
    expected_elf = package_elves({
        name: legacy.read_file(root, package_path(name), 2 * 1024**2)
        for name in RUNTIME
    }, provenance["packages"])
    packages, libraries = installed(root)
    for row in libraries:
        need(legacy.read_file(root, row["path"]) == expected_elf[row["package"]],
             "runtime_deb_binding")
    runtime_links(root)
    return validate_manifest({
        "schema": INVENTORY_SCHEMA, "version": VERSION, "packages": packages,
        "libraries": libraries,
        "provenance_sha256": digest(legacy.read_file(root, PREFIX + "/provenance.json",
                                                     2 * 1024**2)),
    })


def verify(root=Path("/")):
    manifest = validate_manifest(json.loads(legacy.read_file(root, MANIFEST_PATH, 2 * 1024**2)))
    need(manifest == inventory(root), "inventory_changed")
    return {"schema": REPORT_SCHEMA, "verified": True, "inventory": manifest,
            "build_attestation_verified": False,
            "coverage": "four official Debian Kerberos runtime libraries"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("acquire", "capture", "verify", "sdk-check"))
    parser.add_argument("--proof", type=Path, default=Path(PREFIX))
    parser.add_argument("--packages", type=Path, default=Path("/packages"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.operation == "acquire":
            need(args.output is None, "argument_scope")
            acquire(args.proof, args.packages)
            result = {"verified": True, "version": VERSION, "packages": len(ALL)}
        elif args.operation == "sdk-check":
            need(args.output is None, "argument_scope")
            result = {"verified": True, "version": VERSION, "packages": len(sdk_versions())}
        else:
            need(args.output is not None, "argument_scope")
            result = inventory() if args.operation == "capture" else verify()
            args.output.write_text(canonical(result) + "\n")
    except Exception as exc:
        code = (
            str(exc) if isinstance(exc, (OfficialError, legacy.Krb5Error))
            else "krb5_official_failed"
        )
        print(json.dumps({"verified": False, "error": code}))
        return 1
    print(json.dumps(result if args.operation in ("acquire", "sdk-check") else
                     {"verified": True, "schema": result["schema"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
