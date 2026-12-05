"""Synthetic official-u2 metadata and runtime checks; no network or native install."""

import copy
import hashlib
import io
import json
import lzma
import os
import subprocess
import tarfile
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from urllib.error import HTTPError

from deploy import krb5_official as gate
from deploy import krb5_official_sbom as sbom
from deploy import qualify_image_scan as scan
from tests.test_krb5_inventory import synthetic_elf


def synthetic_deb(name):
    filename, soname = gate.legacy.LIBRARIES[name]
    body = io.BytesIO()
    with tarfile.open(fileobj=body, mode="w:xz") as stream:
        raw = synthetic_elf(soname, tail=name.encode())
        member = tarfile.TarInfo("./usr/lib/x86_64-linux-gnu/" + filename)
        member.size = len(raw)
        stream.addfile(member, io.BytesIO(raw))
        link = tarfile.TarInfo("./usr/lib/x86_64-linux-gnu/" + soname)
        link.type = tarfile.SYMTYPE
        link.linkname = filename
        stream.addfile(link)

    def ar_member(member_name, raw):
        header = (f"{member_name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}"
                  f"{len(raw):<10}`\n").encode("ascii")
        assert len(header) == 60
        return header + raw + (b"\n" if len(raw) % 2 else b"")

    return (b"!<arch>\n" + ar_member("debian-binary", b"2.0\n") +
            ar_member("control.tar.xz", lzma.compress(b"control")) +
            ar_member("data.tar.xz", body.getvalue()))


def valid_status(signing_subkey, primary):
    return ("[GNUPG:] VALIDSIG " + signing_subkey +
            " 2026-12-05 1796443375 0 4 0 1 8 01 " + primary + "\n").encode()


def fixture():
    now = datetime.now(UTC).replace(microsecond=0)
    debs = {name: synthetic_deb(name) for name in gate.RUNTIME}
    rows = []
    for name in gate.ALL:
        raw = debs.get(name, name.encode())
        rows.append(
            "Package: " + name + "\n"
            "Version: " + gate.VERSION + "\n"
            "Source: krb5\n"
            "Architecture: amd64\n"
            "Filename: pool/updates/main/k/krb5/" + name + "_" + gate.VERSION
            + "_amd64.deb\n"
            "Size: " + str(len(raw)) + "\n"
            "SHA256: " + gate.digest(raw) + "\n"
        )
    index = lzma.compress(("\n".join(rows)).encode())
    release = (
        "Origin: Debian\nCodename: trixie-security\n"
        "Date: " + format_datetime(now - timedelta(hours=1)) + "\n"
        "Valid-Until: " + format_datetime(now + timedelta(days=1)) + "\n"
        "SHA256:\n " + gate.digest(index) + " " + str(len(index)) + " "
        + gate.INDEX_NAME + "\n"
    ).encode()
    signed = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + release + (
        b"-----BEGIN PGP SIGNATURE-----\nSYNTHETIC-NOT-A-SIGNATURE\n"
    )
    status = (valid_status(gate.BOOKWORM_SIGNING_SUBKEY, gate.BOOKWORM_SECURITY_SIGNER) +
              valid_status(gate.SECURITY_SIGNING_SUBKEY, gate.SECURITY_SIGNER))
    materials = {"InRelease": signed, "Release": release, "Packages.xz": index,
                 "gpgv.status": status, "debian-archive-keyring.gpg": b"synthetic-keyring"}
    packages = gate.select_packages(index)
    provenance = {"schema": gate.SCHEMA, "version": gate.VERSION,
                  "packages": packages,
                  "materials": {name: gate.digest(raw) for name, raw in materials.items()},
                  "authentication": "gpgv-live-trixie-security", "build_attestation": False}
    return now, materials, provenance, debs


def synthetic_image_files():
    """Complete synthetic image bytes for the real read-only archive verifier."""
    _, materials, provenance, debs = fixture()
    provenance_raw = (gate.canonical(provenance) + "\n").encode()
    prefix = gate.PREFIX.lstrip("/")
    files = {prefix + "/" + name: raw for name, raw in materials.items()}
    files[prefix + "/provenance.json"] = provenance_raw
    files.update({gate.package_path(name).lstrip("/"): raw
                  for name, raw in debs.items()})
    rows = []
    status = []
    for name, (filename, soname) in sorted(gate.legacy.LIBRARIES.items()):
        path = "/usr/lib/x86_64-linux-gnu/" + filename
        raw = synthetic_elf(soname, tail=name.encode())
        files[path.lstrip("/")] = raw
        rows.append({"package": name, "version": gate.VERSION, "path": path,
                     "sha256": gate.digest(raw), "class": 64, **gate.legacy.elf_abi(raw)})
        status.append("Package: " + name + "\nStatus: install ok installed\n"
                      "Architecture: amd64\nVersion: " + gate.VERSION + "\n")
    files["var/lib/dpkg/status"] = ("\n".join(status)).encode()
    manifest = gate.validate_manifest({
        "schema": gate.INVENTORY_SCHEMA, "version": gate.VERSION,
        "packages": dict.fromkeys(gate.RUNTIME, gate.VERSION), "libraries": rows,
        "provenance_sha256": gate.digest(provenance_raw),
    })
    files[gate.MANIFEST_PATH.lstrip("/")] = (gate.canonical(manifest) + "\n").encode()
    return files


def synthetic_image_links():
    return {gate.soname_path(name).lstrip("/"): gate.legacy.LIBRARIES[name][0]
            for name in gate.RUNTIME}


class OfficialU2Tests(TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pamolive-krb5-official-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.proof = self.root / gate.PREFIX.lstrip("/")
        self.proof.mkdir(parents=True)
        self.now, self.materials, self.provenance, self.debs = fixture()
        self.links = {"/" + name: target for name, target in
                      synthetic_image_links().items()}
        if os.name == "nt":
            # Windows test runners cannot create Unix symlinks without privilege.
            # The synthetic Docker archive still tests the exact link target.
            patcher = patch.object(gate, "runtime_links")
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, raw in self.materials.items():
            (self.proof / name).write_bytes(raw)
        (self.proof / "provenance.json").write_text(gate.canonical(self.provenance) + "\n")
        for name, raw in self.debs.items():
            target = self.root / gate.package_path(name).lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)

    def test_dpkg_conffiles_reproduces_index_field_but_status_parser_accepts_it(self):
        raw = (b"Package: apt\nStatus: install ok installed\nArchitecture: amd64\n"
               b"Version: 3.0\nConffiles:\n /etc/apt/apt.conf d41d8cd9\n\n")
        with self.assertRaisesRegex(gate.OfficialError, "index_field"):
            list(gate.paragraphs(raw))
        rows = list(gate.status_paragraphs(raw))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Package"], "apt")
        self.assertIn("/etc/apt/apt.conf", rows[0]["Conffiles"])
        index = lzma.decompress(self.materials["Packages.xz"])
        malformed = index.replace(b"Architecture: amd64\n",
                                  b"Conffiles:\n /etc/apt/apt.conf d41d8cd9\n"
                                  b"Architecture: amd64\n", 1)
        with self.assertRaisesRegex(gate.OfficialError, "index_field"):
            gate.select_packages(lzma.compress(malformed))

    def test_sdk_accepts_only_exact_ten_versions_with_unrelated_conffiles(self):
        apt = ("Package: apt\nStatus: install ok installed\nArchitecture: amd64\n"
               "Version: 3.0\nConffiles:\n /etc/apt/apt.conf d41d8cd9\n")
        rows = [("Package: " + name + "\nStatus: install ok installed\n"
                 "Architecture: amd64\nVersion: " + gate.VERSION + "\n")
                for name in gate.ALL]
        target = self.root / "var/lib/dpkg/status"
        target.parent.mkdir(parents=True)
        target.write_text("\n".join([apt, *rows]))
        self.assertEqual(gate.sdk_versions(self.root), dict.fromkeys(gate.ALL, gate.VERSION))
        for label, changed, error in (
            ("duplicate", "\n".join([apt, *rows, rows[0]]), "sdk_identity"),
            ("old_version", "\n".join([apt, *rows]).replace(gate.VERSION,
                                                              "1.21.3-5+deb13u1", 1),
             "sdk_versions"),
            ("wrong_arch", "\n".join([apt, *rows]).replace(
                "Architecture: amd64", "Architecture: arm64", 2), "sdk_identity"),
        ):
            with self.subTest(label=label):
                target.write_text(changed)
                with self.assertRaisesRegex(gate.OfficialError, error):
                    gate.sdk_versions(self.root)

    def test_dpkg_status_rejects_other_bare_empty_and_duplicate_fields(self):
        valid = ("Package: apt\nStatus: install ok installed\n"
                 "Conffiles:\n /etc/apt/apt.conf d41d8cd9\n")
        invalid = (
            ("missing_continuation", valid.replace(
                "Conffiles:\n /etc/apt/apt.conf d41d8cd9\n", "Conffiles:\n"),
             "status_conffiles"),
            ("blank_continuation", valid.replace(
                " /etc/apt/apt.conf d41d8cd9", " "), "status_conffiles"),
            ("non_continuation", valid.replace(
                " /etc/apt/apt.conf d41d8cd9", "Version: 3.0"), "status_conffiles"),
            ("unknown_bare", valid + "Other:\n", "status_field"),
            ("bare_identity", valid.replace("Package: apt", "Package:"), "status_field"),
            ("empty_identity", valid.replace("Status: install ok installed", "Status: "),
             "status_field"),
            ("duplicate_identity", valid + "Package: apt\n", "status_field"),
            ("duplicate_conffiles", valid + "Conffiles:\n /etc/other d41d8cd9\n",
             "status_field"),
            ("inline_conffiles", valid.replace("Conffiles:", "Conffiles: forged"),
             "status_conffiles"),
            ("dangling_continuation", " /etc/apt/apt.conf d41d8cd9\n" + valid,
             "status_continuation"),
        )
        for label, raw, code in invalid:
            with self.subTest(label=label), self.assertRaisesRegex(gate.OfficialError, code):
                list(gate.status_paragraphs(raw.encode()))

    def test_signed_index_and_ten_exact_packages_are_required(self):
        self.assertEqual(len(gate.verify_chain(self.proof, self.provenance)), 5)
        self.assertEqual(set(gate.select_packages(self.materials["Packages.xz"])),
                         set(gate.ALL))

    def test_acquisition_refuses_redirect_before_following_it(self):
        visited = []

        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                visited.append(self.path)
                self.send_response(302 if self.path == "/original" else 200)
                if self.path == "/original":
                    self.send_header("Location", "/different-destination")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Redirect)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        with patch.object(gate, "BASE", f"http://127.0.0.1:{server.server_port}/"):
            with self.assertRaises(HTTPError):
                gate.get(gate.BASE + "original", 1024)
        self.assertEqual(visited, ["/original"])

    def test_acquisition_freshness_is_not_reapplied_to_a_historical_image(self):
        gate.release_fields(self.materials["Release"], self.now)
        with self.assertRaisesRegex(gate.OfficialError, "release_freshness"):
            gate.release_fields(self.materials["Release"], self.now + timedelta(days=2))
        self.assertEqual(len(gate.verify_chain(self.proof, self.provenance)), 5)

    def test_acquisition_expiry_after_index_or_packages_does_not_publish_provenance(self):
        keyring = self.root / "synthetic-keyring.gpg"
        keyring.write_bytes(b"synthetic-keyring")
        package_urls = {gate.BASE + row["filename"]: self.debs.get(name, name.encode())
                        for name, row in self.provenance["packages"].items()}

        def fake_get(url, _cap):
            if url.endswith("/InRelease"):
                return self.materials["InRelease"]
            if "/by-hash/SHA256/" in url:
                return self.materials["Packages.xz"]
            return package_urls[url]

        def fake_gpgv(argv, **_kwargs):
            Path(argv[argv.index("--output") + 1]).write_bytes(self.materials["Release"])
            return subprocess.CompletedProcess(argv, 0, self.materials["gpgv.status"], b"")

        late = self.now + timedelta(days=2)
        for label, timeline in (("index", (self.now, late)),
                                ("packages", (self.now, self.now, late))):
            with self.subTest(label=label):
                proof = self.root / label / "proof"
                packages = self.root / label / "packages"
                times = iter(timeline)
                with patch.object(gate, "KEYRING", keyring), \
                     patch.object(gate, "get", side_effect=fake_get), \
                     patch.object(gate.subprocess, "run", side_effect=fake_gpgv):
                    with self.assertRaisesRegex(gate.OfficialError, "release_freshness"):
                        gate.acquire(proof, packages, clock=lambda: next(times))
                self.assertFalse((proof / "provenance.json").exists())

    def test_acquisition_requires_gpgv_success_even_with_valid_status_text(self):
        failed = subprocess.CompletedProcess([], 1, self.materials["gpgv.status"], b"")
        with patch.object(gate, "KEYRING", self.proof / "debian-archive-keyring.gpg"), \
             patch.object(gate, "get", return_value=self.materials["InRelease"]), \
             patch.object(gate.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(gate.OfficialError, "gpgv_refused"):
                gate.acquire(self.root / "failed-proof", self.root / "failed-packages",
                             clock=lambda: self.now)
        self.assertFalse((self.root / "failed-proof/provenance.json").exists())

    def test_changed_signed_index_or_package_record_is_refused(self):
        index = self.proof / "Packages.xz"
        index.write_bytes(index.read_bytes() + b"changed")
        with self.assertRaisesRegex(gate.OfficialError, "material_hash"):
            gate.verify_chain(self.proof, self.provenance)
        index.write_bytes(self.materials["Packages.xz"])
        wrong = copy.deepcopy(self.provenance)
        wrong["packages"][gate.RUNTIME[0]]["sha256"] = "0" * 64
        with self.assertRaisesRegex(gate.OfficialError, "package_binding"):
            gate.verify_chain(self.proof, wrong)

    def test_missing_package_and_wrong_version_are_refused(self):
        original = lzma.decompress(self.materials["Packages.xz"])
        for changed in (original.replace(b"Version: " + gate.VERSION.encode(),
                                         b"Version: 1.21.3-5+deb13u1", 1),
                        original.replace(b"Source: krb5", b"Source: unknown", 1)):
            with self.subTest(changed=changed[:20]), self.assertRaises(gate.OfficialError):
                gate.select_packages(lzma.compress(changed))

    def test_status_claim_is_never_an_attestation_or_badsig_override(self):
        bad = copy.deepcopy(self.provenance)
        status = b"[GNUPG:] BADSIG 0123456789ABCDEF\n"
        (self.proof / "gpgv.status").write_bytes(status)
        bad["materials"]["gpgv.status"] = gate.digest(status)
        with self.assertRaisesRegex(gate.OfficialError, "signature_status"):
            gate.verify_chain(self.proof, bad)
        self.assertFalse(self.provenance["build_attestation"])

    def test_pinned_gpgv_status_pairs_and_known_cosignature(self):
        trixie = valid_status(gate.SECURITY_SIGNING_SUBKEY, gate.SECURITY_SIGNER)
        bookworm = valid_status(gate.BOOKWORM_SIGNING_SUBKEY,
                                gate.BOOKWORM_SECURITY_SIGNER)
        self.assertEqual(gate.signature_status(trixie), gate.SECURITY_SIGNER)
        self.assertEqual(gate.signature_status(bookworm + trixie), gate.SECURITY_SIGNER)
        for label, raw in (
            ("wrong_signing_subkey", valid_status("A" * 40, gate.SECURITY_SIGNER)),
            ("wrong_primary", valid_status(gate.SECURITY_SIGNING_SUBKEY, "B" * 40)),
            ("bookworm_only", bookworm),
            ("duplicate_trixie", trixie + trixie),
            ("unknown_cosigner", trixie + valid_status("C" * 40, "D" * 40)),
            ("bad_signature", trixie + b"[GNUPG:] BADSIG 0123456789ABCDEF\n"),
            ("error_signature", trixie + b"[GNUPG:] ERRSIG 0123456789ABCDEF\n"),
            ("expired_signature", trixie + b"[GNUPG:] EXPSIG 0123456789ABCDEF\n"),
            ("expired_key", trixie + b"[GNUPG:] EXPKEYSIG 0123456789ABCDEF\n"),
            ("revoked_key", trixie + b"[GNUPG:] REVKEYSIG 0123456789ABCDEF\n"),
            ("missing_key", trixie + b"[GNUPG:] NO_PUBKEY 0123456789ABCDEF\n"),
            ("gpgv_failure", trixie + b"[GNUPG:] FAILURE verify 1\n"),
            ("missing_primary", trixie.rsplit(b" ", 1)[0] + b"\n"),
            ("nonascii", trixie + b"\xff"),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(
                    gate.OfficialError, "signature_status"):
                gate.signature_status(raw)

    def test_self_signed_image_keyring_cannot_replace_debian_security_signer(self):
        false_signer = valid_status("A" * 40, gate.SECURITY_SIGNER)
        forged = copy.deepcopy(self.provenance)
        (self.proof / "gpgv.status").write_bytes(false_signer)
        forged["materials"]["gpgv.status"] = gate.digest(false_signer)
        with self.assertRaisesRegex(gate.OfficialError, "signature_status"):
            gate.verify_chain(self.proof, forged)

    def install_synthetic_runtime(self, version=gate.VERSION):
        status = []
        for name, (filename, soname) in gate.legacy.LIBRARIES.items():
            path = self.root / "usr/lib/x86_64-linux-gnu" / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(synthetic_elf(soname, tail=name.encode()))
            if os.name != "nt":
                (path.parent / soname).symlink_to(filename)
            status.append("Package: " + name + "\nStatus: install ok installed\n"
                          "Architecture: amd64\nVersion: " + version + "\n")
        dpkg = self.root / "var/lib/dpkg/status"
        dpkg.parent.mkdir(parents=True)
        dpkg.write_text("\n".join(status))

    def test_runtime_requires_four_same_version_elfs_and_exact_inventory(self):
        self.install_synthetic_runtime()
        actual = gate.inventory(self.root)
        self.assertEqual(len(actual["libraries"]), 4)
        (self.proof / "inventory.json").write_text(gate.canonical(actual) + "\n")
        self.assertTrue(gate.verify(self.root)["verified"])
        path = self.root / actual["libraries"][0]["path"].lstrip("/")
        path.write_bytes(path.read_bytes() + b"altered")
        with self.assertRaisesRegex(gate.OfficialError, "runtime_deb_binding"):
            gate.verify(self.root)

    def test_signed_deb_hash_and_original_elf_survive_manifest_recapture(self):
        self.install_synthetic_runtime()
        original = gate.inventory(self.root)
        name = original["libraries"][0]["package"]
        path = self.root / original["libraries"][0]["path"].lstrip("/")
        replacement = synthetic_elf(gate.legacy.LIBRARIES[name][1], tail=b"attacker")
        path.write_bytes(replacement)
        with self.assertRaisesRegex(gate.OfficialError, "runtime_deb_binding"):
            gate.inventory(self.root)
        # A malicious builder can recapture an internally consistent manifest.
        # The signed Debian package still authenticates the original ELF bytes.
        _, rewritten = gate.installed(self.root)
        forged = {**original, "libraries": rewritten}
        (self.proof / "inventory.json").write_text(gate.canonical(forged) + "\n")
        with self.assertRaisesRegex(gate.OfficialError, "archive_deb_binding"):
            scan.verify_archive_official_krb5(self.archive())
        altered_deb = {name: raw for name, raw in self.debs.items()}
        altered_deb[name] += b"replacement"
        with self.assertRaisesRegex(gate.OfficialError, "deb_signed_hash"):
            gate.package_elves(altered_deb, self.provenance["packages"])

    def test_u1_runtime_refused_even_when_provenance_claims_u2(self):
        self.install_synthetic_runtime("1.21.3-5+deb13u1")
        with self.assertRaisesRegex(gate.OfficialError, "runtime_versions"):
            gate.inventory(self.root)

    def test_official_image_cannot_use_historical_backport_exception(self):
        scan.require_official_krb5_policy({"findings": [{"disposition": "untriaged"}]})
        with self.assertRaisesRegex(scan.ScanPolicyError, "obsolete_krb5_exception"):
            scan.require_official_krb5_policy({"findings": [
                {"disposition": "fixed_by_backport"}]})

    def test_archive_rechecks_current_dpkg_elf_and_signed_chain_bytes(self):
        self.install_synthetic_runtime()
        manifest = gate.inventory(self.root)
        provenance = (self.proof / "provenance.json").read_bytes()
        status = (self.root / "var/lib/dpkg/status").read_bytes()
        status += (b"\nPackage: apt\nStatus: install ok installed\n"
                   b"Architecture: amd64\nVersion: 3.0\nConffiles:\n"
                   b" /etc/apt/apt.conf d41d8cd9\n")
        elfs = {row["path"]: (self.root / row["path"].lstrip("/")).read_bytes()
                for row in manifest["libraries"]}
        result = gate.verify_archive_bytes(manifest, provenance, self.materials,
                                           self.debs, status, elfs, self.links)
        self.assertTrue(result["verified"])
        self.assertFalse(result["build_attestation_verified"])
        with self.assertRaisesRegex(gate.OfficialError, "archive_versions"):
            gate.verify_archive_bytes(manifest, provenance, self.materials, self.debs,
                                      status.replace(gate.VERSION.encode(), b"1.21.3-5+deb13u1"),
                                      elfs, self.links)
        bad = dict(elfs)
        bad[manifest["libraries"][0]["path"]] += b"altered"
        with self.assertRaisesRegex(gate.OfficialError, "archive_elf"):
            gate.verify_archive_bytes(manifest, provenance, self.materials,
                                      self.debs, status, bad, self.links)

    def test_sbom_names_official_debian_source_not_local_backport(self):
        self.install_synthetic_runtime()
        manifest = gate.inventory(self.root)
        (self.proof / "inventory.json").write_text(gate.canonical(manifest) + "\n")
        report = gate.verify(self.root)
        result = sbom.export(
            manifest, report, image_digest="sha256:" + "a" * 64,
            image_digest_kind="image_config",
            input_hashes={"manifest": "b" * 64, "report": "c" * 64},
        )
        self.assertEqual(len(result["components"]), 9)
        source = result["components"][0]
        self.assertEqual(source["publisher"], "Debian")
        self.assertNotIn("pedigree", source)
        self.assertIn("deb13u2", source["purl"])

    def archive(self, *, change=None, remove=(), link_change=None):
        files = {str(path.relative_to(self.root)).replace("\\", "/"): path.read_bytes()
                 for path in self.root.rglob("*") if path.is_file() and not path.is_symlink()}
        for name in remove:
            files.pop(name, None)
        files.update(change or {})
        links = {**synthetic_image_links(), **(link_change or {})}
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as stream:
            for name, raw in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size = len(raw)
                stream.addfile(item, io.BytesIO(raw))
            for name, target in sorted(links.items()):
                item = tarfile.TarInfo(name)
                item.type = tarfile.SYMTYPE
                item.linkname = target
                stream.addfile(item)
        layer_raw = layer.getvalue()
        config = json.dumps({"os": "linux", "architecture": "amd64",
                             "rootfs": {"type": "layers", "diff_ids": [
                                 "sha256:" + hashlib.sha256(layer_raw).hexdigest()]}}).encode()
        archive = self.root.parent / (self.root.name + "-u2.tar")
        self.addCleanup(archive.unlink, missing_ok=True)
        with tarfile.open(archive, mode="w") as stream:
            for name, raw in (("manifest.json", b'[{"Config":"config.json",'
                                                     b'"Layers":["layer.tar"]}]'),
                              ("config.json", config), ("layer.tar", layer_raw)):
                item = tarfile.TarInfo(name)
                item.size = len(raw)
                stream.addfile(item, io.BytesIO(raw))
        return archive

    def test_exact_archive_verifier_rejects_missing_or_changed_proof(self):
        self.install_synthetic_runtime()
        manifest = gate.inventory(self.root)
        (self.proof / "inventory.json").write_text(gate.canonical(manifest) + "\n")
        report = scan.verify_archive_official_krb5(self.archive())
        self.assertTrue(report["verified"])
        name = gate.RUNTIME[0]
        with self.assertRaisesRegex(gate.OfficialError, "archive_soname_link"):
            scan.verify_archive_official_krb5(self.archive(link_change={
                gate.soname_path(name).lstrip("/"): "attacker.so"}))
        package = gate.package_path(name).lstrip("/")
        with self.assertRaisesRegex(scan.ScanPolicyError, "krb5_official_archive_changed"):
            scan.verify_archive_official_krb5(self.archive(remove={package}))
        with self.assertRaisesRegex(gate.OfficialError, "deb_signed_hash"):
            scan.verify_archive_official_krb5(self.archive(change={
                package: self.debs[name] + b"tampered"}))
        with self.assertRaisesRegex(scan.ScanPolicyError, "krb5_official_manifest_missing"):
            scan.verify_archive_official_krb5(self.archive(remove={
                gate.MANIFEST_PATH.lstrip("/")}))
        changed = {"var/lib/dpkg/status": (self.root / "var/lib/dpkg/status").read_bytes()
                   .replace(gate.VERSION.encode(), b"1.21.3-5+deb13u1")}
        with self.assertRaisesRegex(gate.OfficialError, "archive_versions"):
            scan.verify_archive_official_krb5(self.archive(change=changed))


if __name__ == "__main__":
    import unittest

    unittest.main()
