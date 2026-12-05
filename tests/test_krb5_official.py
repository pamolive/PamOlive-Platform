"""Synthetic official-u2 metadata and runtime checks; no network or native install."""

import copy
import hashlib
import io
import json
import lzma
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


def fixture():
    now = datetime.now(UTC).replace(microsecond=0)
    rows = []
    for name in gate.ALL:
        rows.append(
            "Package: " + name + "\n"
            "Version: " + gate.VERSION + "\n"
            "Source: krb5\n"
            "Architecture: amd64\n"
            "Filename: pool/updates/main/k/krb5/" + name + "_" + gate.VERSION
            + "_amd64.deb\n"
            "Size: 12345\n"
            "SHA256: " + gate.digest(name.encode()) + "\n"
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
    status = b"[GNUPG:] VALIDSIG " + gate.SECURITY_SIGNER.encode() + b" 0 0 0\n"
    materials = {"InRelease": signed, "Release": release, "Packages.xz": index,
                 "gpgv.status": status, "debian-archive-keyring.gpg": b"synthetic-keyring"}
    packages = gate.select_packages(index)
    provenance = {"schema": gate.SCHEMA, "version": gate.VERSION,
                  "packages": packages,
                  "materials": {name: gate.digest(raw) for name, raw in materials.items()},
                  "authentication": "gpgv-live-trixie-security", "build_attestation": False}
    return now, materials, provenance


def synthetic_image_files():
    """Complete synthetic image bytes for the real read-only archive verifier."""
    _, materials, provenance = fixture()
    provenance_raw = (gate.canonical(provenance) + "\n").encode()
    prefix = gate.PREFIX.lstrip("/")
    files = {prefix + "/" + name: raw for name, raw in materials.items()}
    files[prefix + "/provenance.json"] = provenance_raw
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


class OfficialU2Tests(TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pamolive-krb5-official-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.proof = self.root / gate.PREFIX.lstrip("/")
        self.proof.mkdir(parents=True)
        self.now, self.materials, self.provenance = fixture()
        for name, raw in self.materials.items():
            (self.proof / name).write_bytes(raw)
        (self.proof / "provenance.json").write_text(gate.canonical(self.provenance) + "\n")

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

    def test_self_signed_image_keyring_cannot_replace_debian_security_signer(self):
        false_signer = b"[GNUPG:] VALIDSIG " + b"A" * 40 + b" 0 0 0\n"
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
        with self.assertRaisesRegex(gate.OfficialError, "inventory_changed"):
            gate.verify(self.root)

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
        elfs = {row["path"]: (self.root / row["path"].lstrip("/")).read_bytes()
                for row in manifest["libraries"]}
        result = gate.verify_archive_bytes(manifest, provenance, self.materials, status, elfs)
        self.assertTrue(result["verified"])
        self.assertFalse(result["build_attestation_verified"])
        with self.assertRaisesRegex(gate.OfficialError, "archive_versions"):
            gate.verify_archive_bytes(manifest, provenance, self.materials,
                                      status.replace(gate.VERSION.encode(), b"1.21.3-5+deb13u1"),
                                      elfs)
        bad = dict(elfs)
        bad[manifest["libraries"][0]["path"]] += b"altered"
        with self.assertRaisesRegex(gate.OfficialError, "archive_elf"):
            gate.verify_archive_bytes(manifest, provenance, self.materials, status, bad)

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

    def archive(self, *, change=None, remove=()):
        files = {str(path.relative_to(self.root)).replace("\\", "/"): path.read_bytes()
                 for path in self.root.rglob("*") if path.is_file()}
        for name in remove:
            files.pop(name, None)
        files.update(change or {})
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as stream:
            for name, raw in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size = len(raw)
                stream.addfile(item, io.BytesIO(raw))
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
