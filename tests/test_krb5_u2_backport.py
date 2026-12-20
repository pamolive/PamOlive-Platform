"""Synthetic fail-closed checks for the qualified u2 package/image binding."""

import copy
import json
import unittest
from unittest.mock import patch

from deploy import krb5_inventory as legacy
from deploy import krb5_u2_backport as gate
from deploy import krb5_u2_backport_sbom as sbom


class U2BackportTests(unittest.TestCase):
    def setUp(self):
        self.packages = {name: ("synthetic-package-" + name).encode()
                         for name in gate.ALL}
        self.pins = {name: gate.sha(raw) for name, raw in self.packages.items()}
        self.evidence = {name: ("synthetic-evidence-" + name).encode()
                         for name in gate.EVIDENCE_SHA256}
        self.evidence_pins = {name: gate.sha(raw) for name, raw in self.evidence.items()}
        self.elves = {}
        self.links = {}
        rows = []
        for name in gate.RUNTIME:
            filename, soname = legacy.LIBRARIES[name]
            path = "/usr/lib/x86_64-linux-gnu/" + filename
            elf = ("synthetic-ELF-" + name).encode()
            self.elves[path] = elf
            self.links[gate.soname_path(name)] = filename
            count, abi_sha = gate.ABI[name]
            rows.append({"package": name, "version": gate.VERSION,
                         "path": path, "sha256": gate.sha(elf), "class": 64,
                         "soname": soname, "exported_symbols": count,
                         "abi_sha256": abi_sha})
        self.buildinfo = b"synthetic buildinfo\n"
        self.qual = json.dumps({
            "schema": "pamolive.krb5-trixie-backport-qualification/1",
            "baseline": gate.BASELINE, "candidate": gate.VERSION,
            "archives": self.pins, "buildinfo_sha256": gate.sha(self.buildinfo),
            "sdk_smoke_verified": True, "kdc_regression_verified": True,
            "skipped_tests": gate.EXPECTED_SKIPS,
            "abi": {"all_old_exports_preserved": True,
                    "candidate_additions": dict.fromkeys(gate.RUNTIME, []),
                    "product_admission": False},
        }, sort_keys=True).encode()
        self.manifest = {"schema": gate.SCHEMA, "version": gate.VERSION,
                         "packages": dict.fromkeys(gate.RUNTIME, gate.VERSION),
                         "libraries": rows,
                         "qualification_sha256": gate.sha(self.qual)}
        self.status = "".join(
            f"Package: {name}\nStatus: install ok installed\n"
            f"Architecture: amd64\nVersion: {gate.VERSION}\n\n"
            for name in gate.RUNTIME).encode()

    def verify(self, **changed):
        arguments = {"manifest": self.manifest, "qualification_raw": self.qual,
                     "buildinfo_raw": self.buildinfo, "marker_raw": gate.KDC_MARKER,
                     "evidence_bytes": self.evidence,
                     "package_bytes": self.packages, "status_raw": self.status,
                     "elf_bytes": self.elves, "link_targets": self.links}
        arguments.update(changed)
        with patch.dict(gate.PACKAGE_SHA256, self.pins, clear=True), patch.dict(
                gate.EVIDENCE_SHA256, self.evidence_pins, clear=True), patch.object(
                gate.deb, "package_elf", side_effect=lambda name, raw:
                ("synthetic-ELF-" + name).encode()), patch.object(
                gate.legacy, "elf_abi", side_effect=lambda raw: {
                    "soname": next(row["soname"] for row in self.manifest["libraries"]
                                   if raw.startswith(self.elves[row["path"]])),
                    "exported_symbols": next(row["exported_symbols"] for row in
                                             self.manifest["libraries"]
                                             if raw.startswith(self.elves[row["path"]])),
                    "abi_sha256": next(row["abi_sha256"] for row in
                                       self.manifest["libraries"]
                                       if raw.startswith(self.elves[row["path"]])),
                }):
            return gate.verify_bytes(**arguments)

    def test_receipt_and_active_bytes(self):
        self.assertTrue(self.verify()["verified"])

    def test_modified_package_is_refused(self):
        packages = dict(self.packages)
        packages["libkrb5-3"] += b"tampered"
        with self.assertRaisesRegex(gate.BackportError, "package_changed"):
            self.verify(package_bytes=packages)

    def test_modified_retained_build_evidence_is_refused(self):
        evidence = dict(self.evidence)
        evidence["candidate.json"] += b"tampered"
        with self.assertRaisesRegex(gate.BackportError, "build_evidence_changed"):
            self.verify(evidence_bytes=evidence)

    def test_modified_active_elf_is_refused(self):
        elves = dict(self.elves)
        elves[self.manifest["libraries"][0]["path"]] += b"tampered"
        with self.assertRaises(gate.BackportError):
            self.verify(elf_bytes=elves)

    def test_old_installed_version_is_refused(self):
        with self.assertRaisesRegex(gate.BackportError, "installed_package_versions"):
            self.verify(status_raw=self.status.replace(
                gate.VERSION.encode(), gate.BASELINE.encode(), 1))

    def test_tampered_qualification_is_refused(self):
        with self.assertRaisesRegex(gate.BackportError, "qualification_changed"):
            self.verify(qualification_raw=self.qual + b" ")

    def test_missing_kdc_regression_is_refused(self):
        with self.assertRaisesRegex(gate.BackportError, "kdc_regression_missing"):
            self.verify(marker_raw=b"")

    def test_soname_retargeting_is_refused(self):
        links = copy.deepcopy(self.links)
        links[next(iter(links))] = "attacker.so"
        with self.assertRaisesRegex(gate.BackportError, "soname_link_changed"):
            self.verify(link_targets=links)

    def test_sbom_identifies_local_backport_and_exact_image(self):
        report = {"schema": gate.REPORT_SCHEMA, "verified": True,
                  "inventory": self.manifest, "qualification_verified": True,
                  "product_admission": False}
        result = sbom.export(self.manifest, report, image_digest="sha256:" + "a" * 64,
                             image_digest_kind="image_config",
                             input_hashes={"manifest": "b" * 64, "report": "c" * 64})
        source = result["components"][0]
        self.assertEqual(source["publisher"], "PamOlive local build")
        self.assertEqual(len(source["pedigree"]["patches"]), 5)
        self.assertEqual(result["metadata"]["component"]["bom-ref"],
                         sbom.PREFIX + "image_config:sha256:" + "a" * 64)


if __name__ == "__main__":
    unittest.main()
