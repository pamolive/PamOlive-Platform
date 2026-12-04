"""Synthetic policy tests: no scanner, network, Docker or real identities."""

import base64
import copy
import gzip
import hashlib
import io
import json
import tarfile
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import quote

from deploy import (
    debian_refresh_inventory,
    embedded_openssl,
    expat_image,
    gcc_consumer_runtime,
    glibc_trixie_materials,
    native_sbom,
    openssl_trixie_materials,
    qualified_image,
    shared_openssl,
    util_linux_trixie_materials,
)
from deploy import qualify_image_scan as gate
from tests import test_expat_product as expat_test
from tests import test_krb5_inventory as krbtest
from tests import test_native_sbom as sbom_test
from tests.test_native_inventory import elf as dynamic_elf


class ImageScanPolicyTests(TestCase):
    def test_committed_policy_proofs_match_source_files(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads(
            (root / ".github/qualification/image-scan-policy.v1.json").read_bytes()
        )
        self.assertEqual(policy["schema"], gate.SCHEMA)
        expat_material_proofs = 0
        for entry in policy["findings"]:
            for proof in entry.get("local_evidence", []):
                if proof["path"] == gate.EXPAT_MATERIALS:
                    expat_material_proofs += 1
                with self.subTest(fingerprint=entry["fingerprint"], path=proof["path"]):
                    self.assertEqual(
                        gate.hash_file(root / proof["path"]), proof["sha256"]
                    )
        self.assertGreater(expat_material_proofs, 0)
        self.assertEqual(
            gate.EXPAT_PROOFS[gate.EXPAT_MATERIALS],
            gate.hash_file(root / gate.EXPAT_MATERIALS),
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pamolive-scan-policy-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve()
        self.now = datetime.now(UTC)
        self.config = b'{"synthetic":true}'
        self.config_id = "sha256:" + hashlib.sha256(self.config).hexdigest()
        self.os = self.report("docker-archive")
        self.os["source"] = {"type": "image", "target": {
            "imageID": self.config_id, "os": "linux", "architecture": "amd64",
            "config": base64.b64encode(self.config).decode()}}
        self.compiled = self.report("sbom")
        self.positive = self.report("sbom")
        self.positive["matches"] = [self.match(cve, name=name, version=version)
                                    for name, version, cve in gate.EXPECTED_CONTROL]
        self.sbom = {"metadata": {"properties": [
            {"name": "pamolive:sbom:image-digest-kind", "value": "image_config"},
            {"name": "pamolive:sbom:image-digest", "value": self.config_id}]}, "components": [
            {"cpe": "cpe:2.3:a:freerdp:freerdp:3.33.1:*:*:*:*:*:*:*"},
            {"cpe": "cpe:2.3:a:apache:guacamole:1.6.0:*:*:*:*:*:*:*"}]}
        self.policy = {"schema": gate.SCHEMA, "version": 1, "findings": []}

    def report(self, source):
        return {"source": {"type": "sbom-file", "target": "synthetic.cdx.json"},
                "matches": [], "ignoredMatches": [],
                "distro": {"name": "debian", "version": "13.7"},
                "descriptor": {"name": "grype", "version": gate.TOOL_VERSION,
                    "timestamp": self.now.isoformat(), "db": {"status": {
                        "valid": True, "schemaVersion": "v6.1.10",
                        "built": (self.now - timedelta(hours=1)).isoformat()}},
                    "configuration": {"from": [source], "ignore": [], "exclude": [],
                        "vex-documents": [], "vex-add": [], "only-fixed": False,
                        "only-notfixed": False, "ignore-wontfix": "",
                        "match-upstream-kernel-headers": True,
                        "include-matcher-suppressions": True,
                        "match": {"stock": {"using-cpes": True}},
                        "externalSources": {"enable": False}, "db": {
                            "auto-update": False, "validate-age": True,
                            "validate-by-hash-on-start": True}}}}

    def match(self, cve="CVE-2026-123456", *, severity="High", state="not-fixed",
              name="synthetic-library", version="1.0", source="synthetic-source"):
        return {"artifact": {"name": name, "version": version, "type": "deb",
                             "purl": f"pkg:deb/debian/{name}@{version}",
                             "upstreams": [{"name": source}]},
                "vulnerability": {"id": cve, "severity": severity,
                    "fix": {"state": state, "versions": ["2.0"] if state == "fixed" else []},
                    "namespace": "debian:distro:debian:13",
                    "dataSource": "https://security-tracker.debian.org/tracker/" + cve}}

    def evaluate(self, facts=None, **bundle):
        return gate.qualify(self.os, self.compiled, self.positive, self.sbom, self.policy,
                            config_id=self.config_id, config_bytes=self.config,
                            facts=facts or (set(), {}), repo=self.repo, now=self.now, **bundle)

    def gcc_runtime_facts(self):
        profile, raw = gcc_consumer_runtime.load_profile()
        path = self.repo / gcc_consumer_runtime.PROFILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        status = []
        for component, packages in profile["packages"].items():
            for name, row in packages.items():
                version = row["filename"].removeprefix(f"{name}_").removesuffix("_amd64.deb")
                status.append(f"Package: {name}\nStatus: install ok installed\n"
                              f"Source: {component}\nVersion: {version}\nArchitecture: amd64\n\n")
        captured = {
            gcc_consumer_runtime.STATUS: "".join(status).encode("ascii"),
            gcc_consumer_runtime.INSTALLED_PROFILE: raw,
        }
        entries = {
            path: {"path": path, "type": "elf", "class": 64, "machine": 62, "sha256": digest}
            for path, digest in profile["installed_elf_sha256"].items()
        }
        entries.update({
            path: {"path": path, "type": "symlink", "target": target}
            for path, target in profile["runtime_aliases"].items()
        })
        attributes = {gcc_consumer_runtime.INSTALLED_PROFILE: {
            "uid": 0, "gid": 0, "mode": 0o644, "has_capability": False,
        }}
        return gate.ArchiveFacts(set(captured) | set(entries), {}, entries=entries,
                                 captured=captured, attributes=attributes)

    def test_scanner_requires_gcc_runtime_proof_for_the_product(self):
        self.assertTrue(self.evaluate()["passed"])
        with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_runtime_archive_binding"):
            self.evaluate(require_gcc_runtime=True, revision="a" * 40, archive_sha256="b" * 64)

    def test_gcc_proof_binds_archive_without_dispositioning_high_findings(self):
        facts = self.gcc_runtime_facts()
        bundle = {"require_gcc_runtime": True, "revision": "a" * 40, "archive_sha256": "b" * 64}
        result = self.evaluate(facts, **bundle)
        proof = result["gcc_consumer_runtime"]
        self.assertTrue(result["passed"])
        self.assertEqual(proof["image_config_id"], self.config_id)
        self.assertEqual(proof["archive_sha256"], bundle["archive_sha256"])
        self.assertEqual(proof["revision"], bundle["revision"])
        self.assertEqual(
            set(proof["packages"]), {"apt", "libapt-pkg7.0", "libicu76", "libharfbuzz0b"},
        )
        self.assertEqual(len(proof["installed_elf_sha256"]), 27)
        self.assertEqual(len(proof["runtime_aliases"]), 15)
        self.os["matches"] = [self.match("CVE-2026-102010", name="libstdc++6", source="gcc-14")]
        result = self.evaluate(facts, **bundle)
        self.assertFalse(result["passed"])
        self.assertEqual(result["blockers"][0]["code"], "untriaged_high")

    def test_gcc_proof_refuses_altered_installed_materials(self):
        bundle = {"require_gcc_runtime": True, "revision": "a" * 40, "archive_sha256": "b" * 64}
        for change, reason in (
            ("profile", "gcc_runtime_installed_profile"),
            ("package", "gcc_runtime_package_identity"),
            ("elf", "gcc_runtime_elf_identity"),
            ("alias", "gcc_runtime_alias_identity"),
        ):
            facts = self.gcc_runtime_facts()
            if change == "profile":
                facts.captured[gcc_consumer_runtime.INSTALLED_PROFILE] += b"\n"
            elif change == "package":
                status = facts.captured[gcc_consumer_runtime.STATUS]
                facts.captured[gcc_consumer_runtime.STATUS] = status.replace(b"3.0.4+", b"3.0.3+")
            elif change == "elf":
                facts.entries["/usr/bin/apt"]["sha256"] = "0" * 64
            else:
                facts.entries["/usr/lib/apt/methods/https"]["target"] = "file"
            with self.subTest(change=change), self.assertRaisesRegex(gate.ScanPolicyError, reason):
                self.evaluate(facts, **bundle)

    def test_native_gcc_sdk_receipts_bind_complete_installed_payloads(self):
        facts = self.gcc_runtime_facts()
        bundle = {"require_gcc_native_sdk": True, "revision": "a" * 40, "archive_sha256": "b" * 64}
        with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_native_sdk_receipt"):
            self.evaluate(facts, **bundle)

        script_bytes = b"#!/bin/sh\n# synthetic test script\n"
        for component, path in gcc_consumer_runtime.NATIVE_RECEIPTS.items():
            (self.repo / "deploy" / f"build-{component}.sh").write_bytes(script_bytes)
            elf_path = gcc_consumer_runtime.NATIVE_PREFIXES[component] + "/synthetic.so"
            facts.entries[elf_path] = {"type": "elf", "sha256": "1" * 64}
            sdk_identity = gcc_consumer_runtime.native_sdk_identity(component)
            facts.captured[path] = json.dumps(sdk_identity | {
                "build_script_sha256": hashlib.sha256(script_bytes).hexdigest(),
                "installed_elf_sha256": {elf_path: "1" * 64},
            }).encode("ascii")
            facts.attributes[path] = {"uid": 0, "gid": 0, "mode": 0o444, "has_capability": False}
            facts[0].add(path)

        self.os["matches"] = [self.match("CVE-2026-102010", name="libstdc++6", source="gcc-14")]
        result = self.evaluate(facts, **bundle)
        self.assertEqual(set(result["gcc_consumer_runtime"]["native_sdk"]), {"freerdp", "guacd"})
        self.assertEqual(result["blockers"][0]["code"], "untriaged_high")
        receipt = gcc_consumer_runtime.NATIVE_RECEIPTS["guacd"]
        with patch.dict(facts.attributes, {receipt: facts.attributes[receipt] | {"mode": 0o666}}):
            with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_native_sdk_receipt"):
                self.evaluate(facts, **bundle)
        wrong_sdk = facts.captured[receipt].replace(b"14.2.0-19", b"14.2.0-18")
        with patch.dict(facts.captured, {receipt: wrong_sdk}):
            with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_native_sdk_binding"):
                self.evaluate(facts, **bundle)
        extra = gcc_consumer_runtime.NATIVE_PREFIXES["guacd"] + "/other.so"
        with patch.dict(facts.entries, {extra: {"type": "elf", "sha256": "2" * 64}}):
            with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_native_sdk_binding"):
                self.evaluate(facts, **bundle)
        (self.repo / "deploy/build-guacd.sh").write_bytes(script_bytes + b"# changed\n")
        with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_native_sdk_binding"):
            self.evaluate(facts, **bundle)

    def add_exception(self):
        self.os["matches"] = [self.match()]
        key, finding = next(iter(gate.high_groups(self.os, "os").items()))
        folder = self.repo / "docs"
        folder.mkdir(exist_ok=True)
        proof = folder / "synthetic-proof.md"
        proof.write_bytes(b"Synthetic test evidence only. No real security exception.")
        entry = {"fingerprint": key, "finding": finding, "disposition": "not_reachable",
            "analyst": "synthetic-analyst",
            "reviewers": ["synthetic-reviewer1", "synthetic-reviewer2"],
            "analysis": "Synthetic exposure analysis for an isolated test. " * 3,
            "reviewed_at": (self.now - timedelta(hours=1)).isoformat(),
            "expires": (self.now + timedelta(days=1)).isoformat(),
            "vendor_evidence": [finding["data_source"]],
            "local_evidence": [{"path": "docs/synthetic-proof.md",
                                "sha256": gate.hash_file(proof)}],
            "conditions": [{"kind": "absent_basename_glob", "pattern": "synthetic-absent.so*"}]}
        self.policy["findings"] = [entry]
        return entry

    def expat_scan_entries(self):
        template = self.add_exception()
        self.os["distro"]["version"] = "13.8"
        package = "libexpat1"
        version = expat_image.REBUILD_VERSION
        self.os["matches"] = [
            self.match(cve, state=state, name=package, version=version, source="expat")
            for cve, state in gate.EXPAT_FIX_STATES.items()
        ]
        for row in self.os["matches"]:
            row["artifact"]["purl"] = (
                f"pkg:deb/debian/{package}@{quote(version, safe='')}"
                "?arch=amd64&distro=debian-13.8&upstream=expat"
            )
        source_root = Path(__file__).resolve().parents[1]
        proofs = {path: gate.hash_file(source_root / path) for path in gate.EXPAT_PROOFS}
        self.enterContext(patch.object(gate, "EXPAT_PROOFS", proofs))
        self.enterContext(patch.object(expat_image, "REVIEWED_REBUILD_VERSION", version))
        evidence = []
        for path, digest in proofs.items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((source_root / path).read_bytes())
            evidence.append({"path": path, "sha256": digest})
        self.policy["findings"] = [{
            **template, "fingerprint": key, "finding": finding,
            "disposition": "fixed_by_backport", "conditions": [gate.EXPAT_CONDITION],
            "local_evidence": evidence,
            "vendor_evidence": [finding["data_source"], gate.EXPAT_RELEASE_NOTES],
        } for key, finding in gate.high_groups(self.os, "os").items()]
        for cve, commit in gate.EXPAT_BACKPORT_COMMITS.items():
            patch_path = f"deploy/expat-remediation/{cve}.patch"
            (self.repo / patch_path).write_bytes((source_root / patch_path).read_bytes())
            backport = next(entry for entry in self.policy["findings"]
                            if entry["finding"]["vulnerability_id"] == cve)
            backport["vendor_evidence"][1] = commit
            backport["local_evidence"] = [*evidence, {
                "path": patch_path, "sha256": gate.hash_file(source_root / patch_path),
            }]
        backport = next(entry for entry in self.policy["findings"]
                        if entry["finding"]["vulnerability_id"] == "CVE-2026-137992")
        return backport

    def expat_archive_for_scan(self, audit=b"synthetic source evidence", dpkg_status=None):
        def mutate(proof, files):
            if audit is not None:
                files[expat_image.SOURCE_AUDIT] = audit

        if dpkg_status is None:
            dpkg_status = (f"Package: libexpat1\nStatus: install ok installed\n"
                           f"Source: expat\nArchitecture: amd64\n"
                           f"Version: {expat_image.REBUILD_VERSION}\n").encode()
        raw, image_id = expat_test.fixture(mutate=mutate, dpkg_status=dpkg_status)
        archive = self.repo / qualified_image.ARCHIVE
        archive.write_bytes(raw)
        with tarfile.open(archive) as tar:
            config = tar.extractfile("config.json").read()
        return archive, image_id, config

    def test_expat_rebuild_checks_all_reviewed_findings_against_archive_and_sbom(self):
        backport = self.expat_scan_entries()
        archive, self.config_id, self.config = self.expat_archive_for_scan()
        target = self.os["source"]["target"]
        target.update(imageID=self.config_id, config=base64.b64encode(self.config).decode())
        report = expat_image.examine(archive, self.config_id)
        components, edges, roots = native_sbom.expat_components(
            report, self.config_id, "image_config",
        )
        image_ref = native_sbom.PREFIX + "image:image_config:" + self.config_id
        self.sbom["components"].extend([*components, {
            "type": "container", "name": "pamolive-platform", "bom-ref": image_ref,
        }])
        self.sbom["dependencies"] = [*edges, {"ref": image_ref, "dependsOn": roots}]
        properties = self.sbom["metadata"]["properties"]
        properties[1]["value"] = self.config_id
        properties.append({"name": "pamolive:sbom:expat-input-sha256",
                           "value": hashlib.sha256(expat_image.report_bytes(report)).hexdigest()})
        pins = {
            "SOURCE_AUDIT_SHA256": hashlib.sha256(b"synthetic source evidence").hexdigest(),
            "SOURCE_REBUILD_SHA256": gate.fingerprint(report["source_rebuild"])[7:],
            "REVIEWED_ELF": {k: row["sha256"] for k, row in report["active"].items()},
            "REVIEWED_OLD_ELF": set(report["old_ELF_hashes_absent_all_layers"]),
        }
        with patch.multiple(expat_image, **pins):
            result = self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
            self.assertTrue(result["passed"])
            self.assertFalse(result["all_findings_clear"])
            self.assertEqual(len(result["decisions"]), 7)
            for cve in ("CVE-2026-141595", "CVE-2026-141596"):
                entry = next(item for item in self.policy["findings"]
                             if item["finding"]["vulnerability_id"] == cve)
                patch_proof = entry["local_evidence"].pop()
                with self.subTest(cve=cve), self.assertRaisesRegex(
                        gate.ScanPolicyError, "expat_rebuild_recipe"):
                    self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
                entry["local_evidence"].append(patch_proof)
            self.policy["findings"].remove(backport)
            with self.subTest("the new local backport needs its own review"):
                result = self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
                self.assertFalse(result["passed"])
                self.assertEqual(len(result["decisions"]), 6)
                self.assertEqual(len(result["blockers"]), 1)
                self.assertEqual(result["blockers"][0]["code"], "untriaged_high")
                self.assertEqual(
                    result["blockers"][0]["finding"]["vulnerability_id"], "CVE-2026-137992",
                )
            self.policy["findings"].append(backport)
            vendor = backport["vendor_evidence"]
            backport["vendor_evidence"] = [vendor[0], gate.EXPAT_RELEASE_NOTES]
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_rebuild_scope"):
                self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
            backport["vendor_evidence"] = vendor
            patch_proof = backport["local_evidence"].pop()
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_rebuild_recipe"):
                self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
            backport["local_evidence"].append(patch_proof)
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_rebuild_archive"):
                self.evaluate(archive=archive, archive_sha256="0" * 64)
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_rebuild_bundle"):
                self.evaluate()

            self.sbom["components"].append({"name": "synthetic", "components": [components[0]]})
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_sbom_components"):
                self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
            duplicate_path = {
                "name": "synthetic-duplicate", "bom-ref": "synthetic-ref", "type": "file",
                "properties": [components[1]["properties"][0]],
            }
            self.sbom["components"][-1] = duplicate_path
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_sbom_components"):
                self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
            self.sbom["components"].pop()
            missing_root = roots.pop()
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_sbom_components"):
                self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
            roots.append(missing_root)
            properties[-1]["value"] = "b" * 64
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_sbom_binding"):
                self.evaluate(archive=archive, archive_sha256=report["archive_sha256"])
            with patch.object(expat_image, "REVIEWED_ELF", {}), self.assertRaisesRegex(
                gate.ScanPolicyError, "expat_reviewed_ELF",
            ):
                expat_image.examine(archive, self.config_id, reviewed_rebuild=True)
            with (
                patch.object(expat_image, "SOURCE_REBUILD_SHA256", "f" * 64),
                self.assertRaisesRegex(gate.ScanPolicyError, "expat_reviewed_rebuild"),
            ):
                expat_image.examine(archive, self.config_id, reviewed_rebuild=True)
            for audit, code in ((None, "missing"), (b"changed", "changed")):
                changed, image_id, _ = self.expat_archive_for_scan(audit=audit)
                with self.assertRaisesRegex(gate.ScanPolicyError, "expat_source_audit_" + code):
                    expat_image.examine(changed, image_id, reviewed_rebuild=True)
            status = (f"Package: libexpat1\nStatus: install ok installed\nArchitecture: amd64\n"
                      f"Version: {expat_image.REBUILD_VERSION}\n").encode()
            second_package = (status + b"Source: expat\n\n"
                              b"Package: expat\nStatus: install ok installed\n")
            for raw_status in (status, second_package):
                changed, image_id, _ = self.expat_archive_for_scan(dpkg_status=raw_status)
                with self.assertRaisesRegex(gate.ScanPolicyError, "expat_reviewed_dpkg_source"):
                    expat_image.examine(changed, image_id, reviewed_rebuild=True)

    def test_expat_rebuild_is_scoped_to_the_reviewed_os_groups(self):
        self.expat_scan_entries()
        entry = self.policy["findings"][0]
        finding = entry["finding"]
        proofs = entry["local_evidence"]
        for fields in ({"scope": "compiled"}, {"vulnerability_id": "CVE-2026-124317"},
                       {"distro": {"name": "debian", "version": "13.7"}},
                       {"packages": [{**finding["packages"][0], "version": "2.9.0"}]}):
            with self.subTest(fields=fields), self.assertRaisesRegex(
                gate.ScanPolicyError, "expat_rebuild_scope",
            ):
                gate.expat_rebuild_holds(entry, {**finding, **fields}, proofs=proofs, report=None)
        with self.assertRaisesRegex(gate.ScanPolicyError, "expat_rebuild_recipe"):
            gate.expat_rebuild_holds(entry, finding, proofs=proofs[:-1], report=None)

    def sqlite_scan_entries(self, condition):
        self.os["distro"]["version"] = "13.8"
        self.os["matches"] = []
        template = self.add_exception()
        self.os["matches"] = [
            self.match(cve, state="wont-fix", name="libsqlite3-0",
                       version=gate.SQLITE_VERSION, source="sqlite3")
            for cve in gate.SQLITE_FIXES
        ]
        for row in self.os["matches"]:
            row["artifact"]["purl"] += "?arch=amd64&distro=debian-13.8&upstream=sqlite3"
        source_root = Path(__file__).resolve().parents[1]
        local_evidence = []
        for path, digest in gate.SQLITE_PROOFS.items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((source_root / path).read_bytes())
            local_evidence.append({"path": path, "sha256": digest})
        self.policy["findings"] = [{
            **template, "fingerprint": key, "finding": finding,
            "disposition": "fixed_by_backport", "conditions": [condition],
            "local_evidence": local_evidence, "vendor_evidence": [
                finding["data_source"], gate.SQLITE_FIXES[finding["vulnerability_id"]]],
        } for key, finding in gate.high_groups(self.os, "os").items()]

    def sqlite_archive(self, binary, condition, *, status=None, alias=None, extra=False):
        if status is None:
            status = (f"Package: libsqlite3-0\nStatus: install ok installed\n"
                      f"Source: sqlite3\nArchitecture: amd64\nVersion: {gate.SQLITE_VERSION}\n"
                      ).encode()
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as inner:
            files = [(gate.DPKG_STATUS, status), (gate.SQLITE_LIBRARY, binary)]
            if extra:
                files.append(("/opt/alt/libsqlite3.so.0", binary))
            for name, body in files:
                member = tarfile.TarInfo(name.lstrip("/"))
                member.size = len(body)
                inner.addfile(member, io.BytesIO(body))
            link = tarfile.TarInfo(gate.SQLITE_ALIAS.lstrip("/"))
            link.type = tarfile.SYMTYPE
            link.linkname = alias or Path(gate.SQLITE_LIBRARY).name
            inner.addfile(link)
        archive = self.repo / "sqlite-test.tar"
        with tarfile.open(archive, mode="w") as outer:
            for name, data in (("manifest.json", b'[{"Layers":["layer.tar"]}]'),
                               ("layer.tar", layer.getvalue())):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                outer.addfile(member, io.BytesIO(data))
        return gate.archive_facts(archive, [condition])

    def test_sqlite_scope_and_library_are_verified_from_the_same_archive(self):
        binary = b"\x7fELF\x02\x01" + b"\0" * 12 + b"\x3e\0" + b"synthetic"
        digest = hashlib.sha256(binary).hexdigest()
        condition = {"kind": "sqlite_rebuild", "sha256": digest}
        self.sqlite_scan_entries(condition)
        with patch.multiple(gate, SQLITE_ELF_SHA256=digest, SQLITE_CONDITION=condition):
            result = self.evaluate(self.sqlite_archive(binary, condition))
            self.assertTrue(result["passed"])
            self.assertFalse(result["all_findings_clear"])
            self.assertEqual(result["high_finding_groups"], 3)
            self.assertEqual(len(result["decisions"]), 3)
            for change in (
                {"binary": binary + b"x"}, {"alias": "other.so"}, {"extra": True},
            ):
                with self.subTest(change=change):
                    options = {"binary": binary, "condition": condition, **change}
                    result = self.evaluate(self.sqlite_archive(**options))
                    self.assertFalse(result["passed"])
                    self.assertEqual(len(result["blockers"]), 3)
            installed = self.sqlite_archive(binary, condition).captured[gate.DPKG_STATUS]
            for status in (b"Package: sqlite3\n", installed + b"\n" + installed,
                           installed + b"\nPackage: sqlite3\nStatus: install ok installed\n"):
                with self.subTest(status=status), self.assertRaisesRegex(
                    gate.ScanPolicyError, "sqlite_rebuild_status",
                ):
                    self.evaluate(self.sqlite_archive(binary, condition, status=status))

    def test_sqlite_proof_cannot_authorize_a_different_package_cve_or_recipe(self):
        self.sqlite_scan_entries(gate.SQLITE_CONDITION)
        entry = self.policy["findings"][0]
        finding = entry["finding"]
        proofs = entry["local_evidence"]
        for fields in ({"scope": "compiled"}, {"vulnerability_id": "CVE-2026-123456"},
                       {"distro": {"name": "debian", "version": "13.7"}},
                       {"packages": [{**finding["packages"][0], "version": "3.46.1"}]}):
            with self.subTest(fields=fields), self.assertRaisesRegex(
                gate.ScanPolicyError, "sqlite_rebuild_scope",
            ):
                gate.sqlite_rebuild_holds(entry, {**finding, **fields}, facts=None, proofs=proofs)
        with self.assertRaisesRegex(gate.ScanPolicyError, "sqlite_rebuild_recipe"):
            gate.sqlite_rebuild_holds(entry, finding, facts=None, proofs=proofs[:-1])

    def test_ncurses_decision_requires_the_exact_runtime_and_layers(self):
        from tests.test_debian_refresh_inventory import write_tar

        repo = Path(gate.__file__).resolve().parents[1]
        policy = json.loads((repo / ".github/qualification/image-scan-policy.v1.json").read_bytes())
        entry, = [row for row in policy["findings"] if row["fingerprint"] == gate.NCURSES_FINDING]
        entry["reviewed_at"] = (self.now - timedelta(hours=1)).isoformat()
        entry["expires"] = (self.now + timedelta(days=1)).isoformat()
        self.policy["findings"] = [entry]
        self.os["distro"]["version"] = "13.8"
        for package in entry["finding"]["packages"]:
            match = self.match(
                "CVE-2025-69720", state="wont-fix", name=package["name"],
                version=package["version"], source="ncurses",
            )
            match["artifact"]["purl"] = package["purl"]
            self.os["matches"].append(match)
        self.assertEqual(list(gate.high_groups(self.os, "os")), [gate.NCURSES_FINDING])
        for proof in entry["local_evidence"]:
            path = self.repo / proof["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((repo / proof["path"]).read_bytes())
        receipt = (repo / "deploy/ncurses-trixie-backport/qualification.json").read_bytes()
        status = "".join(
            f"Package: {name}\nSource: ncurses\nStatus: install ok installed\n"
            f"Version: {version}\nArchitecture: {arch}\nEssential: yes\n\n"
            for name, (version, arch) in gate.NCURSES_PACKAGE_IDENTITIES.items()
        ).encode()
        binaries = {path: expat_test.elf(path.encode()) for path in gate.NCURSES_ELFS}
        checksums = {path: expat_test.digest(raw) for path, raw in binaries.items()}
        aliases = {path.removesuffix(".5"): PurePosixPath(path).name
                   for path in binaries if path != gate.NCURSES_INFOCMP}
        files = {**binaries, gate.DPKG_STATUS: status, gate.NCURSES_RECEIPT: receipt}
        archive = self.repo / "ncurses-fixture.tar"

        def capture(contents, *, links=aliases, mode=0o755, extra_layers=()):
            layers = [*extra_layers, write_tar(
                contents, aliases=links, attributes={gate.NCURSES_INFOCMP: {"mode": mode}},
            )]
            names = [f"layer-{i}.tar" for i in range(len(layers))]
            archive.write_bytes(expat_test.tar_bytes({
                **dict(zip(names, layers, strict=True)),
                "manifest.json": json.dumps([{"Layers": names}]).encode(),
            }))
            return gate.archive_facts(archive, [gate.NCURSES_CONDITION])

        stock = expat_test.elf(b"synthetic baseline fixture")
        with (
            patch.object(gate, "NCURSES_ELFS", checksums),
            patch.object(gate, "NCURSES_STOCK_INFOCMP", expat_test.digest(stock)),
        ):
            exact = self.evaluate(capture(files))
            self.assertTrue(exact["passed"])
            self.assertFalse(exact["all_findings_clear"])
            self.assertFalse(self.evaluate(capture(files, mode=0o4755))["passed"])
            self.assertFalse(self.evaluate(capture(
                {**files, "/usr/local/bin/infocmp": binaries[gate.NCURSES_INFOCMP]},
            ))["passed"])
            wrong_arch = status.replace(b"Architecture: all", b"Architecture: amd64")
            self.assertFalse(self.evaluate(capture(
                {**files, gate.DPKG_STATUS: wrong_arch},
            ))["passed"])
            library = next(iter(aliases))
            self.assertFalse(self.evaluate(capture(
                files, links={**aliases, library: "unexpected-lib.so"},
            ))["passed"])
            self.assertFalse(self.evaluate(capture(
                {**files, gate.NCURSES_RECEIPT: receipt + b"altered"},
            ))["passed"])
            missing = {name: data for name, data in files.items() if name != gate.NCURSES_RECEIPT}
            self.assertFalse(self.evaluate(capture(missing))["passed"])
            oversized = capture({**files, gate.NCURSES_RECEIPT: b"x" * (17 * 1024)})
            self.assertNotIn(gate.NCURSES_RECEIPT, oversized.captured)
            self.assertFalse(self.evaluate(oversized)["passed"])
            self.assertFalse(self.evaluate(capture(
                {**files, "/tmp/.wh.previous": b""},
                extra_layers=(write_tar({"/tmp/previous": stock}),),
            ))["passed"])
            self.compiled["matches"] = copy.deepcopy(self.os["matches"])
            self.assertFalse(self.evaluate(capture(files))["passed"])

    def pruned_runtime_entry(self, cve, rule):
        entry = self.add_exception()
        self.os["distro"]["version"] = "13.8"
        source, version = rule["source"], rule["version"]
        self.os["matches"] = [
            self.match(cve, state="wont-fix", name=name, version=version, source=source)
            for name in rule["packages"]
        ]
        for artifact in (row["artifact"] for row in self.os["matches"]):
            artifact["purl"] = (
                f"pkg:deb/debian/{artifact['name']}@{quote(version, safe='')}"
                f"?arch=amd64&distro=debian-13.8&upstream={source}"
            )
        root = Path(__file__).resolve().parents[1]
        proofs = []
        for path, digest in rule["proofs"].items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((root / path).read_bytes())
            proofs.append({"path": path, "sha256": digest})
        key, finding = next(iter(gate.high_groups(self.os, "os").items()))
        entry.update(
            fingerprint=key, finding=finding, disposition=rule["disposition"],
            conditions=[{"kind": "pruned_debian_runtime", "source": source}],
            local_evidence=proofs, vendor_evidence=[finding["data_source"], rule["vendor"]],
        )
        return entry

    def test_pruned_runtime_is_bound_to_package_and_physical_archive(self):
        forbidden_examples = {
            "CVE-2026-82560": (("Text.pm", "Text.pmc"), "libpod-lators-perl"),
            "CVE-2026-9538": (("Tar.pm", "Tar.pmc"), "libarchive-tar-perl"),
            "CVE-2026-54370": (("getfacl", "libacl.a"), "acl"),
            "CVE-2026-107161": (("libdigestmd5.so.2", "libsasl2.a"), "libsasl2-dev"),
        }
        for cve, original_rule in gate.PRUNED_RUNTIME.items():
            with self.subTest(cve=cve):
                rule = copy.deepcopy(original_rule)
                entry = self.pruned_runtime_entry(cve, rule)
                files = {"/bin/sh": expat_test.elf(b"runtime shell")}
                providers = []
                for target, aliases, _ in rule["providers"]:
                    binary = expat_test.elf(target.encode())
                    files[target] = binary
                    providers.append((target, aliases, hashlib.sha256(binary).hexdigest()))
                    for alias in aliases:
                        files[str(PurePosixPath(target).with_name(alias))] = (
                            "symlink", PurePosixPath(target).name,
                        )
                rule["providers"] = providers
                source, version = rule["source"], rule["version"]
                status = "\n".join(
                    f"Package: {name}\nSource: {source}\nVersion: {version}\n"
                    "Status: install ok installed\nArchitecture: amd64\n"
                    for name in rule["packages"]
                ).encode()
                files[gate.DPKG_STATUS] = status

                def archive_facts(layers):
                    archive = self.repo / "pruned-synthetic.tar"
                    names = [f"{i}.tar" for i in range(len(layers))]
                    archive.write_bytes(expat_test.tar_bytes({
                        **dict(zip(names, (
                            layer if isinstance(layer, bytes) else expat_test.tar_bytes(layer)
                            for layer in layers
                        ), strict=True)),
                        "manifest.json": json.dumps([{"Layers": names}]).encode(),
                    }))
                    return gate.archive_facts(archive, entry["conditions"])

                with patch.dict(gate.PRUNED_RUNTIME, {cve: rule}):
                    self.assertTrue(self.evaluate(archive_facts([files]))["passed"])
                    basenames, excluded_package = forbidden_examples[cve]
                    for basename in basenames:
                        path = "/opt/" + basename
                        facts = archive_facts([
                            {path: b"synthetic fixture"},
                            {**files, "/opt/.wh." + basename: b""},
                        ])
                        self.assertFalse(self.evaluate(facts)["passed"])
                        facts = archive_facts([{**files, path: ("symlink", "other")}])
                        self.assertFalse(self.evaluate(facts)["passed"])
                    for target, aliases, _ in providers:
                        alias_path = str(PurePosixPath(target).with_name(aliases[0]))
                        facts = archive_facts([{**files, alias_path: ("symlink", "other.so")}])
                        self.assertFalse(self.evaluate(facts)["passed"])
                        changed = {
                            **files,
                            "/opt/" + PurePosixPath(target).name: expat_test.elf(b"alternate"),
                        }
                        self.assertFalse(self.evaluate(archive_facts([changed]))["passed"])
                    installed = status + (f"\nPackage: {excluded_package}\n"
                                          "Status: install ok installed\n").encode()
                    with self.assertRaisesRegex(gate.ScanPolicyError, "pruned_runtime_dpkg"):
                        self.evaluate(archive_facts([{**files, gate.DPKG_STATUS: installed}]))
                    if cve == "CVE-2026-82560":
                        path = "/usr/share/perl5/Debconf/Element/Dialog/Text.pm"
                        module = b"synthetic Debconf module"
                        debconf = (
                            b"\nPackage: debconf\nVersion: 1.5.91\n"
                            b"Status: install ok installed\nArchitecture: all\n"
                        )
                        reviewed = {**files, gate.DPKG_STATUS: status + debconf, path: module}
                        dirpath = str(PurePosixPath(path).parent)

                        def altered_module(**fields):
                            layer = io.BytesIO()
                            with tarfile.open(fileobj=layer, mode="w") as inner:
                                member = tarfile.TarInfo(path.lstrip("/"))
                                for field, value in fields.items():
                                    setattr(member, field, value)
                                is_file = member.isfile()
                                member.size = len(module) if is_file else 0
                                inner.addfile(member, io.BytesIO(module) if is_file else None)
                            return layer.getvalue()

                        with patch.dict(gate.DEBCONF_TEXT_SHA256, {
                            path: hashlib.sha256(module).hexdigest(),
                        }, clear=True):
                            self.assertTrue(self.evaluate(archive_facts([reviewed]))["passed"])
                            refused = (
                                [{**files, path: module}],
                                [{**reviewed, path: ("symlink", "elsewhere")}],
                                [{**reviewed, "/opt/Pod/Text.pm": module}],
                                [{path: b"unreviewed historical bytes"}, reviewed],
                                [{path: b"unreviewed historical bytes"},
                                 {**reviewed, f"{dirpath}/.wh.Text.pm": b""}],
                                [reviewed, altered_module(mode=0o640)],
                                [reviewed, altered_module(uid=1000)],
                                [reviewed, altered_module(
                                    type=tarfile.LNKTYPE, linkname="bin/sh",
                                )],
                                [reviewed, altered_module(type=tarfile.CONTTYPE)],
                                [reviewed, altered_module(
                                    pax_headers={"SCHILY.acl.access": "synthetic"},
                                )],
                            )
                            for layers in refused:
                                self.assertFalse(self.evaluate(archive_facts(layers))["passed"])

    def test_pruned_runtime_cannot_exempt_sibling_finding_or_change_disposition(self):
        cve = "CVE-2026-54370"
        entry = self.pruned_runtime_entry(cve, gate.PRUNED_RUNTIME[cve])
        finding, proofs = entry["finding"], entry["local_evidence"]
        for changed in ({"vulnerability_id": "CVE-2026-54369"}, {"scope": "compiled"},
                        {"distro": {"name": "debian", "version": "13.7"}}):
            with self.subTest(changed=changed), self.assertRaisesRegex(
                gate.ScanPolicyError, "pruned_runtime_scope",
            ):
                gate.pruned_runtime_holds(entry, {**finding, **changed}, facts=None, proofs=proofs)
        with self.assertRaisesRegex(gate.ScanPolicyError, "pruned_runtime_evidence"):
            gate.pruned_runtime_holds(
                {**entry, "disposition": "fixed_by_backport"}, finding, facts=None, proofs=proofs,
            )

    def test_acl_descriptor_findings_require_the_new_provider_and_specific_dispositions(self):
        from deploy import acl_path_backport, acl_runtime_inventory

        library = {"version": acl_path_backport.VERSION, "elf_sha256": acl_path_backport.ELF_SHA256}
        report = {"library": library}
        target = acl_runtime_inventory.LIBRARY
        alias = str(PurePosixPath(target).with_name(acl_runtime_inventory.SONAME))
        entries = {
            target: {"path": target, "type": "elf", "class": 64, "machine": 62,
                     "sha256": library["elf_sha256"]},
            alias: {"path": alias, "type": "symlink", "target": PurePosixPath(target).name},
        }
        status = (f"Package: libacl1\nSource: acl\nVersion: {library['version']}\n"
                  "Status: install ok installed\nArchitecture: amd64\n").encode()
        captured = {gate.DPKG_STATUS: status}
        facts = gate.ArchiveFacts(set(entries), {}, entries=entries, captured=captured)
        for cve, disposition in gate.ACL_DESCRIPTOR_DISPOSITIONS.items():
            with self.subTest(cve=cve):
                self.policy["findings"].clear()
                rule = {**gate.PRUNED_RUNTIME["CVE-2026-54370"], "version": library["version"],
                        "disposition": disposition, "proofs": gate.ACL_DESCRIPTOR_PROOFS}
                entry = self.pruned_runtime_entry(cve, rule)
                entry["conditions"] = [gate.ACL_DESCRIPTOR_CONDITION]
                finding, proofs = entry["finding"], entry["local_evidence"]
                self.assertTrue(gate.pruned_runtime_holds(
                    entry, finding, facts=facts, proofs=proofs, acl_report=report,
                ))
                with self.assertRaisesRegex(gate.ScanPolicyError, "acl_descriptor_image_binding"):
                    gate.pruned_runtime_holds(entry, finding, facts=facts, proofs=proofs)
                with self.assertRaisesRegex(gate.ScanPolicyError, "pruned_runtime_evidence"):
                    gate.pruned_runtime_holds(
                        entry, finding, facts=facts, proofs=proofs[:-1], acl_report=report,
                    )
                forbidden = gate.ArchiveFacts(
                    set(entries) | {"/usr/bin/getfacl"}, {}, entries=entries, captured=captured,
                )
                self.assertFalse(gate.pruned_runtime_holds(
                    entry, finding, facts=forbidden, proofs=proofs, acl_report=report,
                ))

    def trixie_exception(self, scope, cve="CVE-2026-124709", *, source="openssl", release=False):
        entry = self.add_exception()
        self.os["matches"] = []
        report = self.os if scope == "os" else self.compiled
        distro = "13.8" if scope == "os" else "13"
        report["distro"]["version"] = distro
        if source == "util-linux":
            material = util_linux_trixie_materials
            versions = material.PACKAGE_VERSIONS
        elif source == "glibc":
            material = glibc_trixie_materials
            versions = dict.fromkeys(material.RUNTIME_PACKAGES, material.VERSION)
        else:
            material = (
                openssl_trixie_materials.RELEASE if release else openssl_trixie_materials.CURRENT
            )
            versions = dict.fromkeys(material.RUNTIME_PACKAGES, material.VERSION)
        for name, version in versions.items():
            row = self.match(cve, name=name, version=version, source=source)
            upstream = source
            if scope == "os" and version != material.VERSION:
                upstream += "@" + material.VERSION
            suffix = (f"&upstream={quote(upstream, safe='')}"
                      if scope == "compiled" or name != source else "")
            row["artifact"]["purl"] = (
                f"pkg:deb/debian/{name}@{quote(version, safe='')}"
                f"?arch=amd64&distro=debian-{distro}{suffix}"
            )
            report["matches"].append(row)
        key, finding = next(iter(gate.high_groups(report, scope).items()))
        directory = f"deploy/{source}-trixie-backport"
        pins = gate.OPENSSL_DANE_PINS if source == "openssl" else gate.TRIXIE_BACKPORT_PINS[source]
        materials = [name for name, _ in pins.get("materials", ())]
        receipt_name = material.filename if source == "openssl" else "qualification.json"
        files = (receipt_name,) if release else (receipt_name, pins["recipe"][0], *materials)
        source_root = Path(__file__).resolve().parents[1]
        for basename in files:
            name = f"{directory}/{basename}"
            target = self.repo / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((source_root / name).read_bytes())
            entry["local_evidence"].append({"path": name, "sha256": gate.hash_file(target)})
        disposition = "code_not_present" if cve == "CVE-2026-78409" else "fixed_by_backport"
        entry.update(
            fingerprint=key, finding=finding, disposition=disposition,
            trixie_backport_receipt=entry["local_evidence"][1],
            conditions=[{"kind": "debian_trixie_backport", "sha256": material.SHA256}],
        )
        commits = gate.TRIXIE_BACKPORT_COMMITS[source]
        fix = (
            gate.OPENSSL_DANE_PROPOSAL if cve == gate.OPENSSL_DANE_ADVISORY
            else commits.get(cve, next(iter(commits.values())))
        )
        entry["vendor_evidence"].append(gate.OPENSSL_RELEASE_NOTES if release else fix)
        return entry

    def trixie_fixture(self, *, util_linux=False, openssl_receipt=openssl_trixie_materials.SHA256):
        receipt = openssl_receipt
        archive_digest = "a" * 64
        self.sbom["metadata"]["properties"].extend([
            {"name": "pamolive:sbom:debian-archive-sha256", "value": archive_digest},
            {"name": "pamolive:sbom:openssl-receipt-sha256", "value": receipt},
        ])
        report = {
            "image_config_id": self.config_id, "archive_sha256": archive_digest,
            "openssl_receipt_sha256": receipt,
        }
        if util_linux:
            report["util_linux_receipt_sha256"] = util_linux_trixie_materials.SHA256
            self.sbom["metadata"]["properties"].append({
                "name": "pamolive:sbom:util-linux-receipt-sha256",
                "value": report["util_linux_receipt_sha256"],
            })
        component = {
            "bom-ref": "synthetic-native-ref", "name": "synthetic ssl", "purl": "pkg:deb/ssl@1",
        }
        dependency = {"ref": component["bom-ref"]}
        self.sbom["components"].append(component)
        self.sbom["dependencies"] = [dependency]
        checker = patch.object(debian_refresh_inventory, "inspect_bundle", return_value=report)
        builder = patch.object(
            native_sbom, "debian_components",
            return_value=([copy.deepcopy(component)], [copy.deepcopy(dependency)], []),
        )
        self.addCleanup(checker.stop)
        self.addCleanup(builder.stop)
        builder.start()
        bundle = {"archive": self.repo / qualified_image.ARCHIVE, "revision": "a" * 40}
        return bundle, checker.start()

    def test_trixie_backport_binds_to_archive_and_individual_scanner_scope(self):
        entry = self.trixie_exception("compiled")
        bundle, inspector = self.trixie_fixture()
        self.assertTrue(self.evaluate(**bundle)["passed"])
        inspector.assert_called_once_with(self.repo, bundle["revision"],
                                          kerberos_backport=True, openssl_backport=True)
        self.assertEqual(self.evaluate(**bundle)["decisions"], [{
            "fingerprint": entry["fingerprint"], "disposition": "fixed_by_backport",
        }])

        self.os["matches"] = copy.deepcopy(self.compiled["matches"])
        result = self.evaluate(**bundle)
        self.assertFalse(result["passed"])
        self.assertEqual(len(result["blockers"]), 1)
        self.assertEqual(result["blockers"][0]["finding"]["scope"], "os")

    def test_trixie_review_cannot_override_a_distributed_fix(self):
        self.trixie_exception("os")
        bundle, _ = self.trixie_fixture()
        self.os["matches"][0]["vulnerability"]["fix"]["versions"] = ["3.5.10"]
        result = self.evaluate(**bundle)
        self.assertFalse(result["passed"])
        self.assertEqual([row["code"] for row in result["blockers"]], ["high_fix_available"])

    def test_existing_trixie_decisions_check_the_installed_glibc_profile(self):
        from deploy import glibc_trixie_materials

        self.trixie_exception("compiled")
        bundle, inspector = self.trixie_fixture(util_linux=True)
        inspector.return_value["glibc_receipt_sha256"] = glibc_trixie_materials.SHA256
        properties = self.sbom["metadata"]["properties"]
        properties.append({
            "name": "pamolive:sbom:glibc-receipt-sha256",
            "value": glibc_trixie_materials.SHA256,
        })
        self.assertTrue(self.evaluate(**bundle)["passed"])
        inspector.assert_called_once_with(
            self.repo, bundle["revision"], kerberos_backport=True, openssl_backport=True,
            util_linux_backport=True, glibc_backport=True,
        )

    def test_trixie_exception_refuses_missing_or_mismatched_image_proof(self):
        self.trixie_exception("os")
        bundle, inspector = self.trixie_fixture()
        self.assertTrue(self.evaluate(**bundle)["passed"])
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_bundle"):
            self.evaluate()
        inspector.return_value["image_config_id"] = "sha256:" + "b" * 64
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_config"):
            self.evaluate(**bundle)

    def test_trixie_exception_refuses_unpatched_cve_and_static_python_distribution(self):
        entry = self.trixie_exception("compiled", "CVE-2026-35190")
        bundle, _ = self.trixie_fixture()
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_fix"):
            self.evaluate(**bundle)
        entry["finding"]["vulnerability_id"] = "CVE-2026-124709"
        entry["vendor_evidence"].append(gate.TRIXIE_BACKPORT_COMMITS["openssl"]["CVE-2026-124709"])
        entry["finding"]["packages"][0].update(
            name="cryptography", type="python", purl="pkg:pypi/cryptography@50.0.2",
        )
        proof = entry["local_evidence"]
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_scope"):
            gate.trixie_backport_holds(entry, entry["finding"], proofs=proof, report=None)
        entry["finding"]["data_source"] = "https://security-tracker.debian.org/tracker/CVE-2026-124709"
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_packages"):
            gate.trixie_backport_holds(entry, entry["finding"], proofs=proof, report=None)

    def test_dane_scope_requires_the_new_verified_openssl_receipt(self):
        self.trixie_exception("compiled", gate.OPENSSL_DANE_ADVISORY)
        bundle, inspector = self.trixie_fixture()
        self.assertTrue(self.evaluate(**bundle)["passed"])
        old = openssl_trixie_materials.HISTORICAL.SHA256
        inspector.return_value["openssl_receipt_sha256"] = old
        for prop in self.sbom["metadata"]["properties"]:
            if prop["name"] == "pamolive:sbom:openssl-receipt-sha256":
                prop["value"] = old
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_image"):
            self.evaluate(**bundle)

    def test_openssl_release_requires_the_exact_receipt_and_listed_advisory(self):
        entry = self.trixie_exception("compiled", "CVE-2026-107494", release=True)
        receipt = openssl_trixie_materials.RELEASE.SHA256
        bundle, inspector = self.trixie_fixture(openssl_receipt=receipt)
        self.assertTrue(self.evaluate(**bundle)["passed"])

        finding = {**entry["finding"], "vulnerability_id": "CVE-2026-35190"}
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_fix"):
            gate.trixie_backport_holds(
                entry, finding, proofs=entry["local_evidence"], report=inspector.return_value,
            )

        old = openssl_trixie_materials.CURRENT.SHA256
        inspector.return_value["openssl_receipt_sha256"] = old
        for prop in self.sbom["metadata"]["properties"]:
            if prop["name"] == "pamolive:sbom:openssl-receipt-sha256":
                prop["value"] = old
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_image"):
            self.evaluate(**bundle)

    def test_glibc_scope_requires_both_packages_and_image_receipt(self):
        entry = self.trixie_exception("os", "CVE-2026-84243", source="glibc")
        bundle, inspector = self.trixie_fixture(util_linux=True)
        current = glibc_trixie_materials.SHA256
        inspector.return_value["glibc_receipt_sha256"] = current
        self.sbom["metadata"]["properties"].append({
            "name": "pamolive:sbom:glibc-receipt-sha256", "value": current,
        })
        self.assertTrue(self.evaluate(**bundle)["passed"])
        finding = {**entry["finding"], "packages": entry["finding"]["packages"][1:]}
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_packages"):
            gate.trixie_backport_holds(
                entry, finding, proofs=entry["local_evidence"], report=inspector.return_value,
            )

    def test_trixie_exception_refuses_modified_or_duplicate_sbom_component(self):
        self.trixie_exception("compiled")
        bundle, _ = self.trixie_fixture()
        subject = self.sbom["components"][-1]
        self.sbom["components"].append({**subject, "bom-ref": "wrong-native-ref"})
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_sbom_components"):
            self.evaluate(**bundle)
        self.sbom["components"].pop()
        subject["name"] = "changed"
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_sbom_components"):
            self.evaluate(**bundle)

    def test_util_linux_absent_code_requires_v4_and_correct_disposition(self):
        entry = self.trixie_exception("os", "CVE-2026-78409", source="util-linux")
        bundle, inspector = self.trixie_fixture(util_linux=True)
        self.assertTrue(self.evaluate(**bundle)["passed"])
        inspector.assert_called_once_with(
            self.repo, bundle["revision"], kerberos_backport=True, openssl_backport=True,
            util_linux_backport=True,
        )
        receipt = inspector.return_value.pop("util_linux_receipt_sha256")
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_image"):
            self.evaluate(**bundle)
        inspector.return_value["util_linux_receipt_sha256"] = receipt
        entry["disposition"] = "fixed_by_backport"
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_disposition"):
            self.evaluate(**bundle)
        entry["disposition"] = "code_not_present"
        entry["local_evidence"] = [
            row for row in entry["local_evidence"] if not row["path"].endswith("postimage.sha256")
        ]
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_receipt"):
            self.evaluate(**bundle)

    def test_util_linux_epoch_packages_require_the_exact_os_upstream_version(self):
        entry = self.trixie_exception("os", "CVE-2026-78408", source="util-linux")
        bundle, _ = self.trixie_fixture(util_linux=True)
        self.assertTrue(self.evaluate(**bundle)["passed"])
        artifact = next(row["artifact"] for row in self.os["matches"]
                        if row["artifact"]["name"] == "login")
        artifact["purl"] = artifact["purl"].split("%40", 1)[0]
        entry["fingerprint"], entry["finding"] = next(iter(gate.high_groups(self.os, "os").items()))
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_backport_package_identity"):
            self.evaluate(**bundle)

    def test_util_linux_compiled_receipt_must_match_the_archive(self):
        self.trixie_exception("compiled", "CVE-2026-76642", source="util-linux")
        bundle, _ = self.trixie_fixture(util_linux=True)
        self.assertTrue(self.evaluate(**bundle)["passed"])
        self.sbom["metadata"]["properties"].pop()
        with self.assertRaisesRegex(gate.ScanPolicyError, "trixie_util_linux_sbom_binding"):
            self.evaluate(**bundle)

    def test_complete_empty_reports_with_positive_control_pass(self):
        result = self.evaluate()
        self.assertTrue(result["passed"])
        self.assertTrue(result["all_findings_clear"])

    def test_medium_findings_remain_visible_even_when_policy_passes(self):
        self.os["matches"] = [self.match(severity="Medium", state="fixed")]
        result = self.evaluate()
        self.assertTrue(result["passed"])
        self.assertFalse(result["all_findings_clear"])
        self.assertEqual(result["summary"]["os"]["matches"], 1)

    def test_critical_and_high_available_fix_are_unconditionally_blocking(self):
        for severity, state in (("Critical", "not-fixed"), ("High", "fixed")):
            self.os["matches"] = [self.match(severity=severity, state=state)]
            with self.subTest(severity=severity):
                self.assertFalse(self.evaluate()["passed"])
        entry = self.add_exception()
        self.os["matches"][0]["vulnerability"]["fix"]["versions"] = ["2.0"]
        self.assertFalse(self.evaluate()["passed"])
        self.assertEqual(entry["disposition"], "not_reachable")

    def test_every_new_high_and_untriaged_known_high_blocks(self):
        self.os["matches"] = [self.match()]
        result = self.evaluate()
        self.assertEqual(result["high_finding_groups"], 1)
        self.assertEqual(result["blockers"][0]["code"], "untriaged_high")
        key, finding = next(iter(gate.high_groups(self.os, "os").items()))
        self.policy["findings"] = [{"fingerprint": key, "finding": finding,
                                    "disposition": "untriaged"}]
        self.assertFalse(self.evaluate()["passed"])

    def test_narrow_review_and_true_archive_condition_can_pass_without_claiming_clear(self):
        self.add_exception()
        result = self.evaluate()
        self.assertTrue(result["passed"])
        self.assertFalse(result["all_findings_clear"])
        self.assertFalse(self.evaluate(({"/usr/lib/synthetic-absent.so.1"}, {}))["passed"])

    def test_changed_distro_binary_source_version_or_status_invalidates_fingerprint(self):
        self.add_exception()
        original = copy.deepcopy(self.os)
        mutations = [lambda: self.os["distro"].update(version="13.8"),
                     lambda: self.os["matches"][0]["artifact"].update(version="1.1"),
                     lambda: self.os["matches"][0]["artifact"]["upstreams"][0].update(name="other"),
                     lambda: self.os["matches"][0]["vulnerability"]["fix"].update(state="wont-fix")]
        for change in mutations:
            self.os = copy.deepcopy(original)
            change()
            self.assertFalse(self.evaluate()["passed"])

    def test_same_cve_cannot_reuse_os_exception_for_compiled_package(self):
        self.add_exception()
        self.compiled["matches"] = copy.deepcopy(self.os["matches"])
        self.assertFalse(self.evaluate()["passed"])

    def test_expired_same_author_or_missing_evidence_rejected(self):
        entry = self.add_exception()
        original = copy.deepcopy(entry)
        for key, value in (("expires", (self.now - timedelta(seconds=1)).isoformat()),
                           ("reviewers", ["synthetic-analyst", "other"]),
                           ("vendor_evidence", []), ("local_evidence", []), ("conditions", [])):
            self.policy["findings"] = [{**original, key: value}]
            with self.subTest(key=key), self.assertRaises(gate.ScanPolicyError):
                self.evaluate()

    def test_changed_evidence_or_no_longer_absent_component_blocks(self):
        self.add_exception()
        (self.repo / "docs/synthetic-proof.md").write_bytes(b"changed")
        with self.assertRaisesRegex(gate.ScanPolicyError, "proof_changed"):
            self.evaluate()

    def test_all_filter_suppression_and_disabled_validation_paths_are_rejected(self):
        original = copy.deepcopy(self.os)
        for key, value in (("ignore", [{"package": "*"}]), ("exclude", ["**"]),
                           ("vex-documents", ["fake"]), ("only-fixed", True),
                           ("match-upstream-kernel-headers", False),
                           ("include-matcher-suppressions", False)):
            self.os = copy.deepcopy(original)
            self.os["descriptor"]["configuration"][key] = value
            with self.subTest(key=key), self.assertRaises(gate.ScanPolicyError):
                self.evaluate()

    def test_suppressed_results_do_not_silently_pass(self):
        self.os["ignoredMatches"] = [self.match()]
        self.assertFalse(self.evaluate()["passed"])

    def test_grype_empty_ignored_omitempty_is_supported_but_null_is_refused(self):
        for report in (self.os, self.compiled, self.positive):
            report.pop("ignoredMatches")
        self.assertTrue(self.evaluate()["passed"])
        self.os["ignoredMatches"] = None
        with self.assertRaisesRegex(gate.ScanPolicyError, "ignored_matches_missing"):
            self.evaluate()

    def test_missing_positive_cve_or_disabled_cpe_matching_rejected(self):
        self.positive["matches"].pop()
        with self.assertRaisesRegex(gate.ScanPolicyError, "positive_control_not_detected"):
            self.evaluate()
        self.positive["descriptor"]["configuration"]["match"]["stock"]["using-cpes"] = False
        with self.assertRaisesRegex(gate.ScanPolicyError, "cpe_matching_disabled"):
            self.evaluate()

    def test_stale_invalid_mixed_or_future_database_and_scans_fail(self):
        original = copy.deepcopy(self.os)
        changes = [lambda: self.os["descriptor"]["db"]["status"].update(valid=False),
                   lambda: self.os["descriptor"]["db"]["status"].update(
                       built=(self.now - timedelta(days=3)).isoformat()),
                   lambda: self.os["descriptor"].update(
                       timestamp=(self.now + timedelta(hours=1)).isoformat()),
                   lambda: self.os["descriptor"]["db"]["status"].update(
                       built=(self.now - timedelta(hours=2)).isoformat())]
        for change in changes:
            self.os = copy.deepcopy(original)
            change()
            with self.assertRaises(gate.ScanPolicyError):
                self.evaluate()

    def test_wrong_config_bytes_kind_platform_or_missing_native_inventory_fails(self):
        self.os["source"]["target"]["config"] = base64.b64encode(b"other").decode()
        with self.assertRaisesRegex(gate.ScanPolicyError, "os_configuration_bytes"):
            self.evaluate()
        self.os["source"]["target"]["config"] = base64.b64encode(self.config).decode()
        self.sbom["metadata"]["properties"][0]["value"] = "oci_manifest"
        with self.assertRaisesRegex(gate.ScanPolicyError, "sbom_image_identity"):
            self.evaluate()

    def test_error_unknown_severity_and_policy_tampering_fail_closed(self):
        self.os["error"] = "synthetic failure"
        with self.assertRaisesRegex(gate.ScanPolicyError, "scanner_error"):
            self.evaluate()
        self.os.pop("error")
        self.os["matches"] = [self.match(severity="invented")]
        with self.assertRaisesRegex(gate.ScanPolicyError, "unknown_severity"):
            self.evaluate()
        self.add_exception()["finding"]["source_package"] = "tampered"
        with self.assertRaisesRegex(gate.ScanPolicyError, "policy_fingerprint"):
            self.evaluate()

    def test_duplicate_json_oversize_and_existing_output_are_refused(self):
        path = self.repo / "duplicate.json"
        path.write_bytes(b'{"matches":[],"matches":[]}')
        with self.assertRaisesRegex(gate.ScanPolicyError, "duplicate_json_key"):
            gate.read_json(path)
        path.write_bytes(b" " * 20)
        with self.assertRaisesRegex(gate.ScanPolicyError, "json_byte_budget"):
            gate.read_json(path, 10)
        args = []
        for name in ("bundle", "revision", "os-report", "compiled-sbom", "compiled-report",
                     "positive-report", "scanner-archive", "policy"):
            args.extend(["--" + name, "missing"])
        with patch.object(gate, "read_json") as reader:
            self.assertEqual(gate.main([*args, "--output", str(path)]), 1)
        reader.assert_not_called()
        self.assertEqual(path.read_bytes(), b" " * 20)

    def test_archive_conditions_inspect_layers_without_extracting_or_following_symlinks(self):
        binary = b"\x7fELF\x02\x01" + b"synthetic" * 10
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as inner:
            for name in ("./", "usr/lib/"):
                directory = tarfile.TarInfo(name)
                directory.type = tarfile.DIRTYPE
                inner.addfile(directory)
            member = tarfile.TarInfo("usr/lib/synthetic.so")
            member.size = len(binary)
            inner.addfile(member, io.BytesIO(binary))
        archive = self.repo / "synthetic.tar"
        with tarfile.open(archive, "w") as outer:
            for name, data in (("manifest.json", b'[{"Layers":["layer.tar"]}]'),
                               ("layer.tar", layer.getvalue())):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                outer.addfile(member, io.BytesIO(data))
        condition = {"kind": "elf", "path": "/usr/lib/synthetic.so", "class": 64,
                     "sha256": hashlib.sha256(binary).hexdigest()}
        facts = gate.archive_facts(archive, [condition])
        self.assertTrue(gate.conditions_hold([condition], facts))
        condition["class"] = 32
        self.assertFalse(gate.conditions_hold([condition], facts))
        self.assertFalse(gate.conditions_hold([
            {"kind": "absent_path_suffix", "suffix": "/lib/synthetic.so"}], facts))

    def test_archive_layer_manifest_duplicates_paths_and_layer_links_are_refused(self):
        archive = self.repo / "unsafe-outer.tar"
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w"):
            pass
        cases = [
            (b'[{"Layers":["layer.tar"],"Layers":["layer.tar"]}]', "regular"),
            (b'[{"Layers":["layer.tar","layer.tar"]}]', "regular"),
            (b'[{"Layers":["../layer.tar"]}]', "regular"),
            (b'[{"Layers":["layer.tar"]}]', "duplicate"),
            (b'[{"Layers":["layer.tar"]}]', "hardlink"),
            (b'[{"Layers":["layer.tar"]}]', "symlink"),
        ]
        for raw, kind in cases:
            with self.subTest(kind=kind, manifest=raw):
                with tarfile.open(archive, mode="w") as outer:
                    item = tarfile.TarInfo("manifest.json")
                    item.size = len(raw)
                    outer.addfile(item, io.BytesIO(raw))
                    for _ in range(2 if kind == "duplicate" else 1):
                        item = tarfile.TarInfo("layer.tar")
                        if kind in ("hardlink", "symlink"):
                            item.type = tarfile.LNKTYPE if kind == "hardlink" else tarfile.SYMTYPE
                            item.linkname = "manifest.json"
                            outer.addfile(item)
                        else:
                            item.size = len(layer.getvalue())
                            outer.addfile(item, io.BytesIO(layer.getvalue()))
                with self.assertRaises(gate.ScanPolicyError):
                    gate.archive_facts(archive, [])

    def test_outer_member_count_and_extended_headers_are_bounded_before_payload_read(self):
        archive = self.repo / "metadata-budget.tar"
        with tarfile.open(archive, mode="w") as outer:
            for number in range(2049):
                outer.addfile(tarfile.TarInfo(f"empty-{number}"))
        with self.assertRaisesRegex(gate.ScanPolicyError, "archive_metadata_budget"):
            gate.archive_facts(archive, [])
        for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME):
            header = tarfile.TarInfo("extended-metadata")
            header.type, header.size = kind, 65537
            # No payload exists: rejection must precede any attempted payload read.
            archive.write_bytes(header.tobuf(format=tarfile.USTAR_FORMAT))
            with self.subTest(kind=kind), self.assertRaisesRegex(
                    gate.ScanPolicyError, "archive_extended_metadata_budget"):
                gate.archive_facts(archive, [])
        with tarfile.open(archive, mode="w", format=tarfile.PAX_FORMAT) as outer:
            item = tarfile.TarInfo("sparse-file")
            raw = b"1000000000\n"
            item.size = len(raw)
            item.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0",
                                "GNU.sparse.name": "sparse-file", "GNU.sparse.realsize": "1"}
            outer.addfile(item, io.BytesIO(raw))
        with self.assertRaisesRegex(gate.ScanPolicyError, "archive_sparse_unsupported"):
            gate.archive_facts(archive, [])

    def test_configuration_diff_ids_bind_every_raw_or_gzip_layer_in_order(self):
        archive = self.repo / "layer-binding.tar"
        raw_layers = []
        for number in range(2):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as inner:
                item = tarfile.TarInfo(f"tmp/synthetic-{number}.txt")
                raw = f"synthetic layer {number}".encode()
                item.size = len(raw)
                inner.addfile(item, io.BytesIO(raw))
            raw_layers.append(buffer.getvalue())
        diff_ids = ["sha256:" + hashlib.sha256(raw).hexdigest() for raw in raw_layers]

        def write(*, declared=None, layers=None, rootfs_type="layers", omit_rootfs=False):
            config = {"architecture": "amd64", "os": "linux"}
            if not omit_rootfs:
                config["rootfs"] = {"type": rootfs_type,
                                    "diff_ids": diff_ids if declared is None else declared}
            files = [("manifest.json", b'[{"Config":"config.json",'
                      b'"Layers":["layer0.tar","layer1.tar"]}]'),
                     ("config.json", gate.canonical(config).encode()),
                     *[(f"layer{n}.tar", raw) for n, raw in enumerate(
                         raw_layers if layers is None else layers)]]
            with tarfile.open(archive, mode="w") as outer:
                for name, raw in files:
                    item = tarfile.TarInfo(name)
                    item.size = len(raw)
                    outer.addfile(item, io.BytesIO(raw))

        for layers in (raw_layers, [gzip.compress(raw, mtime=0) for raw in raw_layers]):
            write(layers=layers)
            facts = gate.archive_facts(archive, [])
            self.assertEqual(facts.layer_digests, diff_ids)
        cases = [{"declared": list(reversed(diff_ids))}, {"declared": diff_ids[:1]},
                 {"declared": [diff_ids[0], diff_ids[0]]},
                 {"declared": [diff_ids[0], "sha256:" + "0" * 64]},
                 {"rootfs_type": "unknown"}, {"omit_rootfs": True},
                 {"layers": list(reversed(raw_layers))},
                 {"layers": [raw_layers[0], raw_layers[1] + b"changed trailing padding"]},
                 {"layers": [raw_layers[0], gzip.compress(raw_layers[1])[:-8]]}]
        for changes in cases:
            write(**changes)
            with self.subTest(changes=list(changes)), self.assertRaises(
                    (gate.ScanPolicyError, EOFError, tarfile.TarError, OSError)):
                gate.archive_facts(archive, [])
        budget = [4 * 1024**3 - 1]
        with self.assertRaisesRegex(gate.ScanPolicyError, "layer_stream_budget"):
            gate.LayerReader(io.BytesIO(b"synthetic"), budget).read(8)

    def test_shared_openssl_requires_reviewed_exact_runtime_files(self):
        version = "3.5.10-1~deb13u0+pamolive1"
        wheel = "1" * 64
        lock = f"cryptography==50.0.2 --hash=sha256:{wheel}\n".encode("ascii")
        files = {embedded_openssl.EXTENSION: b"operator fixture OpenSSL 3.5.10\0",
                 shared_openssl.ELF_PATHS[0]: b"synthetic libcrypto",
                 shared_openssl.ELF_PATHS[1]: b"synthetic libssl"}
        libs = {path: hashlib.sha256(files[path]).hexdigest() for path in shared_openssl.ELF_PATHS}
        receipt = {
            "schema": shared_openssl.QUALIFICATION_SCHEMA, "wheel_sha256": wheel,
            "runtime_lock_sha256": hashlib.sha256(lock).hexdigest(),
            "openssl_receipt_sha256": "2" * 64,
            "extension_sha256": hashlib.sha256(files[embedded_openssl.EXTENSION]).hexdigest(),
        }
        raw = gate.canonical(receipt).encode()
        files.update({shared_openssl.INSTALLED_QUALIFICATION: raw,
                      shared_openssl.RUNTIME_LOCK: lock})
        attributes = {path: {"uid": 0, "gid": 0, "mode": 0o444, "has_capability": False}
                      for path in files}
        for path in (embedded_openssl.EXTENSION, *shared_openssl.ELF_PATHS):
            attributes[path]["mode"] = 0o644
        facts = SimpleNamespace(captured=files, attributes=attributes)
        with self.assertRaisesRegex(gate.ScanPolicyError, "unreviewed_shared_openssl"):
            shared_openssl.inspect_facts(facts, self.repo, require=gate.require)
        profile = self.repo / shared_openssl.QUALIFICATION
        profile.parent.mkdir(parents=True)
        profile.write_bytes(raw)
        material = SimpleNamespace(
            VERSION=version, load_reviewed=lambda: {"installed_elf_sha256": libs},
        )
        linkage = {"needed": list(shared_openssl.LIBRARIES), "rpath": [], "runpath": []}
        with (patch.object(openssl_trixie_materials, "select", return_value=material),
              patch.object(shared_openssl.native_inventory, "elf_dynamic", return_value=linkage)):
            observed = shared_openssl.inspect_facts(facts, self.repo, require=gate.require)
            self.assertEqual(observed["libraries"], libs)
            for name in (shared_openssl.RUNTIME_LOCK, shared_openssl.INSTALLED_QUALIFICATION,
                         *shared_openssl.ELF_PATHS):
                changed = SimpleNamespace(
                    captured={**files, name: b"changed"}, attributes=attributes,
                )
                with self.subTest(name=name), self.assertRaises(gate.ScanPolicyError):
                    shared_openssl.inspect_facts(changed, self.repo, require=gate.require)
            linkage["runpath"] = ["/usr/local/lib"]
            with self.assertRaisesRegex(gate.ScanPolicyError, "shared_openssl_dynamic_linkage"):
                shared_openssl.inspect_facts(facts, self.repo, require=gate.require)

    def test_complete_cli_binds_synthetic_bundle_reports_fixture_and_tool_hash(self):
        revision = "a" * 40
        folder = self.repo / ".github/qualification"
        folder.mkdir(parents=True)
        bundle = self.repo / "bundle"
        bundle.mkdir()
        config = {"os": "linux", "architecture": "amd64", "config": {"Env": [], "Labels": {
            "org.opencontainers.image.source": gate.qualified_image.SOURCE,
            "org.opencontainers.image.revision": revision,
            "io.pamolive.source.license": "AGPL-3.0-or-later"}}}
        layer = io.BytesIO()
        binary = dynamic_elf()
        extension = binary + b"\0OpenSSL 4.0.3\0"
        extension_sha = hashlib.sha256(extension).hexdigest()
        self.enterContext(patch.object(embedded_openssl, "ELF_SHA256", extension_sha))
        manifest_path = (
            Path(__file__).resolve().parents[1] / "deploy/python-materials.linux-amd64.json"
        )
        input_manifest = manifest_path.read_bytes()
        (self.repo / "deploy").mkdir()
        (self.repo / "deploy" / manifest_path.name).write_bytes(input_manifest)
        with tarfile.open(fileobj=layer, mode="w") as layer_tar:
            member = tarfile.TarInfo("usr/bin/probe")
            member.size = len(binary)
            layer_tar.addfile(member, io.BytesIO(binary))
            alias = tarfile.TarInfo("usr/bin/probe-alias")
            alias.type = tarfile.SYMTYPE
            alias.linkname = "probe"
            layer_tar.addfile(alias)
            for name, data in ((embedded_openssl.MANIFEST, input_manifest),
                               (embedded_openssl.EXTENSION, extension)):
                member = tarfile.TarInfo(name.lstrip("/"))
                member.size = len(data)
                layer_tar.addfile(member, io.BytesIO(data))
        config["rootfs"] = {"type": "layers", "diff_ids": [
            "sha256:" + hashlib.sha256(layer.getvalue()).hexdigest()]}
        self.config = gate.canonical(config).encode()
        self.config_id = "sha256:" + hashlib.sha256(self.config).hexdigest()
        self.os["source"]["target"].update(imageID=self.config_id,
                                           config=base64.b64encode(self.config).decode())
        archive = bundle / gate.qualified_image.ARCHIVE
        config_name = self.config_id[7:] + ".json"
        manifest = [{"Config": config_name, "RepoTags": [gate.qualified_image.TAG],
                     "Layers": ["layer.tar"]}]
        with tarfile.open(archive, "w") as output:
            for name, data in (("manifest.json", json.dumps(manifest).encode()),
                               (config_name, self.config), ("layer.tar", layer.getvalue())):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                output.addfile(member, io.BytesIO(data))
        sbom_fixture = sbom_test.NativeSbomTests()
        sbom_fixture.setUp()
        sbom_fixture.app["components"].append(
            {"type": "library", "name": "cryptography", "version": "50.0.2", "bom-ref": "wheel"},
        )
        self.sbom = native_sbom.merge(
            sbom_fixture.app, sbom_fixture.manifest, sbom_fixture.report,
            image_digest=self.config_id, image_digest_kind="image_config",
            input_hashes={**sbom_fixture.hashes, "python-native": "b" * 64},
            python_native_report={
                "schema": embedded_openssl.RECEIPT_SCHEMA,
                "image_config_id": self.config_id, "archive_sha256": gate.hash_file(archive),
                "product_image_measured": True, "embedded_openssl": embedded_openssl.identity(),
            },
        )
        def write(path, value):
            path.write_bytes((gate.canonical(value) + "\n").encode())
            return gate.hash_file(path)
        write(bundle / gate.qualified_image.METADATA, {
            "schema": gate.qualified_image.FORMAT, "source": gate.qualified_image.SOURCE,
            "revision": revision, "platform": "linux/amd64", "image_id": self.config_id,
            "archive_sha256": gate.hash_file(archive)})
        fixture = Path(__file__).resolve().parents[1] / (
            ".github/qualification/native-positive-control.cdx.json")
        control = folder / fixture.name
        control.write_bytes(fixture.read_bytes())
        scanner = self.repo / "synthetic-scanner.tar.gz"
        scanner.write_bytes(b"Synthetic checksum-only scanner artifact; never executed.")
        scanner_sha = gate.hash_file(scanner)
        pin = folder / "tool.json"
        pin_sha = write(pin, {"schema": "pamolive.grype-release-pin.v1",
                             "version": gate.TOOL_VERSION, "archive_sha256": scanner_sha})
        self.policy.update(scanner_pin={"file": pin.name, "sha256": pin_sha},
                           positive_control={"file": control.name,
                                             "sha256": gate.hash_file(control)})
        policy_path = folder / "policy.json"
        write(policy_path, self.policy)
        self.compiled["source"]["target"] = "/combined.cdx.json"
        self.positive["source"]["target"] = "/control.cdx.json"
        args = ["--bundle", str(bundle), "--revision", revision, "--scanner-archive", str(scanner),
                "--policy", str(policy_path), "--output", str(self.repo / "result.json")]
        for flag, value in (("os-report", self.os), ("compiled-report", self.compiled),
                            ("positive-report", self.positive), ("compiled-sbom", self.sbom)):
            path = self.repo / (flag + ".json")
            write(path, value)
            args.extend(["--" + flag, str(path)])
        with patch.object(gate, "TOOL_SHA256", scanner_sha):
            self.assertEqual(gate.main(args), 0)
        result = gate.read_json(self.repo / "result.json")
        self.assertTrue(result["passed"])
        self.assertEqual(result["config_id"], self.config_id)
        self.assertEqual(result["input_sha256"]["archive"], gate.hash_file(archive))

        self.os["matches"] = [self.match("CVE-2026-999999", state="wont-fix")]
        write(self.repo / "os-report.json", self.os)
        blocked = list(args)
        rejected = self.repo / "blocked.json"
        inventory_path = self.repo / "inventory.json"
        blocked[blocked.index("--output") + 1] = str(rejected)
        blocked.extend(["--elf-inventory-output", str(inventory_path)])
        with patch.object(gate, "TOOL_SHA256", scanner_sha):
            self.assertEqual(gate.main(blocked), 2)
        inventory = gate.read_json(inventory_path)
        failed_policy = gate.read_json(rejected)
        self.assertFalse(failed_policy["passed"])
        self.assertEqual(inventory["revision"], revision)
        self.assertEqual(inventory["config_id"], self.config_id)
        self.assertEqual(inventory["archive_sha256"], gate.hash_file(archive))
        self.assertEqual(inventory["layer_diff_ids"], config["rootfs"]["diff_ids"])
        self.assertEqual(inventory["policy_result_sha256"], gate.hash_file(rejected))
        self.assertEqual(inventory["elf_set"], failed_policy["elf_set"])
        self.assertEqual(
            inventory["entries"],
            [
                {"path": "/usr/bin/probe", "type": "elf", "class": 64, "machine": 62,
                 "sha256": hashlib.sha256(binary).hexdigest()},
                {"path": "/usr/bin/probe-alias", "type": "symlink", "target": "probe"},
                {"path": embedded_openssl.EXTENSION, "type": "elf", "class": 64, "machine": 62,
                 "sha256": extension_sha},
            ],
        )
        self.assertFalse(inventory["build_verified"])
        self.assertFalse(inventory["cryptographic_build_attestation_verified"])
        self.assertFalse(inventory["cxx_template_instantiation_verified"])
        same_inventory = inventory_path.read_bytes()
        extended = list(blocked)
        extended_path = self.repo / "extended-inventory.json"
        extended_policy = self.repo / "extended-policy.json"
        extended[extended.index("--output") + 1] = str(extended_policy)
        extended[extended.index("--elf-inventory-output") + 1] = str(extended_path)
        extended.append("--observe-elf-linkage")
        with patch.object(gate, "TOOL_SHA256", scanner_sha):
            self.assertEqual(gate.main(extended), 2)
        self.assertEqual(extended_policy.read_bytes(), rejected.read_bytes())
        self.assertEqual(gate.read_json(extended_path), {
            **inventory, "schema": "pamolive.image-elf-inventory.v2",
            "elf_linkage": {
                hashlib.sha256(binary).hexdigest(): {"status": "observed", "needed": ["libc.so.6"]},
                extension_sha: {"status": "observed", "needed": ["libc.so.6"]},
            },
        })
        too_small = self.repo / "limited-inventory.json"
        extended[extended.index("--output") + 1] = str(self.repo / "limited-policy.json")
        extended[extended.index("--elf-inventory-output") + 1] = str(too_small)
        with (patch.object(gate, "TOOL_SHA256", scanner_sha),
              patch.object(gate, "ELF_INVENTORY_BUDGET", len(same_inventory) + 90)):
            self.assertEqual(gate.main(extended), 2)
        self.assertEqual(gate.read_json(too_small), {
            **inventory, "schema": "pamolive.image-elf-inventory.v2", "elf_linkage": {},
            "elf_linkage_status": "output_budget_exceeded",
        })
        collision = list(blocked)
        collision[collision.index("--output") + 1] = str(self.repo / "collision.json")
        with patch.object(gate, "TOOL_SHA256", scanner_sha):
            self.assertEqual(gate.main(collision), 1)
        self.assertEqual(inventory_path.read_bytes(), same_inventory)

        embedded = self.sbom["components"].pop()
        write(self.repo / "compiled-sbom.json", self.sbom)
        missing = list(args)
        missing[missing.index("--output") + 1] = str(self.repo / "missing-embedded.json")
        with patch.object(gate, "TOOL_SHA256", scanner_sha):
            self.assertEqual(gate.main(missing), 1)
        self.assertEqual(
            gate.read_json(self.repo / "missing-embedded.json")["error"],
            "embedded_openssl_sbom_component",
        )
        self.sbom["components"].append(embedded)
        write(self.repo / "compiled-sbom.json", self.sbom)

        scanner.write_bytes(b"tampered synthetic release")
        changed = list(blocked)
        changed[changed.index("--output") + 1] = str(self.repo / "rejected.json")
        absent_inventory = self.repo / "rejected-inventory.json"
        changed[changed.index("--elf-inventory-output") + 1] = str(absent_inventory)
        with patch.object(gate, "TOOL_SHA256", scanner_sha):
            self.assertEqual(gate.main(changed), 1)
        self.assertEqual(gate.read_json(self.repo / "rejected.json")["error"],
                         "scanner_archive_hash")
        self.assertFalse(absent_inventory.exists())

    def layered_facts(self, changes, capture_set=False, *, binary=None, observe_elf_linkage=False):
        if binary is None:
            binary = b"\x7fELF\x02\x01" + b"synthetic compiled bytes"
        target = "/usr/lib/private/probe.so"
        condition = {"kind": "elf", "path": target, "class": 64,
                     "sha256": hashlib.sha256(binary).hexdigest()}
        layers = []
        initial = [("usr/lib/private/", "directory"), (target.lstrip("/"), "elf")]
        if capture_set:
            initial.append(("usr/lib/anchor.so", "elf"))
        for entries in [initial, *changes]:
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as inner:
                for name, kind in entries:
                    item = tarfile.TarInfo(name)
                    data = binary if kind in ("elf", "elf_changed") else b""
                    if kind == "elf_changed":
                        data += b"changed code"
                    if kind == "directory":
                        item.type = tarfile.DIRTYPE
                    elif kind in ("symlink", "symlink_changed"):
                        item.type = tarfile.SYMTYPE
                        item.linkname = ("/synthetic-elsewhere" if kind == "symlink"
                                         else "/new-target")
                    elif kind == "hardlink":
                        item.type = tarfile.LNKTYPE
                        item.linkname = ("usr/lib/anchor.so" if capture_set
                                         else "synthetic-elsewhere")
                    elif kind == "hardlink_probe":
                        item.type = tarfile.LNKTYPE
                        item.linkname = "usr/lib/private/probe.so"
                    item.size = len(data)
                    inner.addfile(item, io.BytesIO(data) if data else None)
            layers.append(buffer.getvalue())
        archive = self.repo / "overlay-test.tar"
        names = [f"layer{n}.tar" for n in range(len(layers))]
        with tarfile.open(archive, mode="w") as outer:
            for name, data in [("manifest.json", json.dumps([{"Layers": names}]).encode()),
                               *zip(names, layers, strict=True)]:
                item = tarfile.TarInfo(name)
                item.size = len(data)
                outer.addfile(item, io.BytesIO(data))
        conditions = [condition, {"kind": "elf_set"}] if capture_set else [condition]
        return gate.archive_facts(
            archive, conditions, observe_elf_linkage=observe_elf_linkage,
        ), condition

    def test_directory_whiteout_and_opaque_layer_invalidate_all_selected_elf_descendants(self):
        for deletion in ("usr/lib/.wh.private", "usr/lib/private/.wh..wh..opq"):
            with self.subTest(deletion=deletion):
                facts, condition = self.layered_facts([[(deletion, "file")]])
                self.assertFalse(gate.conditions_hold([condition], facts))
                self.assertIn(condition["path"], facts[0])  # historical absence is conservative

    def test_ancestor_symlink_hardlink_or_file_replacement_cannot_preserve_elf_proof(self):
        for replacement in ("symlink", "hardlink", "file"):
            with self.subTest(replacement=replacement):
                facts, condition = self.layered_facts([[("usr/lib/private", replacement)]])
                self.assertFalse(gate.conditions_hold([condition], facts))

    def test_three_layers_do_not_follow_symlink_ancestor_even_if_child_bytes_reappear(self):
        facts, condition = self.layered_facts([
            [("usr/lib/private", "symlink")], [("usr/lib/private/probe.so", "elf")]])
        self.assertFalse(gate.conditions_hold([condition], facts))
        facts, condition = self.layered_facts([
            [("usr/lib/private", "symlink")],
            [("usr/lib/private/", "directory"), ("usr/lib/private/probe.so", "elf")]])
        self.assertTrue(gate.conditions_hold([condition], facts))

    def add_backport(self):
        fixture = krbtest.Krb5InventoryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        manifest = fixture.manifest()
        entry = self.add_exception()
        self.os["matches"] = [self.match("CVE-2026-119079", name="libkrb5-3",
            version=gate.krb5_inventory.VERSION, source="krb5")]
        key, finding = next(iter(gate.high_groups(self.os, "os").items()))
        entry.update(fingerprint=key, finding=finding, disposition="fixed_by_backport")
        path = self.repo / "docs/backport.json"
        path.write_bytes((gate.krb5_inventory.canonical(manifest) + "\n").encode())
        proof = {"path": "docs/backport.json", "sha256": gate.hash_file(path)}
        entry["local_evidence"].append(proof)
        entry["backport_inventory"] = proof
        entry["conditions"] = gate.krb5_inventory.archive_conditions(manifest)
        facts = (set(), {item["path"]: {"sha256": item["sha256"],
                         "class": item.get("class")} for item in entry["conditions"]})
        return entry, facts

    def test_backport_has_distinct_disposition_and_exact_archive_proofs(self):
        entry, facts = self.add_backport()
        result = self.evaluate(facts)
        self.assertTrue(result["passed"])
        self.assertFalse(result["all_findings_clear"])
        self.assertEqual(result["decisions"][0]["disposition"], "fixed_by_backport")
        entry["conditions"].pop()
        with self.assertRaisesRegex(gate.ScanPolicyError, "backport_archive_binding"):
            self.evaluate(facts)

    def test_backport_changed_elf_or_provenance_in_archive_cannot_pass(self):
        entry, facts = self.add_backport()
        for condition in entry["conditions"]:
            changed = copy.deepcopy(facts)
            changed[1][condition["path"]]["sha256"] = "0" * 64
            with self.subTest(path=condition["path"]):
                self.assertFalse(self.evaluate(changed)["passed"])

    def test_backport_cannot_cover_different_cve_source_or_package_version(self):
        entry, facts = self.add_backport()
        original = copy.deepcopy(entry["finding"])
        for key, value in (("vulnerability_id", "CVE-2026-107778"),
                           ("source_package", "gcc-14"), ("scope", "compiled")):
            finding = {**original, key: value}
            changed = {**entry, "finding": finding, "fingerprint": gate.fingerprint(finding)}
            with self.subTest(key=key), self.assertRaisesRegex(
                    gate.ScanPolicyError, "backport_finding_scope"):
                gate.reviewed_exception(changed, finding, facts=facts, repo=self.repo, now=self.now)

    def test_file_sha256_conditions_do_not_follow_overlay_symlinks(self):
        facts, elf = self.layered_facts([[("usr/lib/private", "symlink")]])
        condition = {"kind": "file_sha256", "path": elf["path"], "sha256": elf["sha256"]}
        self.assertFalse(gate.conditions_hold([condition], facts))

    def test_elf_set_changes_on_addition_removal_modification_whiteout_or_opaque(self):
        original, _ = self.layered_facts([], capture_set=True)
        condition = {"kind": "elf_set", **original.elf_set}
        self.assertTrue(gate.conditions_hold([condition], original))
        mutations = [[("usr/lib/new.so", "elf")], [("usr/lib/private/probe.so", "elf_changed")],
                     [("usr/lib/private/.wh.probe.so", "file")],
                     [("usr/lib/private/.wh..wh..opq", "file")]]
        for change in mutations:
            with self.subTest(change=change):
                facts, _ = self.layered_facts([change], capture_set=True)
                self.assertFalse(gate.conditions_hold([condition], facts))

    def test_elf_set_counts_all_symlink_hardlink_aliases_and_refuses_ancestor_writes(self):
        summaries = []
        for kind in ("symlink", "symlink_changed", "hardlink"):
            facts, _ = self.layered_facts([[("usr/lib/alias.so", kind)]], capture_set=True)
            self.assertEqual(facts.elf_set["alias_count"], 1)
            summaries.append(facts.elf_set["sha256"])
        self.assertEqual(len(set(summaries)), 3)
        for ancestor in ("symlink", "hardlink", "file"):
            with self.subTest(ancestor=ancestor), self.assertRaisesRegex(
                    gate.ScanPolicyError, "elf_set_ambiguous_ancestor"):
                self.layered_facts([[("usr/lib/private", ancestor)],
                                   [("usr/lib/private/hidden.so", "elf")]], capture_set=True)
        restored, _ = self.layered_facts([[("usr/lib/private", "symlink")],
            [("usr/lib/private", "directory"), ("usr/lib/private/probe.so", "elf")]],
            capture_set=True)
        initial, _ = self.layered_facts([], capture_set=True)
        self.assertEqual(restored.elf_set, initial.elf_set)

    def test_opaque_and_whiteout_hide_lower_layers_not_new_files_from_same_layer(self):
        for whiteout in ("usr/lib/private/.wh..wh..opq", "usr/lib/private/.wh.probe.so"):
            with self.subTest(whiteout=whiteout):
                before, _ = self.layered_facts([[(whiteout, "file"),
                    ("usr/lib/private/probe.so", "elf_changed")]], capture_set=True)
                after, _ = self.layered_facts([[('usr/lib/private/probe.so', "elf_changed"),
                                              (whiteout, "file")]], capture_set=True)
                self.assertEqual(before.elf_set, after.elf_set)
                self.assertEqual(before[1], after[1])

    def test_hardlink_content_remains_bound_after_original_path_is_whiteouted(self):
        # Both final names/alias targets are the same, but the surviving inode
        # contains different bytes. A target-string-only sentinel would miss it.
        baseline, _ = self.layered_facts([
            [("usr/lib/survivor.so", "hardlink_probe")],
            [("usr/lib/private/.wh.probe.so", "file")]], capture_set=True)
        changed, _ = self.layered_facts([
            [("usr/lib/private/probe.so", "elf_changed"),
             ("usr/lib/survivor.so", "hardlink_probe")],
            [("usr/lib/private/.wh.probe.so", "file")]], capture_set=True)
        self.assertEqual(baseline.elf_set["count"], changed.elf_set["count"])
        self.assertEqual(baseline.elf_set["alias_count"], changed.elf_set["alias_count"])
        self.assertNotEqual(baseline.elf_set["sha256"], changed.elf_set["sha256"])

    def test_elf_linkage_tracks_the_surviving_hardlink_content(self):
        changes = [
            [("usr/lib/private/probe.so", "elf_changed"),
             ("usr/lib/survivor.so", "hardlink_probe")],
            [("usr/lib/private/.wh.probe.so", "file"),
             ("usr/lib/private/probe.so", "elf"), ("usr/lib/alias.so", "symlink")],
        ]
        base, _ = self.layered_facts(changes, capture_set=True, binary=dynamic_elf())
        measured, _ = self.layered_facts(
            changes, capture_set=True, binary=dynamic_elf(), observe_elf_linkage=True,
        )
        self.assertEqual(base.elf_set, measured.elf_set)
        self.assertEqual(base.entries, measured.entries)
        hardlink = measured.entries["/usr/lib/survivor.so"]
        self.assertNotEqual(hardlink["sha256"],
                            measured.entries["/usr/lib/private/probe.so"]["sha256"])
        self.assertEqual(measured.elf_linkage[hardlink["sha256"]], {
            "status": "observed", "needed": ["libc.so.6"],
        })
        self.assertEqual(len(measured.elf_linkage), 2)
        with patch.object(gate, "ELF_LINKAGE_BUDGET", 0):
            limited, _ = self.layered_facts(
                changes, capture_set=True, binary=dynamic_elf(), observe_elf_linkage=True,
            )
        self.assertEqual(limited.elf_set, measured.elf_set)
        self.assertEqual(limited.elf_linkage, dict.fromkeys(
            measured.elf_linkage, {"status": "budget_exceeded"},
        ))

    def test_overwriting_a_live_hardlink_group_is_refused_not_guessed(self):
        with self.assertRaisesRegex(gate.ScanPolicyError, "elf_set_hardlink_replacement"):
            self.layered_facts([[("usr/lib/survivor.so", "hardlink_probe")],
                [("usr/lib/private/probe.so", "elf_changed")]], capture_set=True)

    def test_new_hardlink_cannot_read_lower_target_masked_in_same_layer_in_either_order(self):
        for whiteout in ("usr/lib/private/.wh..wh..opq", "usr/lib/private/.wh.probe.so"):
            link = ("usr/lib/survivor.so", "hardlink_probe")
            for changes in ([link, (whiteout, "file")], [(whiteout, "file"), link]):
                with self.subTest(whiteout=whiteout, order=changes), self.assertRaisesRegex(
                        gate.ScanPolicyError, "elf_set_hardlink_(whiteout|target)"):
                    self.layered_facts([changes], capture_set=True)

    def test_new_hardlink_lower_dependency_cannot_be_hidden_by_ancestor_replacement(self):
        for path, kind in (("usr/lib/private", "file"), ("usr/lib/private", "symlink"),
                           ("usr/lib/private/probe.so", "directory")):
            with self.subTest(path=path, kind=kind), self.assertRaisesRegex(
                    gate.ScanPolicyError, "elf_set_hardlink_replacement"):
                self.layered_facts([[('usr/lib/survivor.so', "hardlink_probe"),
                                     (path, kind)]], capture_set=True)

    def test_new_hardlink_to_new_same_layer_file_survives_lower_whiteout_order(self):
        for whiteout in ("usr/lib/private/.wh..wh..opq", "usr/lib/private/.wh.probe.so"):
            creation = [("usr/lib/private/probe.so", "elf_changed"),
                        ("usr/lib/survivor.so", "hardlink_probe")]
            before, _ = self.layered_facts([[(whiteout, "file"), *creation]], capture_set=True)
            after, _ = self.layered_facts([[*creation, (whiteout, "file")]], capture_set=True)
            self.assertEqual(before.elf_set, after.elf_set)

    def test_elf_set_conditions_are_typed_without_wildcards_or_missing_capture(self):
        facts, _ = self.layered_facts([], capture_set=True)
        original = {"kind": "elf_set", **facts.elf_set}
        for change in ({"count": 5001}, {"alias_count": -1}, {"sha256": "*"},
                       {"schema": "unknown"}, {"roots": ["/opt/*"]}, {"count": True}):
            with self.subTest(change=change), self.assertRaises(gate.ScanPolicyError):
                gate.conditions_hold([{**original, **change}], facts)
        self.assertFalse(gate.conditions_hold([original], (set(), {})))
        with self.assertRaisesRegex(gate.ScanPolicyError, "elf_set_count"):
            gate.elf_set_summary({str(i): {} for i in range(5001)})

    def add_gcc(self, disposition):
        entry = self.add_exception()
        cve = "CVE-2026-95619" if disposition == "not_affected_build" else "CVE-2026-102010"
        self.os["matches"] = [self.match(cve, name=name, version=gate.GCC_VERSION,
                                          source="gcc-14") for name in sorted(gate.GCC_PACKAGES)]
        key, finding = next(iter(gate.high_groups(self.os, "os").items()))
        entry.update(fingerprint=key, finding=finding, disposition=disposition)
        primary = "https://github.com/gcc-mirror/gcc/commit/" + gate.GCC_COMMITS[disposition]
        entry["vendor_evidence"].append(primary)
        evidence = {"schema": "pamolive.gcc-finding-evidence.v1",
                    "source_version": gate.GCC_VERSION,
                    "vulnerability_id": cve, "upstream_commit": gate.GCC_COMMITS[disposition]}
        sentinel = None
        if disposition == "not_affected_build":
            evidence.update(justification="posix_memalign_implementation", platform="linux/amd64",
                function={"name": "_ZnwmSt11align_val_t", "size": 125,
                          "allocation_backend": "posix_memalign"},
                library={"path": gate.GCC_LIBRARY, "class": 64, "sha256": gate.GCC_LIBRARY_SHA})
        else:
            sentinel = {"schema": gate.ELF_SET_SCHEMA, "count": 27, "elf_count": 27,
                        "alias_count": 0, "sha256": "1" * 64}
            evidence.update(justification="gnu_pbds_binary_heap_erase_if_not_instantiated",
                template="__gnu_pbds::priority_queue<binary_heap_tag>::erase_if",
                sources=copy.deepcopy(gate.GCC_SOURCES), reviewed_files=7112, affected_type_uses=0,
                consumers=[{"path": f"/usr/lib/{name}-{i}.so", "class": 64,
                            "sha256": "2" * 64, "source_package": name}
                           for name, count in (("icu", 6), ("apt", 20), ("harfbuzz", 1))
                           for i in range(count)], elf_set=sentinel)
        path = self.repo / "docs/gcc-evidence.json"
        path.write_bytes((gate.canonical(evidence) + "\n").encode())
        proof = {"path": "docs/gcc-evidence.json", "sha256": gate.hash_file(path)}
        entry["local_evidence"].append(proof)
        entry["gcc_evidence"] = proof
        entry["conditions"] = gate.gcc_conditions(entry, finding,
                                                  proofs=entry["local_evidence"], repo=self.repo)
        files = {item["path"]: {"sha256": item["sha256"], "class": item["class"]}
                 for item in entry["conditions"] if item["kind"] == "elf"}
        return entry, gate.ArchiveFacts(set(), files, sentinel)

    def test_two_gcc_dispositions_preserve_visible_high_findings_and_distinct_justification(self):
        for disposition in ("not_affected_build", "code_not_present"):
            with self.subTest(disposition=disposition):
                entry, facts = self.add_gcc(disposition)
                result = self.evaluate(facts)
                self.assertTrue(result["passed"])
                self.assertFalse(result["all_findings_clear"])
                self.assertEqual(result["decisions"][0]["disposition"], disposition)
                entry["conditions"].pop()
                with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_archive_binding"):
                    self.evaluate(facts)

    def test_gcc_dispositions_cannot_spread_to_another_cve_source_scope_or_version(self):
        for disposition in ("not_affected_build", "code_not_present"):
            entry, facts = self.add_gcc(disposition)
            for key, value in (("source_package", "krb5"), ("scope", "compiled"),
                               ("vulnerability_id", "CVE-2026-123456")):
                finding = {**entry["finding"], key: value}
                changed = {**entry, "finding": finding, "fingerprint": gate.fingerprint(finding)}
                with self.subTest(disposition=disposition, key=key), self.assertRaisesRegex(
                        gate.ScanPolicyError, "gcc_finding_scope"):
                    gate.reviewed_exception(changed, finding, facts=facts,
                                            repo=self.repo, now=self.now)
            finding = copy.deepcopy(entry["finding"])
            finding["packages"][0]["version"] = "14.2.0-20"
            changed = {**entry, "finding": finding, "fingerprint": gate.fingerprint(finding)}
            with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_finding_scope"):
                gate.reviewed_exception(changed, finding, facts=facts, repo=self.repo, now=self.now)
            finding = copy.deepcopy(entry["finding"])
            finding["packages"][0]["name"] = "unexpected-gcc-package"
            changed = {**entry, "finding": finding, "fingerprint": gate.fingerprint(finding)}
            with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_finding_scope"):
                gate.reviewed_exception(changed, finding, facts=facts, repo=self.repo, now=self.now)

    def test_gcc_expired_or_future_review_wrong_bytes_or_new_elf_set_blocks(self):
        for disposition in ("not_affected_build", "code_not_present"):
            entry, facts = self.add_gcc(disposition)
            original = copy.deepcopy(entry)
            for field, value in (("reviewed_at", (self.now + timedelta(days=1)).isoformat()),
                                  ("expires", (self.now - timedelta(seconds=1)).isoformat())):
                self.policy["findings"] = [{**original, field: value}]
                with self.assertRaisesRegex(gate.ScanPolicyError, "review_expired"):
                    self.evaluate(facts)
            self.policy["findings"] = [original]
            changed = copy.deepcopy(facts)
            changed[1][next(iter(changed[1]))]["sha256"] = "0" * 64
            self.assertFalse(self.evaluate(changed)["passed"])
            if disposition == "code_not_present":
                changed = gate.ArchiveFacts(facts[0], facts[1],
                                            {**facts.elf_set, "sha256": "3" * 64})
                self.assertFalse(self.evaluate(changed)["passed"])

    def test_gcc_typed_source_and_build_evidence_cannot_be_replaced_by_generic_claims(self):
        for disposition in ("not_affected_build", "code_not_present"):
            entry, facts = self.add_gcc(disposition)
            path = self.repo / entry["gcc_evidence"]["path"]
            value = json.loads(path.read_text())
            if disposition == "not_affected_build":
                value["function"]["allocation_backend"] = "aligned_alloc"
            else:
                # A malicious kind key must not override the mandatory sentinel.
                value["elf_set"]["kind"] = "file_sha256"
            path.write_text(gate.canonical(value))
            entry["gcc_evidence"]["sha256"] = gate.hash_file(path)
            with self.assertRaisesRegex(gate.ScanPolicyError, "gcc_(build_proof|elf_set_missing)"):
                self.evaluate(facts)
