"""Synthetic policy tests: no scanner, network, Docker or real identities."""

import base64
import copy
import gzip
import hashlib
import io
import json
import shlex
import tarfile
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from deploy import qualify_image_scan as gate
from tests import test_krb5_inventory as krbtest
from tests.test_krb5_official import synthetic_image_files, synthetic_image_links


class ImageScanPolicyTests(TestCase):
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

    def evaluate(self, facts=None):
        return gate.qualify(self.os, self.compiled, self.positive, self.sbom, self.policy,
                            config_id=self.config_id, config_bytes=self.config,
                            facts=facts or (set(), {}), repo=self.repo, now=self.now)

    def layered_module_archive(self, layers):
        parts = []
        for index, members in enumerate(layers):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as inner:
                for name, kind, payload in members:
                    item = tarfile.TarInfo(name)
                    if kind == "file":
                        item.size = len(payload)
                        inner.addfile(item, io.BytesIO(payload))
                    elif kind in ("symlink", "hardlink"):
                        item.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                        item.linkname = payload
                        inner.addfile(item)
                    elif kind == "directory":
                        item.type = tarfile.DIRTYPE
                        inner.addfile(item)
                    else:
                        raise AssertionError(kind)
            parts.append((f"{index}.tar", stream.getvalue()))
        archive = self.repo / "module-image.tar"
        manifest = json.dumps([{"Layers": [name for name, _ in parts]}]).encode()
        with tarfile.open(archive, mode="w") as outer:
            for name, data in [("manifest.json", manifest), *parts]:
                item = tarfile.TarInfo(name)
                item.size = len(data)
                outer.addfile(item, io.BytesIO(data))
        return archive

    def final_module_status(self, layers, *, root="/usr/share/perl5"):
        facts = gate.archive_facts(self.layered_module_archive(layers), [])
        report = gate.targeted_module_final_observations(facts, roots=[root])
        self.assertEqual(report["schema"], "pamolive.exact-image-module-paths/2")
        self.assertFalse(report["authorizes_exception"])
        self.assertFalse(report["runtime_absence_proven"])
        return {item["path"]: item["status"] for item in report["checks"]}

    def test_ncurses_observation_binds_final_elf_and_dpkg_ownership_without_exception(self):
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        elf[18:20] = (62).to_bytes(2, "little")
        status = b"\n\n".join(
            (f"Package: {name}\nStatus: install ok installed\n"
             f"Architecture: {'all' if name == 'ncurses-base' else 'amd64'}\n"
             f"Version: {version}\n").encode()
            for name, (version, _) in gate.NCURSES_PACKAGES.items()
        )

        def observe(*, competing_owner=False, duplicate_status=False, replaced_elf=False,
                    missing_list=False, wrong_version=False, wrong_arch=False,
                    invalid_status_utf8=False, invalid_list_utf8=False,
                    oversized_version=False, whiteout_elf=False, hardlink_elf=False,
                    linked_parent=False):
            observed_status = status
            if wrong_version:
                observed_status = observed_status.replace(
                    b"Version: 6.5+20250216-2+pamolive1",
                    b"Version: 6.5+20250216-2", 1)
            if wrong_arch:
                observed_status = observed_status.replace(
                    b"Architecture: all", b"Architecture: amd64")
            if invalid_status_utf8:
                observed_status += b"\xff"
            if oversized_version:
                observed_status = observed_status.replace(
                    b"Version: 6.5+20250216-2+pamolive1",
                    b"Version: " + b"SECRET_MARKER" * 1000, 1)
            members = [("usr/bin/infocmp", "file", bytes(elf)),
                       ("usr/bin/other", "file", bytes(elf)),
                       ("var/lib/dpkg/status", "file",
                        observed_status + (b"\n\n" + status.split(b"\n\n", 1)[0]
                                  if duplicate_status else b""))]
            for name, (_, path) in gate.NCURSES_PACKAGES.items():
                if missing_list and name == "libtinfo6":
                    continue
                owns = name == "ncurses-bin" or (competing_owner and name == "libtinfo6")
                members.append((path.lstrip("/"), "file",
                                (b"/usr/bin/infocmp\n" if owns else b"/.\n") +
                                (b"\xff" if invalid_list_utf8 and name == "ncurses-bin"
                                 else b"")))
            layers = [members]
            if replaced_elf:
                layers.append([("usr/bin/infocmp", "symlink", "other")])
            if whiteout_elf:
                layers.append([("usr/bin/.wh.infocmp", "file", b"")])
            if hardlink_elf:
                layers.append([("usr/bin/infocmp", "hardlink", "usr/bin/other")])
            if linked_parent:
                layers.append([("usr/bin", "symlink", "other")])
            facts = gate.archive_facts(
                self.layered_module_archive(layers), [],
                read_paths=gate.NCURSES_OBSERVATION_PATHS)
            return gate.ncurses_image_observation(facts)

        with patch.object(gate, "NCURSES_INFOCMP_SHA256", hashlib.sha256(elf).hexdigest()):
            observed = observe()
            self.assertTrue(observed["expected_final_footprint_observed"])
            self.assertFalse(observed["authorizes_exception"])
            self.assertEqual(observed["infocmp"]["sha256"], hashlib.sha256(elf).hexdigest())
            for options in ({"competing_owner": True}, {"duplicate_status": True},
                            {"replaced_elf": True}, {"missing_list": True},
                            {"wrong_version": True}, {"wrong_arch": True},
                            {"invalid_status_utf8": True}, {"invalid_list_utf8": True},
                            {"whiteout_elf": True}, {"hardlink_elf": True}):
                self.assertFalse(observe(**options)["expected_final_footprint_observed"])
            with self.assertRaises(gate.ScanPolicyError):
                observe(linked_parent=True)
            self.assertNotIn("Package: ncurses-bin", json.dumps(observed))
            oversized = observe(oversized_version=True)
            self.assertFalse(oversized["expected_final_footprint_observed"])
            self.assertNotIn("SECRET_MARKER", json.dumps(oversized))
        self.assertFalse(observe()["expected_final_footprint_observed"])

        self.os["matches"] = [self.match("CVE-2025-69720", name="ncurses-bin",
                                         source="ncurses")]
        self.assertFalse(self.evaluate()["passed"])

    def test_util_linux_exact_image_observation_rejects_replacement_and_keeps_gate(self):
        util = gate.util_linux_trixie_materials
        paths = {path for group in util.ELF_BY_PACKAGE.values() for path in group}
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        elf[18:20] = (62).to_bytes(2, "little")
        binaries = {path: bytes(elf) + path.encode() for path in paths}
        reviewed = {"installed_elf_sha256": {
            path: hashlib.sha256(raw).hexdigest() for path, raw in binaries.items()}}
        receipt = b"synthetic-qualified-util-materials"
        status = b"\n\n".join(
            (f"Package: {name}\nStatus: install ok installed\n"
             f"Architecture: amd64\nVersion: {util.PACKAGE_VERSIONS[name]}\n").encode()
            for name in util.RUNTIME_PACKAGES)

        def parse(raw):
            if raw != receipt:
                raise ValueError("unreviewed_util_linux_materials")
            return reviewed

        def observe(*, bad_receipt=False, wrong_version=False, wrong_arch=False,
                    duplicate=False, changed_elf=False, whiteout=False, symlink=False,
                    oversized_version=False):
            observed_status = status
            if wrong_version:
                observed_status = observed_status.replace(
                    f"Version: {util.VERSION}".encode(), b"Version: 2.41.5-old", 1)
            if wrong_arch:
                observed_status = observed_status.replace(
                    b"Architecture: amd64", b"Architecture: arm64", 1)
            if duplicate:
                observed_status += b"\n\n" + status.split(b"\n\n", 1)[0]
            if oversized_version:
                observed_status = observed_status.replace(
                    f"Version: {util.VERSION}".encode(),
                    b"Version: " + b"SECRET_MARKER" * 1000, 1)
            members = [(util.PATH.lstrip("/"), "file",
                        b"wrong-receipt" if bad_receipt else receipt),
                       ("var/lib/dpkg/status", "file", observed_status)]
            members.extend((path.lstrip("/"), "file",
                            b"changed-elf" if changed_elf and path == "/usr/bin/nsenter"
                            else raw) for path, raw in binaries.items())
            layers = [members]
            if whiteout:
                layers.append([("usr/bin/.wh.nsenter", "file", b"")])
            if symlink:
                layers.append([("usr/bin/nsenter", "symlink", "unshare")])
            facts = gate.archive_facts(self.layered_module_archive(layers), [],
                                       read_paths=gate.UTIL_LINUX_OBSERVATION_PATHS)
            with patch.object(util, "load_reviewed", return_value=reviewed), \
                    patch.object(util, "parse", side_effect=parse):
                return gate.util_linux_image_observation(facts)

        clean = observe()
        self.assertTrue(clean["expected_final_footprint_observed"])
        self.assertFalse(clean["authorizes_exception"])
        self.assertEqual(len(clean["elf"]), len(paths))
        for options in ({"bad_receipt": True}, {"wrong_version": True},
                        {"wrong_arch": True}, {"duplicate": True},
                        {"changed_elf": True}, {"whiteout": True},
                        {"symlink": True}, {"oversized_version": True}):
            with self.subTest(**options):
                self.assertFalse(observe(**options)["expected_final_footprint_observed"])
        self.assertNotIn("SECRET_MARKER", json.dumps(observe(oversized_version=True)))
        self.os["matches"] = [self.match("CVE-2026-78408", name="util-linux",
                                         source="util-linux", state="wont-fix")]
        self.assertFalse(self.evaluate()["passed"])

    def test_acl_package_binds_final_elf_without_waiving_findings(self):
        from deploy import acl_image as acl

        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        elf[18:20] = (62).to_bytes(2, "little")
        elf = bytes(elf)

        def tar_xz(members):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w:xz") as stream:
                for name, kind, value in members:
                    item = tarfile.TarInfo(name)
                    if kind == "file":
                        item.size = len(value)
                        stream.addfile(item, io.BytesIO(value))
                    else:
                        item.type = tarfile.SYMTYPE
                        item.linkname = value
                        stream.addfile(item)
            return output.getvalue()

        def ar_member(name, content):
            fields = (f"{name}/".ljust(16) + "0".ljust(12) + "0".ljust(6) +
                      "0".ljust(6) + "100644".ljust(8) + str(len(content)).ljust(10))
            return fields.encode("ascii") + b"`\n" + content + (b"\n" if len(content) % 2 else b"")

        package = b"!<arch>\n" + b"".join((
            ar_member("debian-binary", b"2.0\n"),
            ar_member("control.tar.xz", tar_xz([])),
            ar_member("data.tar.xz", tar_xz([
                ("." + acl.ELF_PATH, "file", elf),
                ("." + acl.SONAME_PATH, "symlink", acl.ELF_PATH.rsplit("/", 1)[-1]),
            ])),
        ))
        package_hash = hashlib.sha256(package).hexdigest()
        status = (f"Package: libacl1\nStatus: install ok installed\n"
                  f"Architecture: amd64\nVersion: {acl.VERSION}\n").encode()

        def observe(*, changed_package=False, changed_elf=False, whiteout=False,
                    linked_package=False, wrong_soname=False, duplicate_status=False,
                    cli_installed=False, cli_file=False):
            observed_status = status
            if duplicate_status:
                observed_status += b"\n" + status
            if cli_installed:
                observed_status += (b"\nPackage: acl\nStatus: install ok installed\n"
                                    b"Architecture: amd64\nVersion: 2.4.0-1\n")
            members = [
                (acl.PACKAGE_PATH.lstrip("/"), "file",
                 package + b"tampered" if changed_package else package),
                (acl.ELF_PATH.lstrip("/"), "file", elf[:-1] + b"x" if changed_elf else elf),
                (acl.SONAME_PATH.lstrip("/"), "symlink",
                 "other-library" if wrong_soname else acl.ELF_PATH.rsplit("/", 1)[-1]),
                ("var/lib/dpkg/status", "file", observed_status),
            ]
            if cli_file:
                members.append(("usr/bin/setfacl", "file", b"synthetic"))
            layers = [members]
            if whiteout:
                layers.append([("usr/share/pamolive/acl-source/.wh."
                                "libacl1_2.4.0-1_amd64.deb", "file", b"")])
            if linked_package:
                layers.append([(acl.PACKAGE_PATH.lstrip("/"), "symlink", "/tmp/replaced")])
            facts = gate.archive_facts(self.layered_module_archive(layers), [],
                                       read_paths=gate.ACL_OBSERVATION_PATHS)
            with patch.object(acl, "PACKAGE_SHA256", package_hash):
                return gate.acl_image_observation(facts)

        clean = observe()
        self.assertTrue(clean["expected_final_footprint_observed"])
        self.assertFalse(clean["authorizes_exception"])
        self.assertEqual(clean["elf_sha256"], hashlib.sha256(elf).hexdigest())
        for options in ({"changed_package": True}, {"changed_elf": True},
                        {"whiteout": True}, {"linked_package": True},
                        {"wrong_soname": True}, {"duplicate_status": True},
                        {"cli_installed": True}, {"cli_file": True}):
            with self.subTest(**options):
                self.assertFalse(observe(**options)["expected_final_footprint_observed"])
        self.os["matches"] = [self.match(cve, name="libacl1", version=acl.VERSION,
                                         source="acl", state="wont-fix")
                              for cve in ("CVE-2026-54369", "CVE-2026-54370")]
        self.assertFalse(self.evaluate()["passed"])

    def test_digestmd5_literal_path_observation_keeps_hidden_layer_and_gate(self):
        clean = gate.archive_facts(self.layered_module_archive([[]]), [])
        clean_report = gate.sasl_digestmd5_path_observation(clean)
        self.assertTrue(clean_report["no_literal_member_in_any_layer"])
        self.assertFalse(clean_report["authorizes_exception"])
        plugin = "usr/lib/x86_64-linux-gnu/sasl2/libdigestmd5.so.2.0.25"
        layers = [[(plugin, "file", b"synthetic-plugin")],
                  [("usr/lib/x86_64-linux-gnu/sasl2/.wh.libdigestmd5.so.2.0.25",
                    "file", b"")]]
        hidden = gate.archive_facts(self.layered_module_archive(layers), [])
        hidden_report = gate.sasl_digestmd5_path_observation(hidden)
        self.assertFalse(hidden_report["no_literal_member_in_any_layer"])
        self.assertEqual(hidden_report["final_literal_node_count"], 0)
        self.assertFalse(hidden_report["authorizes_exception"])
        self.os["matches"] = [self.match("CVE-2026-107161", name="libsasl2-2",
                                         source="cyrus-sasl2")]
        self.assertFalse(self.evaluate(facts=clean)["passed"])

    def test_ncurses_advisory_requires_a_decision_for_each_binary_package(self):
        names = ("ncurses-bin", "libncursesw6", "libtinfo6", "ncurses-base")
        entry = self.add_exception()
        self.os["matches"] = [self.match("CVE-2025-69720", name=name,
                                         source="ncurses", state="wont-fix")
                              for name in names]
        groups = gate.high_groups(self.os, "os")
        self.assertEqual(len(groups), 4)
        self.assertEqual({group["packages"][0]["name"] for group in groups.values()},
                         set(names))
        self.assertTrue(all(len(group["packages"]) == 1 for group in groups.values()))
        key, finding = next((key, group) for key, group in groups.items()
                            if group["packages"][0]["name"] == "ncurses-bin")
        entry.update(fingerprint=key, finding=finding,
                     vendor_evidence=[finding["data_source"]])
        result = self.evaluate()
        self.assertFalse(result["passed"])
        self.assertEqual(result["high_finding_groups"], 4)
        self.assertEqual({item["finding"]["packages"][0]["name"]
                          for item in result["blockers"]}, set(names) - {"ncurses-bin"})

        old_finding = {**finding, "packages": sorted(
            [group["packages"][0] for group in groups.values()], key=gate.canonical)}
        old_entry = {**entry, "finding": old_finding,
                     "fingerprint": gate.fingerprint(old_finding)}
        self.policy["findings"] = [old_entry]
        self.assertEqual(sum(item["code"] == "untriaged_high"
                             for item in self.evaluate()["blockers"]), 4)
        self.policy["findings"] = [entry]
        original = copy.deepcopy(self.os)
        for change in (lambda: self.os["matches"][0]["artifact"]["upstreams"][0]
                       .update(name="different-source"),
                       lambda: self.os["matches"][0]["vulnerability"]
                       .update(namespace="debian:distro:debian:14"),
                       lambda: self.os["distro"].update(version="13.8")):
            self.os = copy.deepcopy(original)
            change()
            self.assertEqual(sum(item["code"] == "untriaged_high"
                                 for item in self.evaluate()["blockers"]), 4)
        self.os = original

        self.os["matches"][0]["vulnerability"]["fix"]["versions"] = ["6.6"]
        self.assertIn("high_fix_available", {item["code"]
                                              for item in self.evaluate()["blockers"]})

        self.policy["findings"] = []
        self.os["matches"] = [self.match("CVE-2025-69720", name=name,
                                         source="other-source", state="wont-fix")
                              for name in names]
        self.assertEqual(len(gate.high_groups(self.os, "os")), 1)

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

    def test_expat_high_cannot_use_generic_not_reachable_exception(self):
        entry = self.add_exception()
        self.assertTrue(self.evaluate()["passed"])
        cves = ("CVE-2026-113351", "CVE-2026-115506", "CVE-2026-117610",
                "CVE-2026-118370", "CVE-2026-137992", "CVE-2026-141595",
                "CVE-2026-141596", "CVE-2099-000001")
        for cve in cves:
            for source, name in (("expat", "synthetic-library"),
                                 ("synthetic-source", "expat"),
                                 ("synthetic-source", "libexpat1"),
                                 ("synthetic-source", "libexpat1-dev")):
                with self.subTest(cve=cve, source=source, name=name):
                    self.os["matches"] = [self.match(
                        cve, source=source, name=name,
                        version="2.10.0-1+pamolive5")]
                    key, finding = next(iter(gate.high_groups(self.os, "os").items()))
                    entry.update(fingerprint=key, finding=finding,
                                 vendor_evidence=[finding["data_source"]])
                    result = self.evaluate()
                    self.assertFalse(result["passed"])
                    self.assertEqual(result["blockers"][0]["code"], "untriaged_high")

        self.os["matches"] = [self.match("CVE-2026-137992", name=name)
                              for name in ("synthetic-library", "libexpat1")]
        groups = gate.high_groups(self.os, "os")
        self.assertEqual(len(groups), 1)
        key, finding = next(iter(groups.items()))
        entry.update(fingerprint=key, finding=finding,
                     vendor_evidence=[finding["data_source"]])
        self.assertEqual([item["code"] for item in self.evaluate()["blockers"]],
                         ["untriaged_high"])

        self.os["matches"] = []
        self.compiled["matches"] = [self.match(
            "CVE-2026-137992", source="expat", name="libexpat1")]
        key, finding = next(iter(gate.high_groups(self.compiled, "compiled").items()))
        entry.update(fingerprint=key, finding=finding,
                     vendor_evidence=[finding["data_source"]])
        self.assertEqual([item["code"] for item in self.evaluate()["blockers"]],
                         ["untriaged_high"])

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

    def test_targeted_module_observation_is_conservative_and_never_waives_high(self):
        layer_one = io.BytesIO()
        with tarfile.open(fileobj=layer_one, mode="w") as inner:
            data = b"synthetic Pod::Text fixture, not a Perl module"
            item = tarfile.TarInfo("usr/share/perl/5.40/Pod/Text.pm")
            item.size = len(data)
            inner.addfile(item, io.BytesIO(data))
        layer_two = io.BytesIO()
        with tarfile.open(fileobj=layer_two, mode="w") as inner:
            hidden = tarfile.TarInfo("usr/share/perl/5.40/Pod/.wh.Text.pm")
            hidden.size = 0
            inner.addfile(hidden, io.BytesIO(b""))
        archive = self.repo / "synthetic-perl-layers.tar"
        with tarfile.open(archive, "w") as outer:
            for name, data in (
                ("manifest.json", b'[{"Layers":["one.tar","two.tar"]}]'),
                ("one.tar", layer_one.getvalue()),
                ("two.tar", layer_two.getvalue()),
            ):
                item = tarfile.TarInfo(name)
                item.size = len(data)
                outer.addfile(item, io.BytesIO(data))

        facts = gate.archive_facts(archive, [])
        observed = gate.targeted_module_path_observations(facts)
        self.assertEqual(observed["schema"], "pamolive.exact-image-module-paths/1")
        self.assertFalse(observed["authorizes_exception"])
        self.assertFalse(observed["symlink_resolution_performed"])
        self.assertFalse(observed["runtime_absence_proven"])
        checks = {item["suffix"]: item["no_literal_member_with_suffix_in_any_layer"]
                  for item in observed["checks"]}
        self.assertFalse(checks["/Pod/Text.pm"])
        self.assertTrue(checks["/Archive/Tar.pm"])
        with self.assertRaisesRegex(gate.ScanPolicyError, "module_path_archive_facts"):
            gate.targeted_module_path_observations((set(), {}))

        self.os["matches"] = [self.match(cve="CVE-2026-82560", name="perl-base", source="perl")]
        self.assertFalse(self.evaluate(facts)["passed"])

    def test_module_path_observation_does_not_follow_directory_symlink(self):
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as inner:
            module = tarfile.TarInfo("opt/perl-modules/Text.pm")
            module.size = 9
            inner.addfile(module, io.BytesIO(b"synthetic"))
            alias = tarfile.TarInfo("usr/share/perl5/Pod")
            alias.type = tarfile.SYMTYPE
            alias.linkname = "/opt/perl-modules"
            inner.addfile(alias)
        archive = self.repo / "synthetic-perl-alias.tar"
        with tarfile.open(archive, "w") as outer:
            for name, data in (("manifest.json", b'[{"Layers":["one.tar"]}]'),
                               ("one.tar", layer.getvalue())):
                item = tarfile.TarInfo(name)
                item.size = len(data)
                outer.addfile(item, io.BytesIO(data))

        observed = gate.targeted_module_path_observations(gate.archive_facts(archive, []))
        checks = {item["suffix"]: item["no_literal_member_with_suffix_in_any_layer"]
                  for item in observed["checks"]}
        self.assertTrue(checks["/Pod/Text.pm"])
        self.assertFalse(observed["symlink_resolution_performed"])
        self.assertFalse(observed["runtime_absence_proven"])

    def test_final_module_observation_resolves_direct_and_aliased_modules(self):
        path = "/usr/share/perl5/Pod/Text.pm"
        for layers in (
            [[("usr/share/perl5/Pod/Text.pm", "file", b"synthetic")]],
            [[("opt/modules/Text.pm", "file", b"synthetic"),
              ("usr/share/perl5/Pod", "symlink", "/opt/modules")]],
            [[("usr/lib/pod/Text.pm", "file", b"synthetic"),
              ("usr/share/perl5/Pod", "symlink", "../../lib/pod")]],
            [[("opt/module", "file", b"synthetic"),
              ("usr/share/perl5/Pod/Text.pm", "hardlink", "opt/module")]],
        ):
            with self.subTest(layers=layers):
                self.assertEqual(self.final_module_status(layers)[path], "present")
        self.assertEqual(self.final_module_status([[]])[path], "absent")

    def test_final_module_observation_honors_whiteout_opaque_and_replacement(self):
        module = ("usr/share/perl5/Pod/Text.pm", "file", b"synthetic")
        path = "/usr/share/perl5/Pod/Text.pm"
        for mask in ("usr/share/perl5/Pod/.wh.Text.pm",
                     "usr/share/perl5/Pod/.wh..wh..opq"):
            with self.subTest(mask=mask):
                self.assertEqual(self.final_module_status([[module], [(mask, "file", b"")]])[
                    path], "absent")
        self.assertEqual(self.final_module_status([[module], [
            module, ("usr/share/perl5/Pod/.wh.Text.pm", "file", b"")]])[path], "present")
        self.assertEqual(self.final_module_status([[module], [
            ("usr/share/perl5/Pod", "symlink", "/opt/missing")]])[path],
            "indeterminate")
        self.assertEqual(self.final_module_status([[module], [
            ("usr/share/perl5/Pod", "symlink", "/opt/modules"),
            ("opt/modules/Text.pm", "file", b"synthetic-new")]])[path], "present")

    def test_final_module_observation_fails_closed_on_link_cycles_and_escape(self):
        path = "/usr/share/perl5/Pod/Text.pm"
        for target in ("../Pod", "../../../../outside", "/opt/missing"):
            with self.subTest(target=target):
                self.assertEqual(self.final_module_status([[
                    ("usr/share/perl5/Pod", "symlink", target)]])[path],
                    "indeterminate")
        self.os["matches"] = [
            self.match(cve=cve, name="perl-base", source="perl")
            for cve in ("CVE-2026-82560", "CVE-2026-9538")
        ]
        facts = gate.archive_facts(self.layered_module_archive([[]]), [])
        gate.targeted_module_final_observations(facts, roots=["/usr/share/perl5"])
        result = self.evaluate(facts)
        self.assertFalse(result["passed"])
        self.assertEqual({item["finding"]["vulnerability_id"] for item in result["blockers"]},
                         {"CVE-2026-82560", "CVE-2026-9538"})

    def test_module_load_critical_observation_never_grants_exception(self):
        path = "/usr/share/perl5/Module/Load.pm"
        direct = [[("usr/share/perl5/Module/Load.pm", "file", b"synthetic")]]
        alias = [[("opt/modules/Load.pm", "file", b"synthetic"),
                  ("usr/share/perl5/Module", "symlink", "/opt/modules")]]
        unresolved = [[("usr/share/perl5/Module", "symlink", "/opt/missing")]]
        for layers, expected in ((direct, "present"), (alias, "present"),
                                 ([[]], "absent"), (unresolved, "indeterminate")):
            with self.subTest(expected=expected, layers=layers):
                facts = gate.archive_facts(self.layered_module_archive(layers), [])
                diagnostic = gate.targeted_module_final_observations(
                    facts, roots=["/usr/share/perl5"])
                checks = {item["path"]: item["status"] for item in diagnostic["checks"]}
                self.assertEqual(checks[path], expected)
                self.assertFalse(diagnostic["runtime_absence_proven"])
                self.assertFalse(diagnostic["authorizes_exception"])
                literal = gate.targeted_module_path_observations(facts)
                self.assertIn("/Module/Load.pm", {
                    item["suffix"] for item in literal["checks"]})
                self.os["matches"] = [self.match(
                    cve=cve, severity="Critical", name="perl-base",
                    version="5.40.1-6+deb13u1", source="perl")
                    for cve in ("CVE-2026-151128", "CVE-2026-151129")]
                result = self.evaluate(facts)
                self.assertFalse(result["passed"])
                self.assertEqual({item.get("id") for item in result["blockers"]
                                  if item["code"] == "critical"},
                                 {"CVE-2026-151128", "CVE-2026-151129"})

    def test_module_load_exact_archive_receipt_rejects_replacement_and_whiteout(self):
        module = b"package Module::Load; our $VERSION = '0.40'; 1;\n"
        module_digest = hashlib.sha256(module).hexdigest()
        receipt = json.dumps({
            "schema": "pamolive.perl-module-load-source.v1",
            "source": gate.PERL_MODULE_LOAD_SOURCE,
            "distribution": "Module-Load-0.40",
            "archive_sha256": gate.PERL_MODULE_LOAD_ARCHIVE_SHA256,
            "module_sha256": module_digest,
        }).encode()
        path = gate.PERL_MODULE_LOAD_PATH.lstrip("/")
        receipt_path = gate.PERL_MODULE_LOAD_RECEIPT.lstrip("/")
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        elf[18:20] = (62).to_bytes(2, "little")

        def observe(layers):
            layers = [[("usr/bin/synthetic", "file", bytes(elf)), *layers[0]], *layers[1:]]
            facts = gate.archive_facts(self.layered_module_archive(layers), [],
                                       read_paths=gate.PERL_MODULE_LOAD_OBSERVATION_PATHS)
            return gate.perl_module_load_image_observation(facts)

        with patch.object(gate, "PERL_MODULE_LOAD_SHA256", module_digest):
            valid = observe([[(path, "file", module),
                              (receipt_path, "file", receipt)]])
            self.assertTrue(valid["expected_final_footprint_observed"])
            self.assertFalse(valid["runtime_resolution_observed"])
            self.assertFalse(valid["authorizes_exception"])
            for layers in (
                [[(path, "file", module + b"tampered"),
                  (receipt_path, "file", receipt)]],
                [[(path, "file", module),
                  (receipt_path, "file", receipt.replace(b"Module-Load-0.40",
                                                        b"Module-Load-0.39"))]],
                [[(path, "file", module), (receipt_path, "file", receipt)],
                 [("usr/local/share/perl/5.40.1/Module/.wh.Load.pm", "file", b"")]],
                [[("opt/Load.pm", "file", module),
                  (path, "symlink", "/opt/Load.pm"),
                  (receipt_path, "file", receipt)]],
            ):
                with self.subTest(layers=layers):
                    self.assertFalse(observe(layers)["expected_final_footprint_observed"])

    def test_final_module_observation_bounds_links_and_preserves_hardlink_inode(self):
        path = "/usr/share/perl5/Pod/Text.pm"
        chain = [(f"opt/link-{index}", "symlink", f"/opt/link-{index + 1}")
                 for index in range(17)]
        chain += [("opt/link-17", "file", b"synthetic"),
                  ("usr/share/perl5/Pod/Text.pm", "symlink", "/opt/link-0")]
        self.assertEqual(self.final_module_status([chain])[path], "indeterminate")
        self.assertEqual(self.final_module_status([[
            ("opt/original", "file", b"synthetic"),
            ("usr/share/perl5/Pod/Text.pm", "hardlink", "opt/original"),
        ], [("opt/.wh.original", "file", b"")]])[path], "present")
        self.assertEqual(self.final_module_status([[
            ("opt/modules/Text.pm", "file", b"synthetic"),
            ("usr/share/perl5/Pod", "symlink", "/opt/modules"),
            ("usr/share/perl5/Pod/Text.pm", "file", b"ambiguous"),
        ]])[path], "indeterminate")
        invalid_chain = self.final_module_status([[
            ("usr/share/perl5/Pod/Text.pm", "hardlink", "opt/missing"),
            ("usr/share/perl5/Archive/Tar.pm", "hardlink",
             "usr/share/perl5/Pod/Text.pm"),
        ]])
        self.assertEqual(invalid_chain[path], "indeterminate")
        self.assertEqual(invalid_chain["/usr/share/perl5/Archive/Tar.pm"], "indeterminate")
        valid_chain = self.final_module_status([[
            ("opt/original", "file", b"synthetic"),
            ("usr/share/perl5/Pod/Text.pm", "hardlink", "opt/original"),
            ("usr/share/perl5/Archive/Tar.pm", "hardlink",
             "usr/share/perl5/Pod/Text.pm"),
        ], [("opt/.wh.original", "file", b"")]])
        self.assertEqual(valid_chain[path], "present")
        self.assertEqual(valid_chain["/usr/share/perl5/Archive/Tar.pm"], "present")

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
        with tarfile.open(fileobj=layer, mode="w") as stream:
            for name, raw in sorted(synthetic_image_files().items()):
                member = tarfile.TarInfo(name)
                member.size = len(raw)
                stream.addfile(member, io.BytesIO(raw))
            for name, target in sorted(synthetic_image_links().items()):
                member = tarfile.TarInfo(name)
                member.type = tarfile.SYMTYPE
                member.linkname = target
                stream.addfile(member)
        config["rootfs"] = {"type": "layers", "diff_ids": [
            "sha256:" + hashlib.sha256(layer.getvalue()).hexdigest()]}
        self.config = gate.canonical(config).encode()
        self.config_id = "sha256:" + hashlib.sha256(self.config).hexdigest()
        self.os["source"]["target"].update(imageID=self.config_id,
                                           config=base64.b64encode(self.config).decode())
        self.sbom["metadata"]["properties"][1]["value"] = self.config_id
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
        diagnostic = result["targeted_module_final_observations"]
        self.assertEqual(diagnostic["schema"], "pamolive.exact-image-module-paths/2")
        self.assertFalse(diagnostic["runtime_absence_proven"])
        self.assertFalse(diagnostic["authorizes_exception"])
        perl_observation = result["perl_module_load_image_observation"]
        self.assertEqual(perl_observation["image_config_id"], self.config_id)
        self.assertFalse(perl_observation["expected_final_footprint_observed"])
        self.assertFalse(perl_observation["authorizes_exception"])
        self.assertNotIn("expat_binding", result)

        self.os["matches"] = [
            self.match("CVE-2026-137992", name="libexpat1", version="2.10.0-1+pamolive3",
                       source="expat")
        ]
        write(self.repo / "os-report.json", self.os)
        expat_result = self.repo / "expat-observed.json"
        expat_args = [*args, "--verify-expat-binding"]
        expat_args[expat_args.index("--output") + 1] = str(expat_result)
        observation = {"authorizes_exception": False}
        with (
            patch.object(gate, "TOOL_SHA256", scanner_sha),
            patch.object(gate, "verify_expat_binding", return_value=observation) as verify,
        ):
            self.assertEqual(gate.main(expat_args), 2)
        verify.assert_called_once_with(archive, self.config_id, gate.hash_file(archive), self.sbom)
        expat_report = gate.read_json(expat_result)
        self.assertEqual(expat_report["expat_binding"], observation)
        self.assertEqual(expat_report["decisions"], [])
        self.assertEqual(len(expat_report["blockers"]), 1)
        self.assertEqual(expat_report["blockers"][0]["code"], "untriaged_high")

        expat_result = self.repo / "expat-refused.json"
        expat_args[expat_args.index("--output") + 1] = str(expat_result)
        with (
            patch.object(gate, "TOOL_SHA256", scanner_sha),
            patch.object(gate, "verify_expat_binding",
                         side_effect=gate.ScanPolicyError("expat_sbom_binding")),
        ):
            self.assertEqual(gate.main(expat_args), 1)
        self.assertEqual(
            gate.read_json(expat_result), {"passed": False, "error": "expat_sbom_binding"}
        )

        scanner.write_bytes(b"tampered synthetic release")
        changed = list(args)
        changed[changed.index("--output") + 1] = str(self.repo / "rejected.json")
        with patch.object(gate, "TOOL_SHA256", scanner_sha):
            self.assertEqual(gate.main(changed), 1)
        self.assertEqual(gate.read_json(self.repo / "rejected.json")["error"],
                         "scanner_archive_hash")

    def test_platform_scan_requires_expat_binding_on_the_scanned_bundle(self):
        root = Path(__file__).resolve().parents[1]
        script = (root / "deploy/check_image_scan_ci.sh").read_text(encoding="utf-8")
        scans, separator, policy = script.partition("python -m deploy.qualify_image_scan ")
        self.assertTrue(separator)
        self.assertIn('src=$bundle/pamolive-linux-amd64.tar,dst=/image.tar,readonly', scans)
        self.assertIn('src=$proof/combined.cdx.json,dst=/combined.cdx.json,readonly', scans)
        self.assertIn("scan os docker-archive /image.tar", scans)
        self.assertIn("scan compiled sbom /combined.cdx.json", scans)
        self.assertEqual(shlex.split(policy.replace("\\\n", "")), [
            "--bundle", "$bundle", "--revision", "$GITHUB_SHA",
            "--os-report", "$proof/reports/os.json",
            "--compiled-sbom", "$proof/combined.cdx.json",
            "--compiled-report", "$proof/reports/compiled.json",
            "--positive-report", "$proof/reports/positive.json",
            "--scanner-archive", "$scanner_archive",
            "--policy", ".github/qualification/image-scan-policy.v1.json",
            "--verify-expat-binding", "--output", "$proof/policy-result.json",
        ])

    def layered_facts(self, changes, capture_set=False):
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
        return gate.archive_facts(archive, conditions), condition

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
