"""Synthetic evidence and refusal checks for the bounded GCC controller."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qualification.gcc_102010 import standard_runner_candidate as candidate


class ContainerContractTests(unittest.TestCase):
    def setUp(self):
        self.source = Path("/tmp/source")
        self.work = Path("/tmp/work")
        self.value = {
            "Image": "sha256:builder",
            "Config": {"User": "1001:1001", "Cmd": ["/opt/pamolive-gcc-candidate/build.sh"]},
            "HostConfig": {
                "NetworkMode": "none",
                "Privileged": False,
                "ReadonlyRootfs": True,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges"],
                "Memory": 12 * candidate.GIB,
                "MemorySwap": 12 * candidate.GIB,
                "NanoCpus": 2_000_000_000,
                "PidsLimit": 4096,
                "Tmpfs": None,
            },
            "Mounts": [
                {"Type": "bind", "Destination": "/source", "Source": str(self.source), "RW": False},
                {"Type": "bind", "Destination": "/work", "Source": str(self.work), "RW": True},
                {
                    "Type": "bind",
                    "Destination": "/tmp",
                    "Source": str(self.work / "tmp"),
                    "RW": True,
                },
                {
                    "Type": "bind",
                    "Destination": "/var/tmp",
                    "Source": str(self.work / "var_tmp"),
                    "RW": True,
                },
            ],
        }

    def inspect(self):
        with patch.object(candidate, "run", return_value=json.dumps([self.value])):
            return candidate.inspect_container("cid", "sha256:builder", self.source, self.work)

    def test_exact_container_is_accepted_as_a_candidate_environment(self):
        self.assertEqual(self.inspect()["id"], "cid")

    def test_network_or_extra_mount_is_refused(self):
        self.value["HostConfig"]["NetworkMode"] = "bridge"
        with self.assertRaisesRegex(RuntimeError, "container_network_or_privilege"):
            self.inspect()
        self.value["HostConfig"]["NetworkMode"] = "none"
        self.value["Mounts"].append(
            {"Destination": "/var/run/docker.sock", "Source": "/var/run/docker.sock", "RW": True}
        )
        with self.assertRaisesRegex(RuntimeError, "container_mounts"):
            self.inspect()

    def test_missing_resource_limit_is_refused(self):
        self.value["HostConfig"]["Memory"] = 0
        with self.assertRaisesRegex(RuntimeError, "container_memory"):
            self.inspect()

    def test_temporary_storage_must_use_dedicated_disk_backing(self):
        self.value["Mounts"][2]["Source"] = "/tmp"
        with self.assertRaisesRegex(RuntimeError, "container_mounts"):
            self.inspect()
        self.value["Mounts"][2]["Source"] = str(self.work / "tmp")
        self.value["HostConfig"]["Tmpfs"] = {"/tmp": "rw,nosuid,size=1g"}
        with self.assertRaisesRegex(RuntimeError, "container_tmpfs"):
            self.inspect()

    def test_temporary_storage_must_be_bind_mount(self):
        self.value["Mounts"][2]["Type"] = "volume"
        with self.assertRaisesRegex(RuntimeError, "container_mounts"):
            self.inspect()


class CandidateEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.work, self.evidence = root / "work", root / "evidence"
        (self.work / "gcc-14-source").mkdir(parents=True)
        self.evidence.mkdir()
        self.collect_count = 0
        (self.work / "gcc-14-source" / "tests.sum").write_text(
            "PASS: synthetic\n", encoding="utf-8"
        )
        (self.work / "gcc-14-source" / "installed-testlogs.tar").write_bytes(b"synthetic")
        for package in candidate.PACKAGES:
            (self.work / f"{package}_{candidate.VERSION}_amd64.deb").write_bytes(b"synthetic")
        stem = f"gcc-14_{candidate.VERSION}_amd64"
        packages = list(self.work.glob("*.deb"))
        hashes = "\n".join(
            f" {hashlib.sha256(path.read_bytes()).hexdigest()} {path.stat().st_size} {path.name}"
            for path in packages
        )
        buildinfo = self.work / f"{stem}.buildinfo"
        buildinfo.write_text(
            f"Source: gcc-14\nVersion: {candidate.VERSION}\nArchitecture: amd64\n"
            f"Build-Architecture: amd64\nChecksums-Sha256:\n{hashes}\n",
            encoding="ascii",
        )
        buildinfo_hash = (
            f" {hashlib.sha256(buildinfo.read_bytes()).hexdigest()} "
            f"{buildinfo.stat().st_size} {buildinfo.name}"
        )
        (self.work / f"{stem}.changes").write_text(
            f"Source: gcc-14\nVersion: {candidate.VERSION}\nArchitecture: amd64\n"
            f"Checksums-Sha256:\n{hashes}\n{buildinfo_hash}\n",
            encoding="ascii",
        )
        self.build = {
            "client_rc": 0,
            "exit_code": 0,
            "oom_killed": False,
            "stop_reason": [],
            "log_truncated": False,
        }

    def fields(self, args, **_kwargs):
        name = Path(args[2]).name.split("_")[0]
        values = {
            "Package": name,
            "Version": candidate.VERSION,
            "Architecture": "amd64",
            "Source": f"gcc-14 ({candidate.VERSION})",
            "Depends": "gcc-14-base",
        }
        return values[args[3]]

    def test_debian_source_omission_is_allowed_only_for_source_named_binary(self):
        self.assertTrue(candidate.valid_source_field("gcc-14", ""))
        self.assertFalse(candidate.valid_source_field("libatomic1", ""))
        self.assertFalse(candidate.valid_source_field("gcc-14", "other"))
        original = self.fields

        def omitted_source(args, **kwargs):
            if Path(args[2]).name.startswith("gcc-14_") and args[3] == "Source":
                return ""
            return original(args, **kwargs)

        self.collect_count += 1
        self.evidence = Path(self.temporary.name) / f"evidence-{self.collect_count}"
        self.evidence.mkdir()
        with patch.object(candidate, "run", side_effect=omitted_source):
            result = candidate.collect(self.work, self.evidence, self.build)
        self.assertTrue(result["package_build_completed"], result)

    def collect(self):
        self.collect_count += 1
        self.evidence = Path(self.temporary.name) / f"evidence-{self.collect_count}"
        self.evidence.mkdir()
        with patch.object(candidate, "run", side_effect=self.fields):
            return candidate.collect(self.work, self.evidence, self.build)

    def test_valid_packages_are_retained_without_claiming_product_authority(self):
        result = self.collect()
        self.assertTrue(result["package_build_completed"], result)
        self.assertFalse(result["binary_build_candidate"])
        self.assertFalse(result["tests"]["coverage_verified"])
        self.assertEqual(
            len(list((self.evidence / "binaries").glob("*.deb"))), len(candidate.PACKAGES)
        )
        self.assertTrue((self.evidence / "test-protocols" / "installed-testlogs.tar").is_file())

    def test_masked_dejagnu_failure_refuses_candidate(self):
        (self.work / "gcc-14-source" / "tests.sum").write_text(
            "PASS: synthetic\nFAIL: synthetic\n", encoding="utf-8"
        )
        result = self.collect()
        self.assertEqual(result["tests"]["unexpected"], 1)
        self.assertFalse(result["tests"]["coverage_verified"])

    def test_missing_package_or_result_refuses_candidate(self):
        (self.work / f"libstdc++6_{candidate.VERSION}_amd64.deb").unlink()
        self.assertFalse(self.collect()["package_build_completed"])
        (self.work / "gcc-14-source" / "tests.sum").unlink()
        self.assertFalse(self.collect()["tests"]["coverage_verified"])

    def test_missing_test_results_package_refuses_package_set(self):
        (self.work / f"gcc-14-test-results_{candidate.VERSION}_amd64.deb").unlink()
        self.assertFalse(self.collect()["package_build_completed"])

    def test_missing_compiler_closure_refuses_package_set(self):
        (self.work / f"cpp-14_{candidate.VERSION}_amd64.deb").unlink()
        self.assertFalse(self.collect()["package_build_completed"])

    def test_package_set_over_artifact_budget_is_refused(self):
        with patch.object(candidate, "MAX_PACKAGE_SET", 1):
            self.assertFalse(self.collect()["package_build_completed"])

    def test_modified_metadata_or_docker_client_failure_refuses_packages(self):
        self.build["client_rc"] = 1
        self.assertFalse(self.collect()["package_build_completed"])
        self.build["client_rc"] = 0
        changes = next(self.work.glob("*.changes"))
        changes.write_text(changes.read_text().replace("gcc-14", "other", 1))
        self.assertFalse(self.collect()["package_build_completed"])

    def test_symlinked_package_is_not_retained(self):
        package = self.work / f"libatomic1_{candidate.VERSION}_amd64.deb"
        package.unlink()
        try:
            package.symlink_to(self.work / f"libgcc-s1_{candidate.VERSION}_amd64.deb")
        except OSError as error:
            self.skipTest(f"symlink creation unavailable on this host: {error}")
        self.assertFalse(self.collect()["package_build_completed"])
        self.assertFalse(list((self.evidence / "binaries").glob("*.deb")))


class PreparationLogTests(unittest.TestCase):
    def test_deb822_checksum_field_accepts_header_leading_newline(self):
        value = f"\n {'a' * 64} 9 package.deb\n"
        self.assertEqual(candidate.checksum_rows(value), {"package.deb": ("a" * 64, 9)})

    def test_log_is_stopped_during_write_at_the_limit(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(candidate, "MAX_LOG", 1024):
            path = Path(temporary) / "preparation.log"
            with self.assertRaisesRegex(RuntimeError, "preparation_log_limit"):
                candidate.run(
                    [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 8192)"],
                    log=path,
                    timeout=10,
                )
            self.assertLessEqual(path.stat().st_size, 1024)


if __name__ == "__main__":
    unittest.main()
