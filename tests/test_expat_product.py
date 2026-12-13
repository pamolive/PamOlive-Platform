"""Synthetic archives/filesystems only; no compiler, Docker, XML or signatures."""

import copy
import hashlib
import io
import json
import lzma
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy import expat_image as expat
from deploy import expat_snapshot as snapshot
from deploy import native_sbom as sbom
from deploy import qualified_image as image
from deploy import qualify_image_scan as gate


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def elf(mark):
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    header[18:20] = (62).to_bytes(2, "little")
    return bytes(header) + mark


def tar_bytes(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, raw in files.items():
            row = tarfile.TarInfo(name.lstrip("/"))
            if isinstance(raw, tuple):
                row.type = tarfile.SYMTYPE
                row.linkname = raw[1]
                archive.addfile(row)
            else:
                row.size = len(raw)
                archive.addfile(row, io.BytesIO(raw))
    return out.getvalue()


def synthetic_deb(package_name, files):
    def ar_member(name, body):
        header = (
            f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(body):<10}`\n"
        ).encode("ascii")
        assert len(header) == 60
        return header + body + (b"\n" if len(body) % 2 else b"")

    control = (
        f"Package: {package_name}\nSource: expat\n"
        "Version: 2.10.0-1+pamolive5\nArchitecture: amd64\n"
    ).encode("ascii")
    return b"!<arch>\n" + b"".join((
        ar_member("debian-binary", b"2.0\n"),
        ar_member("control.tar.xz", lzma.compress(tar_bytes({"./control": control}))),
        ar_member("data.tar.xz", lzma.compress(tar_bytes({
            "./" + name.lstrip("/"): raw for name, raw in files.items()
        }))),
    ))


SYNTHETIC_HEADERS = {
    "/usr/include/expat.h": b"synthetic expat.h\n",
    "/usr/include/x86_64-linux-gnu/expat_config.h": b"synthetic expat_config.h\n",
}
SYNTHETIC_PACKAGES = {
    "libexpat1": synthetic_deb("libexpat1", {
        "/usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1": elf(b"libexpat.so.1"),
        "/usr/lib/x86_64-linux-gnu/libexpatw.so.1.13.1": elf(b"libexpatw.so.1"),
        "/usr/lib/x86_64-linux-gnu/libexpat.so.1": (
            "symlink", "libexpat.so.1.13.1"
        ),
        "/usr/lib/x86_64-linux-gnu/libexpatw.so.1": (
            "symlink", "libexpatw.so.1.13.1"
        ),
    }),
    "libexpat1-dev": synthetic_deb("libexpat1-dev", SYNTHETIC_HEADERS),
}


def fixture(extra_layers=(), mutate=None, mutate_files=None, revision=None):
    active, before, files = {}, {}, {}
    for key in expat.KEYS:
        alias = expat.MODULES.get(key, "/usr/lib/x86_64-linux-gnu/" + key)
        target = alias if key in expat.MODULES else alias + ".13.1"
        raw = elf(key.encode())
        files[target] = raw
        if target != alias:
            files[alias] = ("symlink", target.rsplit("/", 1)[-1])
        active[key] = {
            "alias": alias,
            "target": target,
            "sha256": digest(raw),
            "soname": None if key in expat.MODULES else key,
            "rpath": [],
            "runpath": [],
            "needed": ["libc.so.6", "libexpat.so.1"] if key == "pyexpat" else ["libc.so.6"],
        }
        before[key] = {"sha256": digest(elf(b"old-" + key.encode()))}
    source = {
        "schema": "pamolive.expat-source-rebuild/4",
        "local_backports": copy.deepcopy(expat.LOCAL_BACKPORT_PROOF),
        "new_advisory_backports": copy.deepcopy(expat.NEW_ADVISORY_PROOF),
        "utf16_boundary_backport": copy.deepcopy(expat.UTF16_BOUNDARY_PROOF),
        "short_read_backport": copy.deepcopy(expat.SHORT_READ_PROOF),
        "fixed4_admitted": False,
        "new_advisories_admitted": False,
        "tests": ["build/check", "buildw/tests/check"],
        "full_CXX_suite_claimed": False,
        "local_build_attestation": False,
        "packages": [
            {
                "package": name,
                "version": "2.10.0-1+pamolive5",
                "sha256": digest(SYNTHETIC_PACKAGES[name]),
                "bytes": len(SYNTHETIC_PACKAGES[name]),
            }
            for name in ("libexpat1", "libexpat1-dev")
        ],
    }
    proof = {
        expat.PATHS[0]: before,
        expat.PATHS[1]: active,
        expat.PATHS[2]: {
            "optimization": {"policy": "xml-local-no-pgo-v1"},
            "expat_header_sha256": digest(SYNTHETIC_HEADERS["/usr/include/expat.h"]),
            "expat_config_sha256": digest(
                SYNTHETIC_HEADERS["/usr/include/x86_64-linux-gnu/expat_config.h"]
            ),
            "modules": {
                key: {"new_sha256": digest(elf(key.encode()))}
                for key in expat.MODULES
            },
        },
        expat.PATHS[3]: source,
        expat.PATHS[4]: {"metadata_equal": True, "base_origin_attested": False},
        expat.PATHS[5]: {
            "schema": "pamolive.expat-runtime/2",
            "package_version": "2.10.0-1+pamolive5",
            "cases": list(expat.PYTHON_CASES),
            "fixed4_admitted": False,
        },
        expat.PATHS[6]: {
            "local_backports": copy.deepcopy(expat.LOCAL_BACKPORT_PROOF),
            "new_advisory_backports": copy.deepcopy(expat.NEW_ADVISORY_PROOF),
            "utf16_boundary_backport": copy.deepcopy(expat.UTF16_BOUNDARY_PROOF),
            "short_read_backport": copy.deepcopy(expat.SHORT_READ_PROOF),
            "equal_source_hashes": dict(expat.SOURCE_AUDIT_HASHES),
            "overflow_checks": "source only; no huge trigger executed",
            "crypto_or_runtime_proved": False,
        },
        expat.PATHS[7]: {
            "schema": "pamolive.expat-sanitizer/4",
            "local_backports": copy.deepcopy(expat.LOCAL_BACKPORT_PROOF),
            "new_advisory_backports": copy.deepcopy(expat.NEW_ADVISORY_PROOF),
            "utf16_boundary_backport": copy.deepcopy(expat.UTF16_BOUNDARY_PROOF),
            "short_read_backport": copy.deepcopy(expat.SHORT_READ_PROOF),
            "test_only_source_delta": "two actual-local size_t static assertions",
            "UBSan": True,
            "full_huge_attribute_trigger_executed": False,
            "installed_in_runtime": False,
            "fixed4_admitted": False,
            "new_advisories_admitted": False,
        },
        expat.PATHS[8]: {
            "native_fixture": True,
            "wide_exported_C_regression": True,
            "wide_CXX_exported_ABI_smoke": True,
            "full_CXX_suite_claimed": False,
            "python_cases": list(expat.PYTHON_CASES),
            "cpython_stdlib": ["test_pyexpat", "test_xml_etree", "test_xml_etree_c"],
            "fixed4_admitted": False,
            "remaining": [
                "full upstream narrow/wide logs",
                "ABI comparison",
                "UBSan source build on bounded attribute corpus",
                "exact-image inventory/new scan and consumers",
            ],
        },
    }
    if mutate:
        mutate(proof, files)
    for package, path in expat.PACKAGE_FILES.items():
        files[path] = SYNTHETIC_PACKAGES[package]
    for name, value in proof.items():
        files[name] = (
            (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
            if name in expat.PATHS[6:9] else json.dumps(value).encode()
        )
    files[expat.PATHS[-1]] = (
        b"Package: libexpat1\nSource: expat\nStatus: install ok installed\n"
        b"Architecture: amd64\nVersion: 2.10.0-1+pamolive5\n\n"
    )
    if mutate_files:
        mutate_files(files)
    layers = [*extra_layers, tar_bytes(files)]
    config = {
        "os": "linux",
        "architecture": "amd64",
        "config": {
            "Env": expat.RUNTIME_ENV,
            "User": "root",
            "WorkingDir": "/app",
            "Cmd": ["python", "deploy/runtime.py"],
            "ExposedPorts": {"8000/tcp": {}},
            "Healthcheck": {
                "Test": [
                    "CMD-SHELL",
                    'python -c "import urllib.request; '
                    "urllib.request.urlopen('http://localhost:8000/health/', timeout=4)\"",
                ],
                "Interval": 20_000_000_000,
                "Timeout": 5_000_000_000,
                "StartPeriod": 20_000_000_000,
            },
        },
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + digest(raw) for raw in layers]},
    }
    if revision is not None:
        config["config"]["Labels"] = {
            "org.opencontainers.image.source": image.SOURCE,
            "org.opencontainers.image.revision": revision,
            "io.pamolive.source.license": "AGPL-3.0-or-later",
        }
    config_raw = json.dumps(config).encode()
    outer = {"config.json": config_raw}
    outer.update({f"{i}/layer.tar": raw for i, raw in enumerate(layers)})
    outer["manifest.json"] = json.dumps(
        [{"Config": "config.json", "RepoTags": ["pamolive-platform:ci"],
          "Layers": [f"{i}/layer.tar" for i in range(len(layers))]}]
    ).encode()
    return tar_bytes(outer), "sha256:" + digest(config_raw)


class ExpatProductTests(unittest.TestCase):
    def test_package_export_cli_in_isolated_python_with_synthetic_packages(self):
        script = (
            Path(__file__).resolve().parents[1] / "deploy/expat-remediation/export_package_data.py"
        )
        version = "2.10.0-1+pamolive5"
        packages = {
            "runtime": (f"libexpat1_{version}_amd64.deb", b"synthetic runtime package"),
            "sdk": (f"libexpat1-dev_{version}_amd64.deb", b"synthetic sdk package"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder, (name, body) in packages.items():
                target = root / folder
                target.mkdir()
                (target / name).write_bytes(body)
            output = root / "packages.tar"
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-S", str(script), str(root), str(output)],
                cwd=root, capture_output=True, timeout=15, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            with tarfile.open(output, mode="r:") as archive:
                rows = [(member.name, archive.extractfile(member).read()) for member in archive]
            self.assertEqual(rows, [value for value in packages.values()])

    def test_compare_attestation_is_scoped_to_main_and_cannot_release(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/expat4-linux-qualification.yml").read_text(
            encoding="utf-8"
        )
        compare = workflow.split("  expat4-compare:\n", 1)[1].split(
            "  expat4-attest-compare:\n", 1
        )[0]
        attestation = workflow.split("  expat4-attest-compare:\n", 1)[1]
        self.assertIn("artifact_id: ${{ steps.upload.outputs.artifact-id }}", compare)
        self.assertIn("artifact_digest: ${{ steps.upload.outputs.artifact-digest }}", compare)
        self.assertNotIn("id-token: write", compare)
        self.assertIn("github.event_name == 'workflow_dispatch'", attestation)
        self.assertIn("github.ref == 'refs/heads/main'", attestation)
        self.assertIn("needs: [expat4-linux, expat4-independent, expat4-compare]", attestation)
        self.assertIn("id-token: write", attestation)
        self.assertIn("attestations: write", attestation)
        self.assertIn("artifact-metadata: write", attestation)
        self.assertIn("run.get('id') == int(os.environ['GITHUB_RUN_ID'])", attestation)
        self.assertIn("row.get('digest') == os.environ['COMPARE_DIGEST']", attestation)
        self.assertIn("sha256sum \"$ZIP_PATH\"", attestation)
        self.assertIn("actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6", attestation)
        self.assertIn("subject-path: ${{ runner.temp }}/expat4-byte-compare-", attestation)
        self.assertIn("attest_package_subjects.py", attestation)
        self.assertIn("verify_package_attestation.py", attestation)
        self.assertIn("expat-package-byte-observation/v1", attestation)
        self.assertIn("subject-path: ${{ runner.temp }}/expat4-package-attest-", attestation)
        for key in ("product_qualified=true", "fixed4_admitted=true",
                    "publication_authorized=true", "VEX"):
            self.assertNotIn(key, attestation)

    def test_package_export_workflow_contract_on_host(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/expat4-linux-qualification.yml").read_text(
            encoding="utf-8"
        )
        checksums = (root / "deploy/expat-remediation/source-checksums.sha256").read_bytes()
        self.assertIn(f"SOURCE_LIST_SHA256: {digest(checksums)}", workflow)
        self.assertIn("id: packages", workflow)
        self.assertIn("verify_package_export.py", workflow)
        self.assertIn('"$EVIDENCE/native-evidence.tar" "$EVIDENCE/package-export.json"', workflow)
        self.assertIn("${{ env.EVIDENCE }}/package-export.json", workflow)
        self.assertEqual(workflow.count(f"SOURCE_LIST_SHA256: {digest(checksums)}"), 4)
        for marker in (
            "expat4-independent:", "expat4-compare:",
            "needs: [expat4-linux, expat4-independent]",
            "steps.upload.outputs.artifact-id", "steps.upload.outputs.artifact-digest",
            "--network none", "--read-only --cpus 2 --memory 6g",
            "--pids-limit 128", "/expat-packages:rw,exec,nosuid,nodev,size=2g,mode=0700",
            "--pre-mounted-private-tmpfs", "sudo -n mount -t tmpfs",
            "size=32m,mode=0700", "full-packages.txt",
            "sha256sum \"$CHECK/$side.zip\"",
            "compare_independent.py", "--max-filesize",
        ):
            self.assertIn(marker, workflow)
        for key in ("product_qualified", "fixed4_admitted", "publication_authorized"):
            self.assertNotIn(f"{key}=true", workflow)
        by_name = {
            name: sha for sha, name in (
                line.split("  ", 1) for line in checksums.decode("ascii").splitlines()
            )
        }
        for name in (
            "build_debian.py", "run_pure.py", "test_os_release.py",
            "compare_independent.py", "test_compare_independent.py",
            "causal_probe.py", "test_causal_probe.py",
            "attest_package_subjects.py", "verify_package_attestation.py",
            "test_attest_package_subjects.py",
            "freeze_container_outputs.py", "test_freeze_container_outputs.py",
            "common.py", "wide_test_port.py", "test_wide_test_port.py",
            "test_common_local_tool.py", "expat_141596_oracle.c",
            "test_oracle_141596.py",
        ):
            path = root / "deploy/expat-remediation" / name
            self.assertEqual(by_name[f"deploy/expat-remediation/{name}"],
                             digest(path.read_bytes()))

    def test_reviewed_public_expat_manifest_pins_match_baseline(self):
        root = Path(__file__).resolve().parents[1]
        manifest_sha = digest(
            (root / "deploy/expat-remediation/source-checksums.sha256").read_bytes()
        )
        reviewed_sha = hashlib.sha1(manifest_sha.encode("ascii")).hexdigest()
        baseline = json.loads((root / ".secrets.baseline").read_bytes())
        for name, line, count in (
            ("expat-137992-native-oracle.yml", 25, 1),
            ("expat4-linux-qualification.yml", 28, 4),
        ):
            with self.subTest(workflow=name):
                path = f".github/workflows/{name}"
                workflow = (root / path).read_text(encoding="utf-8")
                self.assertEqual(workflow.count(f"SOURCE_LIST_SHA256: {manifest_sha}"), count)
                rows = [row for row in baseline["results"][path]
                        if row["line_number"] == line]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["type"], "Hex High Entropy String")
                self.assertEqual(rows[0]["hashed_secret"], reviewed_sha)
                self.assertIs(rows[0]["is_secret"], False)

    def test_independent_failure_diagnostics_and_cleanup_contract(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/expat4-linux-qualification.yml").read_text(
            encoding="utf-8"
        )
        build = workflow.split("- name: Rebuild offline with bounded private mounts", 1)[1]
        build = build.split("- name: Remove only the acknowledged independent container", 1)[0]
        cleanup = workflow.split("- name: Remove only the acknowledged independent container", 1)[1]
        cleanup = cleanup.split("- name: Freeze independent outputs only after", 1)[0]
        self.assertIn('"$EVIDENCE/independent.log" 2>&1 || status=$?', build)
        self.assertIn('test "$status" -eq 0', build)
        self.assertLess(build.index('"build_succeeded":false'), build.index('test "$status" -eq 0'))
        self.assertIn('"log_over_budget":%s', build)
        self.assertIn('"$owner" = "$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT|$GITHUB_SHA"', cleanup)
        self.assertLess(cleanup.index('"$owner" ='), cleanup.index('docker container rm --force'))
        self.assertLess(cleanup.index('docker container rm --force'),
                        cleanup.index('test "$oom" = false'))
        self.assertNotIn("= 'false|0' || unknown", cleanup)
        self.assertIn('--mount "type=bind,source=$SCRATCH,target=/independent"', build)
        self.assertNotIn('--mount "type=bind,source=$EVIDENCE', workflow)
        self.assertIn('source=$AUTH_WORK,target=/authentication', workflow)
        self.assertIn('size=64m,mode=0700,uid=$(id -u),gid=$(id -g),nosuid,nodev,noexec',
                      workflow)
        self.assertIn('pamolive-expat4-auth-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT', workflow)
        self.assertIn('sudo -n umount "$AUTH_WORK"', workflow)
        auth = workflow.split("- name: Replay pure guards then authenticate", 1)[1]
        auth = auth.split("- name: Remove only the acknowledged authentication container", 1)[0]
        self.assertNotIn('cp "$AUTH_WORK/', auth)
        self.assertNotIn('tar --exclude=', workflow)
        self.assertIn('authentication "$AUTH_WORK" "$EVIDENCE"', workflow)
        self.assertLess(workflow.index('docker container rm --force "$cid"'),
                        workflow.index('authentication "$AUTH_WORK" "$EVIDENCE"'))
        self.assertLess(workflow.index('Freeze independent outputs only after'),
                        workflow.index('name: expat4-independent-${{ github.sha }}'))
        self.assertIn("cap=12582912", workflow)
        for name in ("independent.log", "build-status.json", "cleanup.json",
                     "snapshot.json", "authentication-snapshot.json"):
            self.assertIn(f"${{{{ env.EVIDENCE }}}}/{name}", workflow)

    def test_isolated_snapshot_cli_imports_without_pythonpath(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "deploy/expat-remediation/freeze_container_outputs.py"
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-S", str(script), "invalid", "x", "y"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("freeze_mode", result.stderr)
        self.assertNotIn("ModuleNotFoundError", result.stderr)

    def test_snapshot_diagnostic_numeric_changes_never_publish_paths_or_targets(self):
        name = "/PRIVATE-PATH/PRIVATE-FILENAME"
        row = {
            "type": 0o120000,
            "mode": 0o777,
            "uid": 0,
            "gid": 0,
            "target": "PRIVATE-SYMLINK-TARGET",
        }
        after = {**row, "mode": 0o700, "uid": 1000, "target": "CHANGED-PRIVATE-TARGET"}
        before_map, after_map = {name: row}, {name: after}
        previous, following = copy.deepcopy(before_map), copy.deepcopy(after_map)
        diagnostic = snapshot.difference_diagnostic(before_map, after_map)
        encoded = json.dumps(diagnostic)
        self.assertNotIn("PRIVATE", encoded)
        self.assertEqual(before_map, previous)
        self.assertEqual(after_map, following)
        record = diagnostic["records"][0]
        self.assertEqual(record["path_sha256"], hashlib.sha256(name.encode()).hexdigest())
        self.assertEqual(record["path_label"], "other")
        self.assertEqual(record["changed_fields"], ["mode", "target", "uid"])
        self.assertEqual(record["before_numeric"]["uid"], 0)
        self.assertEqual(record["after_numeric"]["uid"], 1000)
        self.assertNotIn("target", record["before_numeric"])
        self.assertFalse(diagnostic["operational_GO"])

    def test_snapshot_main_emits_bounded_diagnostic_before_the_original_refusal(self):
        original = {"/": {"type": 0o40000, "mode": 0o755, "uid": 0, "gid": 0}}
        changed = {"/": {"type": 0o40000, "mode": 0o700, "uid": 0, "gid": 0}}
        output = self.root / "must-not-exist.json"
        public = io.StringIO()
        with (
            patch.object(snapshot, "metadata", side_effect=[original, changed]),
            patch("sys.stdout", public),
            self.assertRaisesRegex(ValueError, "snapshot_metadata_changed"),
        ):
            snapshot.main(["source", "target", str(output)])
        raw = public.getvalue().encode()
        self.assertLessEqual(len(raw), 16384 + 1)
        diagnostic = json.loads(raw)
        self.assertEqual(diagnostic["records"][0]["path_label"], "root")
        self.assertEqual(diagnostic["records"][0]["changed_fields"], ["mode"])
        self.assertFalse(output.exists())

    def test_snapshot_diagnostic_caps_unknown_shape_and_added_removed_records(self):
        row = {"type": 0o100000, "mode": 0o644, "uid": 0, "gid": 0, "bytes": 4}
        before = {"/PRIVATE/removed-" + str(i): row for i in range(40)}
        after = {"/PRIVATE/added": {**row, "uid": True}}
        result = snapshot.difference_diagnostic(before, after)
        self.assertEqual(result["changed_entries"], 41)
        self.assertEqual(len(result["records"]), 24)
        self.assertTrue(result["records_truncated"])
        self.assertFalse(result["input_shape_ok"])
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertLessEqual(len(json.dumps(result).encode()), 16384)
        self.assertEqual(result["records"][0]["change"], "added")
        self.assertIsNone(result["records"][0]["after_numeric"]["uid"])
        for before, after in (
            (None, {}),
            ({"relative": row}, {}),
            ({"/" + str(i): row for i in range(snapshot.LIMIT + 1)}, {}),
        ):
            self.assertFalse(snapshot.difference_diagnostic(before, after)["input_shape_ok"])

    def test_snapshot_diagnostic_failure_never_heals_or_changes_the_original_guard(self):
        first = {"/": {"type": 0o40000, "mode": 0o755, "uid": 0, "gid": 0}}
        second = {"/": {"type": 0o40000, "mode": 0o700, "uid": 0, "gid": 0}}

        def broken_sink(value):
            raise RuntimeError("PRIVATE-DIAGNOSTIC-IO-FAILURE")

        with (
            patch.object(snapshot, "metadata", side_effect=[first, second]),
            self.assertRaisesRegex(ValueError, "snapshot_metadata_changed"),
        ):
            snapshot.compare("source", "target", diagnostic_sink=broken_sink)
        with (
            patch.object(snapshot, "metadata", side_effect=[first, first]),
            patch("sys.stdout", io.StringIO()) as stdout,
        ):
            value = snapshot.compare("source", "target", diagnostic_sink=broken_sink)
        self.assertTrue(value["metadata_equal"])
        self.assertEqual(stdout.getvalue(), "")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def examine(self, raw, image_id, *, reviewed_rebuild=False):
        path = self.root / "image.tar"
        path.write_bytes(raw)
        return expat.examine(path, image_id, reviewed_rebuild=reviewed_rebuild)

    def reviewed_fixture(self):
        raw, image_id = fixture()
        ordinary = self.examine(raw, image_id)
        pins = patch.multiple(
            expat,
            REVIEWED_ACTIVE_ELF={k: v["sha256"] for k, v in ordinary["active"].items()},
            REVIEWED_OLD_ELF=set(ordinary["old_ELF_hashes_absent_all_layers"]),
            REVIEWED_REBUILD_SHA256=digest(gate.canonical(ordinary["source_rebuild"]).encode()),
            REVIEWED_PACKAGE_PINS={
                package: (len(body), digest(body))
                for package, body in SYNTHETIC_PACKAGES.items()
            },
        )
        return raw, image_id, ordinary, pins

    def test_reviewed_binding_keeps_report_schemas_and_confirms_exact_bytes(self):
        raw, image_id, ordinary, pins = self.reviewed_fixture()
        with pins:
            reviewed = self.examine(raw, image_id, reviewed_rebuild=True)
        self.assertEqual(reviewed, ordinary)
        self.assertEqual(set(reviewed["embedded_packages"]), set(expat.PACKAGE_FILES))
        self.assertEqual(reviewed["schema"], "pamolive.expat-product-image/3")
        self.assertEqual(reviewed["source_rebuild"]["schema"], "pamolive.expat-source-rebuild/4")
        self.assertFalse(reviewed["fixed4_admitted"])
        self.assertFalse(reviewed["product_qualified"])

    def test_product_graph_embeds_both_exact_source_builder_packages(self):
        dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(
            encoding="utf-8"
        )
        for package, path in expat.PACKAGE_FILES.items():
            folder = "runtime" if package == "libexpat1" else "sdk"
            name = Path(path).name
            self.assertIn(
                f"COPY --from=expat-source-builder /expat-packages/{folder}/{name} "
                f"{Path(path).parent.as_posix()}/",
                dockerfile,
            )

    def test_package_missing_substituted_and_ambiguous_namespaces_fail(self):
        runtime = expat.PACKAGE_FILES["libexpat1"]
        sdk = expat.PACKAGE_FILES["libexpat1-dev"]
        cases = (
            (lambda files: files.pop(runtime), "expat_package_namespace"),
            (lambda files: files.__setitem__(sdk, b"other SDK package"),
             "expat_package_declared_bytes"),
            (lambda files: files.__setitem__(runtime, ("symlink", Path(sdk).name)),
             "expat_package_file"),
            (lambda files: files.__setitem__(
                expat.PREFIX + "packages/sdk/unreviewed.deb", b"extra"
            ), "expat_package_namespace"),
        )
        for change, reason in cases:
            with self.subTest(reason=reason):
                raw, image_id = fixture(mutate_files=change)
                with self.assertRaisesRegex(gate.ScanPolicyError, reason):
                    self.examine(raw, image_id)

    def test_self_consistent_package_replacement_fails_external_review_pin(self):
        _, _, _, pins = self.reviewed_fixture()
        replacement = b"different public runtime package bytes"

        def change_source(proof, _):
            row = proof[expat.PATHS[3]]["packages"][0]
            row["sha256"] = digest(replacement)
            row["bytes"] = len(replacement)

        def change_package(files):
            files[expat.PACKAGE_FILES["libexpat1"]] = replacement

        raw, image_id = fixture(mutate=change_source, mutate_files=change_package)
        with self.assertRaisesRegex(ValueError, "deb_magic"):
            self.examine(raw, image_id)
        with pins, self.assertRaisesRegex(gate.ScanPolicyError, "expat_reviewed_package_bytes"):
            self.examine(raw, image_id, reviewed_rebuild=True)

    def test_reviewed_rebuild_refuses_self_consistent_replacements(self):
        _, _, _, pins = self.reviewed_fixture()

        def change_library(proof, files):
            row = proof[expat.PATHS[1]]["libexpat.so.1"]
            replacement = elf(b"synthetic-replacement")
            files[row["target"]] = replacement
            row["sha256"] = digest(replacement)

        def change_target(proof, files):
            row = proof[expat.PATHS[1]]["libexpat.so.1"]
            new_target = row["alias"] + ".13.2"
            files[new_target] = files.pop(row["target"])
            files[row["alias"]] = ("symlink", Path(new_target).name)
            row["target"] = new_target

        cases = (
            (change_library, "expat_reviewed_ELF", "deb_runtime_elf_bytes"),
            (change_target, "expat_reviewed_target", "deb_runtime_elf_bytes"),
            (lambda proof, _: proof[expat.PATHS[0]]["pyexpat"].update(sha256="b" * 64),
             "expat_reviewed_old_ELF", None),
        )
        with pins:
            for mutate, reason, ordinary_reason in cases:
                with self.subTest(reason=reason):
                    raw, image_id = fixture(mutate=mutate)
                    if ordinary_reason:
                        with self.assertRaisesRegex(ValueError, ordinary_reason):
                            self.examine(raw, image_id)
                    else:
                        self.examine(raw, image_id)
                    with self.assertRaisesRegex(gate.ScanPolicyError, reason):
                        self.examine(raw, image_id, reviewed_rebuild=True)

    def test_reviewed_rebuild_requires_exact_installed_source_scope(self):
        _, _, _, pins = self.reviewed_fixture()
        status = expat.PATHS[-1]
        cases = (
            lambda files: files[status].replace(b"Source: expat", b"Source: fake-xml"),
            lambda files: files[status] + (
                b"Package: libexpat1-dev\nSource: expat\nStatus: install ok installed\n"
                b"Architecture: amd64\nVersion: 2.10.0-1+pamolive5\n\n"
            ),
        )
        with pins:
            for change in cases:
                with self.subTest(change=change):
                    raw, image_id = fixture(mutate_files=lambda files: files.update(
                        {status: change(files)}
                    ))
                    self.examine(raw, image_id)
                    with self.assertRaisesRegex(gate.ScanPolicyError, "expat_reviewed_dpkg_source"):
                        self.examine(raw, image_id, reviewed_rebuild=True)

    def test_expat_sbom_binding_refuses_archive_hash_projection_and_graph_changes(self):
        from tests import test_native_sbom as existing

        raw, image_id, report, pins = self.reviewed_fixture()
        native = existing.NativeSbomTests()
        native.setUp()
        report_hash = digest(expat.report_bytes(report))
        combined = sbom.merge(
            native.app,
            native.manifest,
            native.report,
            image_digest=image_id,
            image_digest_kind="image_config",
            input_hashes={**native.hashes, "expat": report_hash},
            expat_report=report,
        )
        archive_path = self.root / "image.tar"
        archive_sha = digest(raw)
        with pins:
            verified = gate.verify_expat_binding(archive_path, image_id, archive_sha, combined)
            self.assertEqual(verified, {
                "image_id": image_id,
                "archive_sha256": archive_sha,
                "report_sha256": report_hash,
                "authorizes_exception": False,
            })
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_rebuild_archive"):
                gate.verify_expat_binding(archive_path, image_id, "0" * 64, combined)

            stale = copy.deepcopy(combined)
            for prop in stale["metadata"]["properties"]:
                if prop["name"] == "pamolive:sbom:expat-input-sha256":
                    prop["value"] = "0" * 64
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_sbom_binding"):
                gate.verify_expat_binding(archive_path, image_id, archive_sha, stale)

            duplicate = copy.deepcopy(combined)
            duplicate["metadata"]["component"] = {"name": "nested", "components": [
                {"name": "alternate", "purl": "pkg:deb/debian/libexpat1@old"},
            ]}
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_sbom_components"):
                gate.verify_expat_binding(archive_path, image_id, archive_sha, duplicate)

            detached = copy.deepcopy(combined)
            image_edge = next(row for row in detached["dependencies"]
                              if row["ref"].startswith(sbom.PREFIX + "image:"))
            image_edge["dependsOn"].remove(sbom.PREFIX + "expat:2.10.0")
            with self.assertRaisesRegex(gate.ScanPolicyError, "expat_sbom_components"):
                gate.verify_expat_binding(archive_path, image_id, archive_sha, detached)

    def test_same_archive_hash_and_active_bytes_are_bound(self):
        raw, image_id = fixture()
        result = self.examine(raw, image_id)
        self.assertEqual(result["archive_sha256"], digest(raw))
        self.assertEqual(result["image_id"], image_id)
        self.assertEqual(len(result["old_ELF_hashes_absent_all_layers"]), 4)
        self.assertEqual(set(result["embedded_receipts_sha256"]), {
            "source-audit.json", "sanitizer.json", "qualification.json"
        })
        self.assertFalse(result["fixed4_admitted"])
        self.assertFalse(result["product_qualified"])

    def test_embedded_receipts_missing_or_mutated_refuse(self):
        mutations = (
            (lambda proof, _: proof.pop(expat.PATHS[6]), "expat_receipt_missing"),
            (lambda proof, _: proof.pop(expat.PATHS[7]), "expat_receipt_missing"),
            (lambda proof, _: proof.pop(expat.PATHS[8]), "expat_receipt_missing"),
            (lambda proof, _: proof[expat.PATHS[6]]["equal_source_hashes"].update(
                {"Changes": "0" * 64}), "expat_source_audit_receipt"),
            (lambda proof, _: proof[expat.PATHS[6]]["new_advisory_backports"].update(
                {"advisories_admitted": True}), "expat_source_audit_receipt"),
            (lambda proof, _: proof[expat.PATHS[6]]["utf16_boundary_backport"].update(
                {"post_sha256": "0" * 64}), "expat_source_audit_receipt"),
            (lambda proof, _: proof[expat.PATHS[6]]["short_read_backport"].update(
                {"post_sha256": "0" * 64}), "expat_source_audit_receipt"),
            (lambda proof, _: proof[expat.PATHS[6]].update(crypto_or_runtime_proved=0),
                "expat_source_audit_receipt"),
            (lambda proof, _: proof[expat.PATHS[7]].update(UBSan=False),
                "expat_sanitizer_receipt"),
            (lambda proof, _: proof[expat.PATHS[7]].update(UBSan=1),
                "expat_sanitizer_receipt"),
            (lambda proof, _: proof[expat.PATHS[7]]["utf16_boundary_backport"].update(
                {"product_qualified": True}), "expat_sanitizer_receipt"),
            (lambda proof, _: proof[expat.PATHS[7]]["short_read_backport"].update(
                {"product_qualified": True}), "expat_sanitizer_receipt"),
            (lambda proof, _: proof[expat.PATHS[8]].update(native_fixture=False),
                "expat_qualification_receipt"),
            (lambda proof, _: proof[expat.PATHS[8]].update(native_fixture=1),
                "expat_qualification_receipt"),
            (lambda proof, _: proof[expat.PATHS[5]].update(cases=[]),
                "expat_receipt_lineage"),
        )
        for mutate, error in mutations:
            with self.subTest(error=error, mutate=mutate):
                raw, image_id = fixture(mutate=mutate)
                with self.assertRaisesRegex(ValueError, error):
                    self.examine(raw, image_id)

    def test_embedded_receipt_byte_mutation_refuses(self):
        for name in expat.PATHS[6:9]:
            with self.subTest(name=name):
                raw, image_id = fixture(mutate_files=lambda files: files.update({
                    name: files[name].replace(b"  ", b" ")
                }))
                with self.assertRaisesRegex(ValueError, "expat_receipt_encoding"):
                    self.examine(raw, image_id)

    def test_replaced_dso_and_competing_alias_refuse_with_receipts_intact(self):
        changes = (
            (lambda _, files: files.update({
                "/usr/lib/x86_64-linux-gnu/libexpat.so.1.13.1": elf(b"replaced")
            }), "expat_active_bytes"),
            (lambda _, files: files.update({
                "/usr/lib/x86_64-linux-gnu/libexpat.so.1": ("symlink", "other.so")
            }), "expat_provider_alias"),
            (lambda _, files: files.update({
                "/opt/alternate/libexpat.so.1.13.1": elf(b"competing")
            }), "expat_other_physical_provider"),
        )
        for mutate, error in changes:
            with self.subTest(error=error, mutate=mutate):
                raw, image_id = fixture(mutate=mutate)
                with self.assertRaisesRegex(ValueError, error):
                    self.examine(raw, image_id)

    def test_old_hidden_ELF_refuses_before_logical_overwrite(self):
        hidden = tar_bytes({expat.MODULES["pyexpat"]: elf(b"old-pyexpat")})
        raw, image_id = fixture([hidden])
        with self.assertRaisesRegex(ValueError, "forbidden_physical_elf"):
            self.examine(raw, image_id)

    def test_extra_physical_provider_refuses_even_if_name_would_be_removed(self):
        hidden = tar_bytes({"/old/libexpat.so.1.9.3": elf(b"different-old-provider")})
        raw, image_id = fixture([hidden])
        with self.assertRaisesRegex(ValueError, "expat_other_physical_provider"):
            self.examine(raw, image_id)

    def test_mismatched_config_or_active_hash_refuses(self):
        raw, image_id = fixture()
        with self.assertRaisesRegex(ValueError, "expat_configuration_changed"):
            self.examine(raw, "sha256:" + "0" * 64)
        raw, image_id = fixture(
            mutate=lambda proof, _: proof[expat.PATHS[1]]["pyexpat"].update(sha256="c" * 64)
        )
        with self.assertRaisesRegex(ValueError, "expat_active_bytes"):
            self.examine(raw, image_id)

    def test_duplicate_old_hashes_wrong_policy_and_snapshot_refuse(self):
        changes = (
            lambda p, _: p[expat.PATHS[0]].update(
                {key: {"sha256": "0" * 64} for key in expat.KEYS}
            ),
            lambda p, _: p[expat.PATHS[2]]["optimization"].update(policy="automatic"),
            lambda p, _: p[expat.PATHS[4]].update(metadata_equal=False),
            lambda p, _: p[expat.PATHS[5]].update(fixed4_admitted=True),
        )
        for mutate in changes:
            with self.subTest(mutate=mutate):
                raw, image_id = fixture(mutate=mutate)
                with self.assertRaises(ValueError):
                    self.examine(raw, image_id)

    def test_current_reader_refuses_historical_v1_and_mutated_local_proof(self):
        changes = (
            lambda proof, _: proof[expat.PATHS[3]].pop("schema"),
            lambda proof, _: proof[expat.PATHS[3]].update(
                schema="pamolive.expat-source-rebuild/2"
            ),
            lambda proof, _: proof[expat.PATHS[3]].update(
                schema="pamolive.expat-source-rebuild/3"
            ),
            lambda proof, _: proof[expat.PATHS[3]]["local_backports"].update(
                upstream_signature_covers_local_changes=True
            ),
            lambda proof, _: proof[expat.PATHS[3]]["local_backports"].update(fixed4_admitted=0),
            lambda proof, _: proof[expat.PATHS[3]]["local_backports"]["patches"].update(
                {"CVE-2026-124317.patch": "0" * 64}
            ),
            lambda proof, _: proof[expat.PATHS[3]]["new_advisory_backports"].pop(
                "local_patches"
            ),
            lambda proof, _: proof[expat.PATHS[3]]["utf16_boundary_backport"].pop(
                "local_patch_sha256"
            ),
            lambda proof, _: proof[expat.PATHS[3]]["short_read_backport"].pop(
                "local_patch_sha256"
            ),
            lambda proof, _: proof[expat.PATHS[3]].update(new_advisories_admitted=True),
            lambda proof, _: proof[expat.PATHS[5]].update(schema="pamolive.expat-runtime/1"),
            lambda proof, _: proof[expat.PATHS[3]]["packages"][0].update(
                version="2.10.0-1+pamolive1"
            ),
        )
        for mutate in changes:
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                raw, image_id = fixture(mutate=mutate)
                self.examine(raw, image_id)

    def test_sbom_rejects_historical_v1_and_does_not_invent_upstream_version(self):
        raw, image_id = fixture()
        report = self.examine(raw, image_id)
        with self.assertRaises(ValueError):
            sbom.expat_components(
                report | {"schema": "pamolive.expat-product-image/1"}, image_id, "image_config"
            )
        components, _, _ = sbom.expat_components(report, image_id, "image_config")
        self.assertEqual(components[0]["purl"], "pkg:generic/expat@2.10.0")
        source = json.loads(components[0]["properties"][0]["value"])
        self.assertEqual(source["local_backports"]["local_package_version"], "2.10.0-1+pamolive2")
        self.assertEqual(
            source["new_advisory_backports"]["local_package_version"],
            "2.10.0-1+pamolive3",
        )
        self.assertEqual(
            source["utf16_boundary_backport"]["local_package_version"],
            "2.10.0-1+pamolive4",
        )
        self.assertFalse(source["local_backports"]["upstream_signature_covers_local_changes"])

    def test_archive_rewrite_between_passes_refuses(self):
        raw, image_id = fixture()
        path = self.root / "image.tar"
        path.write_bytes(raw)
        original, calls = gate.archive_facts, []

        def change(*args, **kwargs):
            result = original(*args, **kwargs)
            calls.append(True)
            if len(calls) == 1:
                path.write_bytes(raw[:-1] + b"X")
            return result

        with patch.object(gate, "archive_facts", side_effect=change):
            with self.assertRaisesRegex(ValueError, "expat_archive_changed"):
                expat.examine(path, image_id)

    def test_physical_hash_seam_default_unchanged_and_stream_matches_path(self):
        raw, _ = fixture()
        path = self.root / "image.tar"
        path.write_bytes(raw)
        a = gate.archive_facts(path, [{"kind": "elf_set"}])
        b = gate.archive_facts(None, [{"kind": "elf_set"}], archive_stream=io.BytesIO(raw))
        self.assertEqual(a, b)
        self.assertEqual(a.elf_set, b.elf_set)
        for values in (["bad"], [False], ["a" * 64] * 17):
            with self.assertRaisesRegex(ValueError, "forbidden_elf_hashes"):
                gate.archive_facts(path, [], forbidden_elf_sha256=values)

    def test_fd_hash_budget_matches_path_hash(self):
        path = self.root / "data"
        path.write_bytes(b"public")
        self.assertEqual(
            image.archive_hash(path), image.archive_hash(None, archive_stream=io.BytesIO(b"public"))
        )
        with patch.object(image, "MAX_ARCHIVE_SIZE", 3):
            with self.assertRaises(ValueError):
                image.archive_hash(None, archive_stream=io.BytesIO(b"oversize"))

    def test_snapshot_metadata_equal_and_mode_or_alias_drift_refuses(self):
        source, target = self.root / "source", self.root / "target"
        source.mkdir()
        (source / "public").write_bytes(b"data")
        shutil.copytree(source, target)
        self.assertTrue(snapshot.compare(source, target)["metadata_equal"])
        before = snapshot.metadata(source)
        after = copy.deepcopy(before)
        after["/public"]["uid"] += 1
        with patch.object(snapshot, "metadata", side_effect=[before, after]):
            with self.assertRaisesRegex(ValueError, "snapshot_metadata_changed"):
                snapshot.compare(source, target)
        after = copy.deepcopy(before)
        after["/public"]["mode"] ^= 0o020
        with patch.object(snapshot, "metadata", side_effect=[before, after]):
            with self.assertRaises(ValueError):
                snapshot.compare(source, target)

    def test_dpkg_types_duplicates_and_old_version_refuse(self):
        good = (
            b"Package: libexpat1\nStatus: install ok installed\n"
            b"Architecture: amd64\nVersion: 2.10.0-1+pamolive5\n\n"
        )
        expat.check_package(good)
        for bad in (
            good + good,
            good.replace(b"2.10.0", b"2.9.0"),
            good.replace(b"amd64", b"arm64"),
            good.replace(b"Version:", b"Status:"),
        ):
            with self.assertRaises(ValueError):
                expat.check_package(bad)

    def test_config_keeps_exact_ENV_roles_entrypoint_and_health(self):
        raw, _ = fixture()
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            config = json.loads(archive.extractfile("config.json").read())
        expat.check_config(config)
        for key, value in (
            ("Env", [*expat.RUNTIME_ENV, "LD_PRELOAD=evil"]),
            ("User", "1000"),
            ("Cmd", ["sh"]),
            ("Entrypoint", ["sh"]),
            ("WorkingDir", "/"),
        ):
            bad = copy.deepcopy(config)
            bad["config"][key] = value
            with self.assertRaises(ValueError):
                expat.check_config(bad)

    def test_sbom_component_graph_tied_to_actual_config_not_authority(self):
        raw, image_id = fixture()
        report = self.examine(raw, image_id)
        components, edges, roots = sbom.expat_components(report, image_id, "image_config")
        self.assertEqual(len(components), 5)
        refs = {row["bom-ref"] for row in components}
        self.assertTrue(set(roots) <= refs)
        self.assertTrue(all(set(row.get("dependsOn", [])) <= refs for row in edges))
        self.assertEqual(components[0]["version"], "2.10.0")
        manifest_path = (
            Path(__file__).resolve().parents[1] / "deploy/expat-remediation/materials.json"
        )
        source = next(
            row for row in json.loads(manifest_path.read_text())["files"]
            if row["name"] == "expat_2.10.0.orig.tar.gz"
        )
        reference = components[0]["externalReferences"][0]
        self.assertEqual(reference["url"], source["URL"])
        self.assertEqual(reference["hashes"][0]["content"], source["sha256"])
        for bad in (
            report | {"image_id": "sha256:" + "0" * 64},
            report | {"fixed4_admitted": True},
        ):
            with self.assertRaises(ValueError):
                sbom.expat_components(bad, image_id, "image_config")

    def test_sbom_full_merge_retains_native_graph_and_strict_schema(self):
        from tests import test_native_sbom as existing

        native = existing.NativeSbomTests()
        native.setUp()
        raw, image_id = fixture()
        report = self.examine(raw, image_id)
        result = sbom.merge(
            native.app,
            native.manifest,
            native.report,
            image_digest=image_id,
            image_digest_kind="image_config",
            input_hashes={**native.hashes, "expat": "e" * 64},
            expat_report=report,
        )
        # references() rejects the reserved native namespace in APPLICATION
        # input. The enriched output deliberately contains that namespace.
        sbom.validate_schema(result)
        refs = [row["bom-ref"] for row in result["components"] if "bom-ref" in row]
        image = result.get("metadata", {}).get("component", {})
        if "bom-ref" in image:
            refs.append(image["bom-ref"])
        self.assertEqual(len(refs), len(set(refs)))
        for edge in result["dependencies"]:
            self.assertIn(edge["ref"], refs)
            self.assertTrue(set(edge.get("dependsOn", [])) <= set(refs))
        self.assertEqual(
            result["components"][: len(native.app["components"])], native.app["components"]
        )
        self.assertEqual(
            result["dependencies"][: len(native.app["dependencies"])], native.app["dependencies"]
        )
        with self.assertRaisesRegex(sbom.SbomError, "reserved_bom_ref"):
            sbom.references(result)
        self.assertEqual(sum(c.get("name") == "expat" for c in result["components"]), 1)
        self.assertEqual(sum("cpe" in c for c in result["components"]), 2)

    def test_alias_search_override_and_wrong_DSO_need_refuse(self):
        changes = (
            lambda p, f: f.update(
                {"/usr/lib/x86_64-linux-gnu/libexpat.so.1": ("symlink", "/other")}
            ),
            lambda p, _: p[expat.PATHS[1]]["pyexpat"].update(rpath=["/tmp"]),
            lambda p, _: p[expat.PATHS[1]]["_elementtree"].update(needed=["libexpat.so.1"]),
        )
        for mutate in changes:
            with self.subTest(mutate=mutate):
                raw, image_id = fixture(mutate=mutate)
                with self.assertRaises(ValueError):
                    self.examine(raw, image_id)

    def test_snapshot_compares_image_roots_and_still_refuses_actual_proc_sys_mode_drift(self):
        directory = {"type": 16384, "mode": 0o755, "uid": 0, "gid": 0}
        source = {name: dict(directory) for name in ("/", "/proc", "/sys")}
        copied = copy.deepcopy(source)
        worker = copy.deepcopy(source)
        for name in ("/proc", "/sys"):
            worker[name]["mode"] = 0o555
        maps = {"source-image": source, "copied-image": copied, "live-worker": worker}
        with patch.object(snapshot, "metadata", side_effect=lambda name: maps[name]):
            # Reproduce the measured old subject mismatch without normalizing any mode.
            with self.assertRaisesRegex(ValueError, "snapshot_metadata_changed"):
                snapshot.compare("source-image", "live-worker")
            self.assertTrue(snapshot.compare("source-image", "copied-image")["metadata_equal"])
            for name in ("/proc", "/sys"):
                with self.subTest(path=name):
                    copied[name]["mode"] = 0o555
                    with self.assertRaisesRegex(ValueError, "snapshot_metadata_changed"):
                        snapshot.compare("source-image", "copied-image")
                    copied[name]["mode"] = 0o755

    def test_docker_product_uses_received_builders_both_modules_and_clean_final_root(self):
        docker = (Path(__file__).parents[1] / "Dockerfile").read_text(encoding="utf8")
        self.assertIn("--optimization-policy xml-local-no-pgo-v1", docker)
        self.assertEqual(docker.count("FROM scratch AS runtime-copy\n"), 1)
        runtime_copy = docker.split("FROM scratch AS runtime-copy\n")[1].split(
            "FROM runtime-build AS snapshot-check"
        )[0]
        self.assertIn("COPY --from=runtime-build / /", runtime_copy)
        copy_instructions = "\n".join(
            line
            for line in runtime_copy.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
        self.assertNotIn("--chown", copy_instructions)
        self.assertNotIn("--chmod", copy_instructions)
        self.assertFalse(any(line.startswith("RUN ") for line in copy_instructions.splitlines()))
        checking = docker.split("FROM runtime-build AS snapshot-check\n")[1].split(
            "FROM runtime-copy AS runtime"
        )[0]
        self.assertIn("--network=none", checking)
        self.assertIn(
            "--mount=from=runtime-build,source=/,target=/__pamolive_previous,ro", checking
        )
        self.assertIn(
            "--mount=from=runtime-copy,source=/,target=/__pamolive_candidate,ro", checking
        )
        self.assertIn(
            "expat_snapshot.py /__pamolive_previous /__pamolive_candidate "
            "/usr/share/pamolive/expat4/snapshot.json",
            checking,
        )
        self.assertNotIn("expat_snapshot.py /__pamolive_previous / ", checking)
        runtime = docker.split("FROM runtime-copy AS runtime\n")[1].split("FROM guacd-builder")[0]
        instructions = [
            line
            for line in runtime.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertEqual(
            instructions,
            [
                "COPY --from=snapshot-check /usr/share/pamolive/expat4/snapshot.json "
                "/usr/share/pamolive/expat4/snapshot.json"
            ],
        )
        for name in (
            "build_debian.py",
            "check_sanitizer.py",
            "source_audit.py",
            "abi_gate.py compare",
            "qualify_linux.py",
        ):
            self.assertIn(name, docker)
        self.assertIn("FROM expat-sdk AS freerdp-builder", docker)
        self.assertIn("FROM expat-sdk AS directory-builder", docker)
        self.assertIn("FROM runtime AS native-test", docker)
        self.assertIn("FROM runtime AS production", docker)


if __name__ == "__main__":
    unittest.main()
