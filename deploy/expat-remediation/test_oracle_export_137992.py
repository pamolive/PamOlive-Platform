"""Pure tests for the finite public evidence export."""

import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import oracle_export_137992 as exporter


def fixture(root):
    root = Path(root)
    for name in exporter.PUBLIC:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if name == "ORACLE-137992.json":
            value = {"schema": "pamolive.expat-137992-native-oracle/1",
                     "product_qualified": False, "advisory_admitted": False,
                     "growth": {"before": [16, 256], "after": [1, 1]}}
            body = json.dumps(value).encode()
        elif name == "authentication/AUTHENTICATED.json":
            body = json.dumps({
                "signatures": [{"purpose": purpose}
                               for purpose in ("debian", "expat", "python")],
                "trust": "Root-approved exact publisher keys and purposes; "
                         "not WOT/build attestation",
            }).encode()
        elif name.endswith("intent.json"):
            body = json.dumps({"state": "PENDING", "argv": ["/usr/bin/prlimit"],
                               "tool_sha256": "a" * 64}).encode()
        elif name.endswith("pid.json"):
            body = b'{"pid":123}'
        elif name.endswith("result.json"):
            body = json.dumps({"pid": 123, "returncode": 0, "reason": None,
                               "owned_child_reaped": True, "drains_complete": True,
                               "stdout_bytes": 0, "stderr_bytes": 0}).encode()
        elif name.endswith(("stdout", "stderr")):
            body = b""
        else:
            body = b"{}"
        path.write_bytes(body)


def failure_fixture(root, step="before-build/configure"):
    root = Path(root)
    folder = root / step
    folder.mkdir(parents=True, exist_ok=True)
    cpu = {"configure": 120, "build": 300, "compile": 60}[step.rsplit("/", 1)[1]]
    executable = {"configure": "/private/expat/configure", "build": "/usr/bin/make",
                  "compile": "/usr/bin/gcc"}[step.rsplit("/", 1)[1]]
    body = {
        "intent.json": json.dumps({
            "state": "PENDING", "argv": ["/usr/bin/prlimit", "--as=1073741824",
                                        f"--cpu={cpu}", "--", executable],
            "tool_sha256": "a" * 64,
        }).encode(),
        "pid.json": b'{"pid":123}',
        "result.json": json.dumps({
            "pid": 123, "returncode": 1, "reason": "nonzero_exit",
            "owned_child_reaped": True, "drains_complete": True,
            "stdout_bytes": 6, "stderr_bytes": 5,
        }).encode(),
        "stdout": b"check\n", "stderr": b"fail\n",
        "unknown.json": b'{"state":"UNKNOWN"}',
    }
    for name, raw in body.items():
        (folder / name).write_bytes(raw)
    return folder


def nonzero_member_padding(raw):
    changed = bytearray(raw)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        row = next(item for item in archive if item.size % 512)
    changed[row.offset_data + row.size] = 0x41
    return bytes(changed)


def changed_header_uid_with_valid_checksum(raw):
    changed = bytearray(raw)
    header = changed[:512]
    header[108:116] = b"0000001\0"
    header[148:156] = b" " * 8
    header[148:156] = f"{sum(header):06o}\0 ".encode("ascii")
    changed[:512] = header
    with tarfile.open(fileobj=io.BytesIO(changed), mode="r:") as archive:
        assert next(iter(archive)).uid == 1
    return bytes(changed)


class OracleExportTests(unittest.TestCase):
    def test_both_verifiers_refuse_member_padding_and_changed_valid_header(self):
        for label, setup, writer, verifier in (
            ("success", fixture, exporter.stream, exporter.verify_archive),
            ("failure", failure_fixture, exporter.stream_failure,
             exporter.verify_failure_archive),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                setup(root)
                output = io.BytesIO()
                writer(root, output)
                for mutation in (nonzero_member_padding,
                                 changed_header_uid_with_valid_checksum):
                    with self.subTest(mutation=mutation.__name__):
                        archive = root / "mutated.tar"
                        archive.write_bytes(mutation(output.getvalue()))
                        with self.assertRaisesRegex(ValueError, "canonical_tar"):
                            verifier(archive)

    def test_failure_verifier_matches_json_and_total_export_budgets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            failure_fixture(root)
            base = exporter.failure_payload(root)
            inflated_json = dict(base)
            inflated_json["FAILURE.json"] = b" " * (exporter.FAILURE_JSON_CAP + 1)
            archive = root / "oversize-json.tar"
            archive.write_bytes(exporter.canonical_tar(inflated_json))
            with self.assertRaisesRegex(ValueError, "oracle_failure_member"):
                exporter.verify_failure_archive(archive)

            inflated_total = dict(base)
            for step in ("before-build/configure", "before-build/build"):
                for stream in ("stdout", "stderr"):
                    inflated_total[step + "/" + stream] = (
                        b"x" * exporter.FAILURE_STREAM_CAP)
            archive.write_bytes(exporter.canonical_tar(inflated_total))
            with self.assertRaisesRegex(ValueError, "oracle_failure_budget"):
                exporter.verify_failure_archive(archive)

    def test_failed_configure_exports_only_bounded_H1_and_stays_nonproduct(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            failure_fixture(root)
            (root / "work").mkdir()
            (root / "work/private-source.c").write_bytes(b"not for export")
            output = io.BytesIO()
            exporter.stream_failure(root, output)
            archive = root / "failure.tar"
            archive.write_bytes(output.getvalue())
            with tarfile.open(fileobj=io.BytesIO(output.getvalue()), mode="r:") as tar:
                names = {row.name for row in tar.getmembers()}
                self.assertEqual(names, {"FAILURE.json", "PUBLIC-MANIFEST.json"}
                                 | {"before-build/configure/" + name
                                    for name in exporter.FAILURE_NAMES})
                self.assertNotIn("work/private-source.c", names)
            verified = exporter.verify_failure_archive(archive)
            self.assertEqual(verified["step"], "before-build/configure")
            self.assertEqual(verified["returncode"], 1)
            self.assertFalse(verified["product_qualified"])

    def test_failure_diagnostic_refuses_success_missing_oversize_or_ambiguous_H1(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folder = failure_fixture(root)
            result = folder / "result.json"
            result.write_bytes(result.read_bytes().replace(b'"returncode": 1',
                                                     b'"returncode": 0').replace(
                                                         b'"nonzero_exit"', b'null'))
            with self.assertRaisesRegex(ValueError, "oracle_failure_H1"):
                exporter.failure_payload(root)
            failure_fixture(root)
            (folder / "stderr").unlink()
            with self.assertRaises((FileNotFoundError, ValueError)):
                exporter.failure_payload(root)
            failure_fixture(root)
            (folder / "stdout").write_bytes(b"x" * (exporter.FAILURE_STREAM_CAP + 1))
            with self.assertRaises(ValueError):
                exporter.failure_payload(root)
            failure_fixture(root)
            failure_fixture(root, "after-build/configure")
            with self.assertRaisesRegex(ValueError, "oracle_failure_step_closure"):
                exporter.failure_payload(root)

    def test_failure_archive_rejects_trailing_or_extra_members(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            failure_fixture(root)
            output = io.BytesIO()
            exporter.stream_failure(root, output)
            archive = root / "trailing.tar"
            archive.write_bytes(output.getvalue() + b"private-after-end-marker")
            with self.assertRaisesRegex(ValueError, "oracle_failure_trailing_data"):
                exporter.verify_failure_archive(archive)
            changed = io.BytesIO(output.getvalue())
            with tarfile.open(fileobj=changed, mode="a") as tar:
                row = tarfile.TarInfo("work/private-source.c")
                row.size = 1
                tar.addfile(row, io.BytesIO(b"x"))
            archive.write_bytes(changed.getvalue())
            with self.assertRaisesRegex(ValueError, "oracle_failure_member"):
                exporter.verify_failure_archive(archive)

    def test_only_allowlisted_public_receipts_are_exported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture(root)
            private = root / "work" / "attacker-payload.xml"
            private.parent.mkdir()
            private.write_bytes(b"not for export")
            output = io.BytesIO()
            exporter.stream(root, output)
            with tarfile.open(fileobj=io.BytesIO(output.getvalue()), mode="r:") as tar:
                names = {row.name for row in tar.getmembers()}
                self.assertEqual(names, set(exporter.PUBLIC) | {"PUBLIC-MANIFEST.json"})
                self.assertNotIn("work/attacker-payload.xml", names)
                manifest = json.load(tar.extractfile("PUBLIC-MANIFEST.json"))
                self.assertFalse(manifest["private_sources_exported"])
            archive = root / "public.tar"
            archive.write_bytes(output.getvalue())
            self.assertEqual(exporter.verify_archive(archive)["files"],
                             len(exporter.PUBLIC))

    def test_missing_or_failed_H1_receipt_refuses_export(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture(root)
            path = root / "before-build" / "compile" / "result.json"
            path.write_bytes(path.read_bytes().replace(b'"returncode": 0',
                                                     b'"returncode": 1'))
            with self.assertRaisesRegex(ValueError, "oracle_export_H1"):
                exporter.collect(root)
            path.write_bytes(path.read_bytes().replace(b'"returncode": 1',
                                                     b'"returncode": false'))
            with self.assertRaisesRegex(ValueError, "oracle_export_H1"):
                exporter.collect(root)
            path.unlink()
            with self.assertRaises((FileNotFoundError, ValueError)):
                exporter.collect(root)

    def test_total_budget_and_admission_flags_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture(root)
            with mock.patch.object(exporter, "MAX_TOTAL", 16):
                with self.assertRaisesRegex(ValueError, "oracle_export_budget"):
                    exporter.collect(root)
            receipt = root / "ORACLE-137992.json"
            receipt.write_bytes(receipt.read_bytes().replace(b"false", b"true", 1))
            with self.assertRaisesRegex(ValueError, "oracle_export_receipt"):
                exporter.collect(root)

    def test_authentication_purposes_cannot_be_omitted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture(root)
            (root / "authentication/AUTHENTICATED.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "oracle_export_authentication"):
                exporter.collect(root)

    def test_archive_verifier_refuses_extra_member(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture(root)
            output = io.BytesIO()
            exporter.stream(root, output)
            changed = io.BytesIO(output.getvalue())
            with tarfile.open(fileobj=changed, mode="a") as tar:
                row = tarfile.TarInfo("work/private-source.c")
                row.size = 1
                tar.addfile(row, io.BytesIO(b"x"))
            archive = root / "changed.tar"
            archive.write_bytes(changed.getvalue())
            with self.assertRaisesRegex(ValueError, "oracle_export_member"):
                exporter.verify_archive(archive)

    def test_archive_verifier_refuses_hidden_trailing_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture(root)
            output = io.BytesIO()
            exporter.stream(root, output)
            archive = root / "trailing.tar"
            archive.write_bytes(output.getvalue() + b"private-after-end-marker")
            with self.assertRaisesRegex(ValueError, "oracle_export_trailing_data"):
                exporter.verify_archive(archive)

    def test_archive_verifier_replays_H1_and_growth_after_matching_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture(root)
            for name, changed, expected in (
                ("before-build/compile/result.json", b'{"pid":123,"returncode":1}',
                 "oracle_export_H1"),
                ("ORACLE-137992.json", json.dumps({
                    "schema": "pamolive.expat-137992-native-oracle/1",
                    "product_qualified": False, "advisory_admitted": False,
                    "growth": {"before": [16, 256], "after": [1, 2]},
                }).encode(), "oracle_export_receipt"),
                ("ORACLE-137992.json", json.dumps({
                    "schema": "pamolive.expat-137992-native-oracle/1",
                    "product_qualified": False, "advisory_admitted": False,
                    "growth": {"before": [16, 256], "after": [True, 1]},
                }).encode(), "oracle_export_receipt"),
            ):
                with self.subTest(name=name):
                    payload = exporter.collect(root)
                    payload.pop("PUBLIC-MANIFEST.json")
                    payload[name] = changed
                    manifest = {
                        "schema": "pamolive.expat-137992-public-export/1",
                        "private_sources_exported": False,
                        "product_qualified": False,
                        "files": {path: {"bytes": len(body), "sha256": exporter.sha(body)}
                                  for path, body in payload.items()},
                    }
                    payload["PUBLIC-MANIFEST.json"] = json.dumps(manifest).encode()
                    output = io.BytesIO()
                    with mock.patch.object(exporter, "collect", return_value=payload):
                        exporter.stream(root, output)
                    archive = root / "tampered.tar"
                    archive.write_bytes(output.getvalue())
                    with self.assertRaisesRegex(ValueError, expected):
                        exporter.verify_archive(archive)


if __name__ == "__main__":
    unittest.main()
