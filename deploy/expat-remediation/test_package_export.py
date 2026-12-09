"""Synthetic adversarial transport tests; no native build or private inputs."""

import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import export_package_data as producer  # noqa: E402 -- sibling import after fixed path bootstrap
import verify_package_export as verifier  # noqa: E402 -- sibling import after fixed path bootstrap


class PackageExportTests(unittest.TestCase):
    def setUp(self):
        self.bodies = {
            name: (b"runtime" if name.startswith("libexpat1_") else b"sdk") * 113
            for name in (
                f"libexpat1_{producer.LOCAL_VERSION}_amd64.deb",
                f"libexpat1-dev_{producer.LOCAL_VERSION}_amd64.deb",
            )
        }
        self.pins = {
            name: (len(body), hashlib.sha256(body).hexdigest())
            for name, body in self.bodies.items()
        }
        self.pin_patch = mock.patch.object(verifier, "PINS", self.pins)
        self.pin_patch.start()
        self.addCleanup(self.pin_patch.stop)

    def inner(self, *, rows=None, type_override=None, mode_override=None):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
            for name, body in (self.bodies if rows is None else rows).items():
                member = tarfile.TarInfo(name)
                member.mode = 0o644 if mode_override is None else mode_override
                member.size = len(body)
                if type_override and name == list(self.pins)[0]:
                    member.type = type_override
                    member.linkname = "../../outside"
                    member.size = 0
                    archive.addfile(member)
                else:
                    archive.addfile(member, io.BytesIO(body))
        return out.getvalue()

    @staticmethod
    def outer(inner, *, name="build/packages.tar", additional=None, link=False):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:") as archive:
            item = tarfile.TarInfo(name)
            if link:
                item.type = tarfile.SYMTYPE
                item.linkname = "../../outside"
                archive.addfile(item)
            else:
                item.size = len(inner)
                archive.addfile(item, io.BytesIO(inner))
            if additional:
                item = tarfile.TarInfo(additional)
                item.size = 1
                archive.addfile(item, io.BytesIO(b"x"))
        return out.getvalue()

    def test_exact_two_packages_only_and_no_causal_claim(self):
        outer = self.outer(self.inner())
        result = verifier.verify_evidence(outer)
        self.assertEqual([x["name"] for x in result["packages"]], list(self.pins))
        self.assertEqual(result["outer_archive_sha256"], hashlib.sha256(outer).hexdigest())
        self.assertEqual(result["archive_sha256"], hashlib.sha256(self.inner()).hexdigest())
        altered_outer = verifier.verify_evidence(
            self.outer(self.inner(), additional="build/debian.tar")
        )
        self.assertNotEqual(altered_outer["outer_archive_sha256"], result["outer_archive_sha256"])
        self.assertEqual(altered_outer["archive_sha256"], result["archive_sha256"])
        self.assertFalse(result["source_to_binary_proved"])
        self.assertFalse(result["product_qualified"])
        self.assertFalse(result["authorizes_exception"])

    def test_exporter_emits_canonical_public_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, folder in zip(self.pins, ("runtime", "sdk"), strict=True):
                target = root / folder
                target.mkdir()
                (target / name).write_bytes(self.bodies[name])
            output = root / "packages.tar"
            producer.export(root, output)
            self.assertEqual(output.read_bytes(), self.inner())
            verifier.verify_package_tar(output.read_bytes())

    def test_mutation_and_missing_package_refuse(self):
        for rows in (
            {next(iter(self.pins)): next(iter(self.bodies.values()))},
            {**self.bodies, "extra.deb": b"x"},
            {**self.bodies, next(iter(self.pins)): b"substituted"},
            {name.replace("amd64", "arm64"): body for name, body in self.bodies.items()},
        ):
            with self.subTest(rows=list(rows)), self.assertRaises(ValueError):
                verifier.verify_package_tar(self.inner(rows=rows))

    def test_links_and_noncanonical_header_refuse(self):
        for changed in (
            self.inner(type_override=tarfile.SYMTYPE),
            self.inner(type_override=tarfile.LNKTYPE),
            self.inner(mode_override=0o600),
        ):
            with self.assertRaises(ValueError):
                verifier.verify_package_tar(changed)
        with self.assertRaises(ValueError):
            verifier.verify_evidence(self.outer(self.inner(), link=True))

    def test_padding_and_trailing_bytes_refuse(self):
        raw = bytearray(self.inner())
        end = 512 + len(next(iter(self.bodies.values())))
        raw[end] = ord("A")
        with self.assertRaises(ValueError):
            verifier.verify_package_tar(bytes(raw))
        with self.assertRaises(ValueError):
            verifier.verify_package_tar(self.inner() + b"A" * 512)
        outer = bytearray(self.outer(self.inner()))
        outer[512 + len(self.inner())] = ord("A")
        with self.assertRaises(ValueError):
            verifier.verify_evidence(bytes(outer))

    def test_duplicate_or_extra_export_and_old_v3_refuse(self):
        raw = self.inner()
        for outer in (
            self.outer(raw, name="runtime/source-rebuild.json"),
            self.outer(raw, additional="build/packages.tar"),
            self.outer(raw, additional="build/packages-extra.tar"),
            self.outer(json.dumps({"schema": "pamolive.expat-source-rebuild/3",
                                   "packages": []}).encode()),
        ):
            with self.assertRaises((ValueError, tarfile.TarError)):
                verifier.verify_evidence(outer)

    def test_external_pins_not_builder_receipt(self):
        raw = self.inner()
        with mock.patch.object(verifier, "PINS", {
            name: (size, "0" * 64) for name, (size, _) in self.pins.items()
        }):
            with self.assertRaises(ValueError):
                verifier.verify_package_tar(raw)

    def test_builder_export_wiring_is_pinned(self):
        # This test also runs at /opt/expat4 in the prepared Linux container.
        # The GitHub workflow is intentionally outside that sealed context.
        dockerfile = (HERE / "Dockerfile.lab").read_text(encoding="utf-8")
        checksums = (HERE / "source-checksums.sha256").read_bytes()
        self.assertIn(
            "/opt/expat4/export_package_data.py /expat-packages /expat-proof/packages.tar",
            dockerfile,
        )
        self.assertIn("COPY --from=expat-builder /expat-proof/ /build/", dockerfile)
        pins = dict(line.split("  ", 1) for line in checksums.decode().splitlines())
        by_path = {path: sha for sha, path in pins.items()}
        required = {
            "deploy/expat-remediation/Dockerfile.lab",
            "deploy/expat-remediation/export_package_data.py",
            "deploy/expat-remediation/verify_package_export.py",
            "deploy/expat-remediation/test_package_export.py",
        }
        self.assertTrue(required <= set(by_path))
        for path in required - {"deploy/expat-remediation/test_package_export.py"}:
            actual = hashlib.sha256((HERE / Path(path).name).read_bytes()).hexdigest()
            self.assertEqual(actual, by_path[path])

    def test_builder_wiring_without_host_workflow(self):
        # Reproduce the prepared container's limited /opt/expat4 file view.
        with tempfile.TemporaryDirectory() as tmp:
            isolated = Path(tmp)
            for name in (
                "Dockerfile.lab", "source-checksums.sha256",
                "export_package_data.py", "verify_package_export.py",
            ):
                (isolated / name).write_bytes((HERE / name).read_bytes())
            with mock.patch.object(sys.modules[__name__], "HERE", isolated):
                self.test_builder_export_wiring_is_pinned()


if __name__ == "__main__":
    unittest.main()
