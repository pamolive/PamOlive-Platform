"""Exercise the two-build provenance comparison with synthetic evidence."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from qualification.python_native_provenance.compare_rebuilds import compare, digest


class RebuildComparisonTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.first = Path(temporary.name) / "first"
        self.second = Path(temporary.name) / "second"
        self.first.mkdir()
        self.second.mkdir()
        self.report(self.first, "first")
        self.report(self.second, "second")

    def report(
        self,
        directory,
        side,
        *,
        wrong_root=False,
        object_changed=False,
        extension_changed=False,
        header_changed=False,
    ):
        step = "first" if wrong_root else side
        cwd = f"/tmp/pamolive-native-{step}/pip-wheel-abc/package"
        tool = {"version": "14.2.0"}
        traces = []
        for index in range(12):
            source = f"source{index}.c"
            traces.append(
                {
                    "record": {
                        "kind": "compile",
                        "cwd": cwd,
                        "argv": ["/usr/bin/gcc", "-g", f"-ffile-prefix-map={cwd}=."],
                        "source": {"path": f"{cwd}/{source}", "sha256": digest(source.encode())},
                        "tool": tool,
                        "headers": [
                            {
                                "path": f"{cwd}/module.h",
                                "sha256": digest(b"changed" if header_changed else b"header"),
                                "size": 10,
                            }
                        ],
                        "output": {
                            "sha256": digest(
                                b"changed" if object_changed and not index else b"object"
                            )
                        },
                    }
                }
            )
        for index in range(3):
            traces.append(
                {
                    "record": {
                        "kind": "link",
                        "cwd": cwd,
                        "argv": ["-shared"],
                        "tool": tool,
                        "output": {"path": f"{cwd}/extension{index}.so"},
                        "load": [
                            {
                                "path": f"{cwd}/object{index}.o",
                                "sha256": digest(b"link"),
                                "size": 10,
                            }
                        ],
                    }
                }
            )
        observations = json.dumps(traces).encode()
        derived = json.dumps({"input_manifest_sha256": digest(b"manifest")}).encode()
        qualification = {
            "schema": "pamolive.python-native-provenance-lab/1",
            "product_image_measured": False,
            "policy_disposition": None,
            "compiler_calls": 15,
            "observations_sha256": digest(observations),
            "derived_manifest_sha256": digest(derived),
            "sdk_versions": ["gcc=14"],
            "extensions": {
                f"extension{index}.so": {
                    "sha256": digest(b"changed" if extension_changed and not index else b"elf"),
                    "size": 100,
                    "sources": [f"source{index}.c"],
                    "needed": ["libc.so.6"],
                }
                for index in range(3)
            },
        }
        (directory / "compiler-observations.json").write_bytes(observations)
        (directory / "derived-manifest.json").write_bytes(derived)
        (directory / "qualification.json").write_text(json.dumps(qualification), encoding="utf-8")

    def test_identical_outputs_from_distinct_roots(self):
        result = compare(self.first, self.second, "a" * 40)
        self.assertEqual(len(result["objects"]), 12)
        self.assertEqual(len(result["extensions"]), 3)
        self.assertIsNone(result["policy_disposition"])

    def test_same_root_cannot_qualify(self):
        self.report(self.second, "second", wrong_root=True)
        with self.assertRaisesRegex(ValueError, "build root did not vary"):
            compare(self.first, self.second, "a" * 40)

    def test_changed_outputs_cannot_qualify(self):
        for flag, field in (("object_changed", "objects"), ("extension_changed", "extensions")):
            with self.subTest(field=field):
                self.report(self.second, "second", **{flag: True})
                with self.assertRaisesRegex(ValueError, f"mismatch in {field}"):
                    compare(self.first, self.second, "a" * 40)

    def test_changed_header_cannot_qualify(self):
        self.report(self.second, "second", header_changed=True)
        with self.assertRaisesRegex(ValueError, "mismatch in objects"):
            compare(self.first, self.second, "a" * 40)

    def test_changed_trace_bytes_cannot_qualify(self):
        (self.second / "compiler-observations.json").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "compiler evidence digest mismatch"):
            compare(self.first, self.second, "a" * 40)
