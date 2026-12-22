"""Synthetic PNG/JPEG contract for the test-only native color oracle."""

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

FIXTURES = Path(__file__).with_name("fixtures")
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests.fixtures.paint import PaintProof  # noqa: E402


class PaintProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = Path(sys.argv[-1]).resolve(strict=True)

    def check(self, data, expected, color=(187, 216, 88)):
        result = subprocess.run(
            [str(self.binary), *map(str, color)],
            input=data,
            capture_output=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, expected, result.stderr[:300])
        self.assertEqual(result.stdout, b"")

    def test_png_jpeg_and_color(self):
        for name in ("match.png", "match.jpg"):
            data = (FIXTURES / name).read_bytes()
            with self.subTest(name=name):
                self.check(data, 0)
                self.check(data, 1, (0, 0, 0))

    def test_pillow_maxcolors_rule(self):
        self.check((FIXTURES / "highcolors.png").read_bytes(), 1)

    def test_malformed_and_oversized_input(self):
        invalid = (
            b"", b"BMnot-png", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\x00",
            b"x" * (4 * 1024 * 1024 + 1),
        )
        for data in invalid:
            with self.subTest(length=len(data)):
                self.check(data, 2)

    def test_bad_color_arguments(self):
        for color in (("-1", "0", "0"), ("256", "0", "0"), ("a", "0", "0")):
            result = subprocess.run(
                [str(self.binary), *color], input=b"", capture_output=True, timeout=5, check=False
            )
            self.assertEqual(result.returncode, 2)

    def test_paint_proof_integration_and_fail_closed(self):
        with patch.dict("os.environ", {"PAMOLIVE_PAINT_PROOF_HELPER": str(self.binary)}):
            for name in ("match.png", "match.jpg"):
                proof = PaintProof()
                proof.image((FIXTURES / name).read_bytes())
                self.assertTrue(proof.matches, name)
            proof = PaintProof()
            proof.image((FIXTURES / "highcolors.png").read_bytes())
            self.assertFalse(proof.matches)
            for data in (b"", b"BMnot-an-image", b"x" * (4 * 1024 * 1024 + 1)):
                with self.subTest(length=len(data)), self.assertRaises(AssertionError):
                    PaintProof().image(data)
        with patch.dict("os.environ", {"PAMOLIVE_PAINT_PROOF_HELPER": "/missing/paint-probe"}):
            with self.assertRaises(AssertionError):
                PaintProof().image((FIXTURES / "match.png").read_bytes())


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
