"""Pure tests for capped public host diagnostics."""

import io
import json
import tempfile
import unittest
from pathlib import Path

import cap_host_log_137992 as logs


class HostLogCapTests(unittest.TestCase):
    def test_short_log_is_preserved_exactly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            body = b"synthetic-diagnostic\n" * 100
            self.assertTrue(logs.capture(io.BytesIO(body), root / "log", root / "status", 65536))
            self.assertEqual((root / "log").read_bytes(), body)
            status = json.loads((root / "status").read_bytes())
            self.assertFalse(status["overflow"])
            self.assertEqual(status["retained_bytes"], len(body))
            self.assertEqual(status["omitted_bytes"], 0)

    def test_overflow_keeps_exact_cap_and_final_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cap = 65536
            body = b"a" * (cap + 100000) + b"FINAL-ERROR\n"
            self.assertFalse(logs.capture(io.BytesIO(body), root / "log", root / "status", cap))
            retained = (root / "log").read_bytes()
            status = json.loads((root / "status").read_bytes())
            self.assertEqual(len(retained), cap)
            self.assertEqual(retained[:status["head_bytes"]], body[:status["head_bytes"]])
            self.assertEqual(retained[-status["tail_bytes"]:], body[-status["tail_bytes"]:])
            self.assertTrue(retained.endswith(b"FINAL-ERROR\n"))
            self.assertEqual(status["omitted_bytes"], len(body) - cap)
            self.assertTrue(status["overflow"])

    def test_missing_budget_or_existing_output_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, "host_log_cap"):
                logs.capture(io.BytesIO(b"x"), root / "log", root / "status", 0)
            (root / "log").write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                logs.capture(io.BytesIO(b"x"), root / "log", root / "status", 65536)


if __name__ == "__main__":
    unittest.main()
