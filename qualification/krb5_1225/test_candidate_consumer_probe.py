"""Pure provider-binding tests for the isolated candidate consumer."""

import tempfile
import unittest
from pathlib import Path

from qualification.krb5_1225 import candidate_consumer_probe as probe
from qualification.krb5_1225 import source_review as source


class CandidateConsumerProbeTests(unittest.TestCase):
    def test_exact_candidate_providers_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            library_dir = root / "usr/lib/x86_64-linux-gnu"
            library_dir.mkdir(parents=True)
            libraries = {}
            providers = {}
            for key, package, filename, soname in (
                (
                    "gss_provider", "libgssapi-krb5-2",
                    "libgssapi_krb5.so.2.2", "libgssapi_krb5.so.2",
                ),
                ("krb5_provider", "libkrb5-3", "libkrb5.so.3.3", "libkrb5.so.3"),
            ):
                path = library_dir / filename
                raw = package.encode()
                path.write_bytes(raw)
                providers[key] = str(path)
                libraries[package] = {
                    "file": filename,
                    "soname": soname,
                    "file_sha256": source.sha(raw),
                }
            abi = {"libraries": libraries}
            probe.provider_check(providers, abi, root)
            altered = dict(providers)
            elsewhere = root / "elsewhere" / "libgssapi_krb5.so.2.2"
            elsewhere.parent.mkdir()
            elsewhere.write_bytes(b"not the candidate")
            altered["gss_provider"] = str(elsewhere)
            with self.assertRaisesRegex(ValueError, "candidate_provider_path"):
                probe.provider_check(altered, abi, root)
            (library_dir / "libkrb5.so.3.3").write_bytes(b"altered")
            with self.assertRaisesRegex(ValueError, "candidate_provider_bytes"):
                probe.provider_check(providers, abi, root)


if __name__ == "__main__":
    unittest.main()
