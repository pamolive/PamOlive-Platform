"""Pinned pure-Perl source acquisition must fail closed on changed bytes."""

import hashlib
import io
import json
import tarfile
import unittest

from deploy.perl_module_load_source import verify_archive


def archive_with(module, *, metadata=None, module_name="Module-Load-0.40/lib/Module/Load.pm"):
    raw = io.BytesIO()
    values = {
        "Module-Load-0.40/META.json": json.dumps(
            metadata or {"name": "Module-Load", "version": "0.40", "license": ["perl_5"]}
        ).encode(),
        module_name: module,
    }
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for name, value in values.items():
            member = tarfile.TarInfo(name)
            member.size = len(value)
            archive.addfile(member, io.BytesIO(value))
    return raw.getvalue()


class PerlModuleLoadSourceTests(unittest.TestCase):
    def test_exact_pinned_source_is_accepted(self):
        module = b"our $VERSION = '0.40';\n1;\n"
        raw = archive_with(module)
        self.assertEqual(
            verify_archive(
                raw,
                archive_sha256=hashlib.sha256(raw).hexdigest(),
                module_sha256=hashlib.sha256(module).hexdigest(),
            ),
            module,
        )

    def test_archive_byte_change_is_refused(self):
        module = b"our $VERSION = '0.40';\n1;\n"
        raw = archive_with(module)
        with self.assertRaisesRegex(ValueError, "archive_digest"):
            verify_archive(raw + b"changed", archive_sha256=hashlib.sha256(raw).hexdigest())

    def test_wrong_module_bytes_are_refused_with_valid_archive_digest(self):
        expected = b"our $VERSION = '0.40';\n1;\n"
        changed = b"our $VERSION = '0.40';\n0;\n"
        raw = archive_with(changed)
        with self.assertRaisesRegex(ValueError, "module_digest"):
            verify_archive(
                raw,
                archive_sha256=hashlib.sha256(raw).hexdigest(),
                module_sha256=hashlib.sha256(expected).hexdigest(),
            )

    def test_distribution_identity_is_checked(self):
        module = b"our $VERSION = '0.40';\n1;\n"
        raw = archive_with(module, metadata={"name": "Module-Load", "version": "0.38"})
        with self.assertRaisesRegex(ValueError, "metadata"):
            verify_archive(
                raw,
                archive_sha256=hashlib.sha256(raw).hexdigest(),
                module_sha256=hashlib.sha256(module).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
