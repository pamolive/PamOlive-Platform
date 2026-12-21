"""Pinned pure-Perl CPAN::Meta::YAML source must fail closed on changed bytes."""

import hashlib
import io
import json
import tarfile
import unittest

from deploy.perl_cpan_meta_yaml_source import verify_archive


def archive_with(module, *, metadata=None, module_name=None):
    raw = io.BytesIO()
    values = {
        "CPAN-Meta-YAML-0.021/META.json": json.dumps(
            metadata or {"name": "CPAN-Meta-YAML", "version": "0.021", "license": ["perl_5"]}
        ).encode(),
        module_name or "CPAN-Meta-YAML-0.021/lib/CPAN/Meta/YAML.pm": module,
    }
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for name, value in values.items():
            member = tarfile.TarInfo(name)
            member.size = len(value)
            archive.addfile(member, io.BytesIO(value))
    return raw.getvalue()


MODULE = (
    b"$CPAN::Meta::YAML::VERSION = '0.021';\n"
    b"$string =~ s/\\s+\\z//;\n"
)


class PerlCpanMetaYamlSourceTests(unittest.TestCase):
    def test_exact_pinned_source_is_accepted(self):
        raw = archive_with(MODULE)
        self.assertEqual(
            verify_archive(
                raw,
                archive_sha256=hashlib.sha256(raw).hexdigest(),
                module_sha256=hashlib.sha256(MODULE).hexdigest(),
            ),
            MODULE,
        )

    def test_archive_byte_change_is_refused(self):
        raw = archive_with(MODULE)
        with self.assertRaisesRegex(ValueError, "archive_digest"):
            verify_archive(raw + b"changed", archive_sha256=hashlib.sha256(raw).hexdigest())

    def test_wrong_module_bytes_are_refused_with_valid_archive_digest(self):
        changed = MODULE.replace(b"\\s+", b"\\s*")
        raw = archive_with(changed)
        with self.assertRaisesRegex(ValueError, "module_digest"):
            verify_archive(
                raw,
                archive_sha256=hashlib.sha256(raw).hexdigest(),
                module_sha256=hashlib.sha256(MODULE).hexdigest(),
            )

    def test_vulnerable_regex_is_refused_even_when_digest_matches(self):
        changed = MODULE.replace(b"\\s+", b"\\s*")
        raw = archive_with(changed)
        with self.assertRaisesRegex(ValueError, "module_digest"):
            verify_archive(
                raw,
                archive_sha256=hashlib.sha256(raw).hexdigest(),
                module_sha256=hashlib.sha256(changed).hexdigest(),
            )

    def test_distribution_identity_is_checked(self):
        raw = archive_with(MODULE, metadata={"name": "CPAN-Meta-YAML", "version": "0.020"})
        with self.assertRaisesRegex(ValueError, "metadata"):
            verify_archive(
                raw,
                archive_sha256=hashlib.sha256(raw).hexdigest(),
                module_sha256=hashlib.sha256(MODULE).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
