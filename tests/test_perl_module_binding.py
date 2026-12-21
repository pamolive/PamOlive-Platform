"""Adversarial checks for the exact-image Perl diagnostic coverage binding."""

import copy
import json
import tempfile
from pathlib import Path
from unittest import TestCase

from deploy import perl_module_binding as binding

IMAGE = "sha256:" + "a" * 64
ARCHIVE = "b" * 64
ROOTS = ["/usr/share/perl5", "/etc/perl"]


def fixtures():
    metadata = {"schema": "pamolive.qualified-image/1", "image_id": IMAGE,
                "archive_sha256": ARCHIVE}
    policy = {
        "schema": "pamolive.image-scan-result.v1", "config_id": IMAGE,
        "input_sha256": {"archive": ARCHIVE},
        "targeted_module_final_observations": {
            "schema": "pamolive.exact-image-module-paths/2",
            "scope": "final_nodes_at_declared_image_paths_only",
            "declared_roots": ROOTS,
            "runtime_absence_proven": False, "authorizes_exception": False,
            "checks": [{"path": root + suffix, "status": "absent"}
                       for root in ROOTS for suffix in binding.SUFFIXES],
        },
        "perl_module_load_image_observation": {
            "schema": "pamolive.perl-module-load-exact-image-observation.v1",
            "scope": "final_archive_file_and_receipt_only",
            "image_config_id": IMAGE,
            "module_path": binding.MODULE_PATH,
            "module_sha256": binding.MODULE_SHA256,
            "module_matches_pinned_source": True,
            "receipt_matches_pinned_source": True,
            "expected_final_footprint_observed": True,
            "runtime_resolution_observed": False,
            "authorizes_exception": False,
        },
        "cpan_meta_yaml_image_observation": {
            "schema": "pamolive.cpan-meta-yaml-exact-image-observation.v1",
            "scope": "final_archive_file_and_receipt_only",
            "image_config_id": IMAGE,
            "module_path": binding.CPAN_META_YAML_PATH,
            "module_sha256": binding.CPAN_META_YAML_SHA256,
            "module_matches_pinned_source": True,
            "receipt_matches_pinned_source": True,
            "expected_final_footprint_observed": True,
            "runtime_resolution_observed": False,
            "authorizes_exception": False,
        },
    }
    runtime = {
        "schema": "pamolive.perl-module-runtime-observation.v1",
        "image_config_id": IMAGE, "archive_sha256": ARCHIVE,
        "inc_roots": list(reversed(ROOTS)), "inc_complete": True,
        "perl_health": True, "status_valid": True,
        "perl_env_override_names": [], "module_load": "present",
        "module_load_identity": {"path": binding.MODULE_PATH, "version": "0.40",
                                 "sha256": binding.MODULE_SHA256},
        "cpan_meta_yaml_identity": {"path": binding.CPAN_META_YAML_PATH,
                                    "version": "0.021",
                                    "sha256": binding.CPAN_META_YAML_SHA256},
        "runtime_mounts_assessed": False, "authorizes_exception": False,
    }
    return metadata, policy, runtime


class PerlModuleBindingTests(TestCase):
    def test_exact_coverage_binds_archive_config_and_observation_without_waiver(self):
        report = binding.bind(*fixtures())
        self.assertEqual(report["inc_roots"], 2)
        self.assertEqual(report["module_paths"], 8)
        self.assertTrue(report["path_coverage_complete"])
        self.assertFalse(report["authorizes_exception"])
        self.assertFalse(report["runtime_mounts_assessed"])
        self.assertTrue(report["module_load_matches_archive"])
        self.assertTrue(report["cpan_meta_yaml_matches_archive"])

    def test_wrong_archive_or_config_refused(self):
        for index, key in ((0, "archive_sha256"), (0, "image_id"),
                           (1, "config_id"), (2, "archive_sha256"),
                           (2, "image_config_id")):
            with self.subTest(index=index, key=key):
                inputs = list(copy.deepcopy(fixtures()))
                inputs[index][key] = "c" * 64
                with self.assertRaises(binding.BindingError):
                    binding.bind(*inputs)

    def test_incomplete_or_extra_inc_roots_refused(self):
        for roots in ([ROOTS[0]], ROOTS + ["/opt/perl"], [ROOTS[0], ROOTS[0]],
                      ["relative", ROOTS[1]], ["/../escape", ROOTS[1]]):
            with self.subTest(roots=roots):
                metadata, policy, runtime = copy.deepcopy(fixtures())
                runtime["inc_roots"] = roots
                with self.assertRaises(binding.BindingError):
                    binding.bind(metadata, policy, runtime)

    def test_missing_duplicate_or_unknown_path_refused(self):
        for edit in (lambda rows: rows.pop(),
                     lambda rows: rows.__setitem__(0, rows[1]),
                     lambda rows: rows[0].update(path="/opt/perl/Pod/Text.pm"),
                     lambda rows: rows[0].update(status="unknown")):
            metadata, policy, runtime = copy.deepcopy(fixtures())
            edit(policy["targeted_module_final_observations"]["checks"])
            with self.assertRaises(binding.BindingError):
                binding.bind(metadata, policy, runtime)

    def test_runtime_override_or_incomplete_probe_refused(self):
        for key, value in (("perl_env_override_names", ["PERL5LIB"]),
                           ("inc_complete", False), ("status_valid", False),
                           ("perl_health", False), ("authorizes_exception", True),
                           ("module_load", "absent")):
            metadata, policy, runtime = copy.deepcopy(fixtures())
            runtime[key] = value
            with self.assertRaises(binding.BindingError):
                binding.bind(metadata, policy, runtime)

    def test_module_replacement_or_receipt_mismatch_refused(self):
        for field, value in (("module_sha256", "c" * 64),
                             ("module_matches_pinned_source", False),
                             ("receipt_matches_pinned_source", False),
                             ("expected_final_footprint_observed", False),
                             ("image_config_id", "sha256:" + "c" * 64),
                             ("authorizes_exception", True)):
            with self.subTest(field=field):
                metadata, policy, runtime = copy.deepcopy(fixtures())
                policy["perl_module_load_image_observation"][field] = value
                with self.assertRaises(binding.BindingError):
                    binding.bind(metadata, policy, runtime)

    def test_cpan_replacement_receipt_or_runtime_mismatch_refused(self):
        for field, value in (("module_sha256", "c" * 64),
                             ("module_matches_pinned_source", False),
                             ("receipt_matches_pinned_source", False),
                             ("expected_final_footprint_observed", False),
                             ("image_config_id", "sha256:" + "c" * 64),
                             ("authorizes_exception", True)):
            with self.subTest(field=field):
                metadata, policy, runtime = copy.deepcopy(fixtures())
                policy["cpan_meta_yaml_image_observation"][field] = value
                with self.assertRaises(binding.BindingError):
                    binding.bind(metadata, policy, runtime)
        for field, value in (("path", "/tmp/YAML.pm"), ("version", "0.020"),
                             ("sha256", "d" * 64)):
            with self.subTest(field=field):
                metadata, policy, runtime = copy.deepcopy(fixtures())
                runtime["cpan_meta_yaml_identity"][field] = value
                with self.assertRaises(binding.BindingError):
                    binding.bind(metadata, policy, runtime)
        for field, value in (("path", "/tmp/Load.pm"), ("version", "0.39"),
                             ("sha256", "d" * 64)):
            with self.subTest(field=field):
                metadata, policy, runtime = copy.deepcopy(fixtures())
                runtime["module_load_identity"][field] = value
                with self.assertRaises(binding.BindingError):
                    binding.bind(metadata, policy, runtime)

    def test_policy_attempted_exception_refused(self):
        metadata, policy, runtime = copy.deepcopy(fixtures())
        policy["targeted_module_final_observations"]["authorizes_exception"] = True
        with self.assertRaises(binding.BindingError):
            binding.bind(metadata, policy, runtime)

    def test_duplicate_json_keys_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            path.write_text('{"schema":"a","schema":"b"}', encoding="ascii")
            with self.assertRaises(binding.BindingError):
                binding.read(path)

    def test_cli_writes_bounded_read_only_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = []
            for index, value in enumerate(fixtures()):
                path = root / f"input-{index}.json"
                path.write_text(json.dumps(value), encoding="ascii")
                inputs.append(str(path))
            output = root / "result.json"
            binding.main(["perl_module_binding", *inputs, str(output)])
            report = json.loads(output.read_text(encoding="ascii"))
            self.assertEqual(report["schema"], binding.SCHEMA)
            self.assertFalse(report["authorizes_exception"])
            with self.assertRaises(FileExistsError):
                binding.main(["perl_module_binding", *inputs, str(output)])

    def test_rejected_receipt_does_not_leave_empty_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            values = list(copy.deepcopy(fixtures()))
            values[2]["inc_roots"] = [ROOTS[0]]
            inputs = []
            for index, value in enumerate(values):
                path = root / f"input-{index}.json"
                path.write_text(json.dumps(value), encoding="ascii")
                inputs.append(str(path))
            output = root / "result.json"
            with self.assertRaises(binding.BindingError):
                binding.main(["perl_module_binding", *inputs, str(output)])
            self.assertFalse(output.exists())
