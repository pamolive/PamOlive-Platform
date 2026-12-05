"""Install a verified GCC candidate in a disposable, offline Trixie image.

This establishes an isolated APT dependency-closure result only. It does not
qualify GCC tests, ABI, native consumers, the product image, or a release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path

from qualification.gcc_102010 import verify_candidate_artifact as artifact
from qualification.gcc_102010 import verify_installed_closure as installed

DOCKERFILE = Path(__file__).with_name("install-closure.Dockerfile")
VERIFIER = Path(__file__).with_name("verify_installed_closure.py")
MAX_BUILD_LOG = 64 * 1024 * 1024


def require(value: bool, reason: str) -> None:
    if not value:
        raise ValueError(reason)


def run(command: list[str], *, timeout: int, log: Path | None = None) -> str:
    if log is None:
        result = subprocess.run(
            command, check=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    options = {}
    if os.name == "posix":

        def limit_file_size() -> None:
            import resource

            resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BUILD_LOG, MAX_BUILD_LOG))

        options["preexec_fn"] = limit_file_size
    with log.open("xb") as stream:
        process = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT, **options)
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                require(os.fstat(stream.fileno()).st_size <= MAX_BUILD_LOG, "build_log_limit")
                require(time.monotonic() <= deadline, "build_timeout")
                time.sleep(0.25)
            require(os.fstat(stream.fileno()).st_size <= MAX_BUILD_LOG, "build_log_limit")
            if process.returncode != 0:
                raise subprocess.CalledProcessError(process.returncode, command)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=30)
    return ""


def read_regular_status(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError("status_file") from error
    with os.fdopen(descriptor, "rb") as stream:
        value = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(value.st_mode) and 0 < value.st_size <= 32 * 1024 * 1024, "status_file"
        )
        raw = stream.read(value.st_size + 1)
        require(len(raw) == value.st_size, "status_changed")
        return raw


def check_installation(candidate: dict, installed_report: dict, image_id: str) -> dict:
    require(candidate.get("artifact_rechecked") is True, "artifact_not_verified")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is not None, "image_id")
    require(
        installed_report.get("schema") == "pamolive.gcc14-isolated-apt-closure/1",
        "installed_schema",
    )
    require(installed_report.get("installed_package_set_verified") is True, "installed_set")
    require(
        installed_report.get("installable_closure_verified") is False, "premature_install_authority"
    )
    require(installed_report.get("version") == installed.VERSION, "installed_version")
    require(
        set(installed_report.get("candidate_packages", [])) == set(installed.PACKAGES),
        "installed_packages",
    )
    require(
        {item["name"] for item in candidate["packages"]} == set(installed.PACKAGES),
        "artifact_packages",
    )
    return {
        "schema": "pamolive.gcc14-isolated-apt-closure-result/1",
        "revision": candidate["revision"],
        "github_archive_sha256": candidate["github_archive_sha256"],
        "builder_image_id": candidate["builder_image_id"],
        "candidate_packages": candidate["packages"],
        "installed_package_set": installed_report["candidate_packages"],
        "installed_dpkg_status_sha256": installed_report["dpkg_status_sha256"],
        "isolated_image_id": image_id,
        "dockerfile_sha256": hashlib.sha256(DOCKERFILE.read_bytes()).hexdigest(),
        "host_verifier_sha256": hashlib.sha256(VERIFIER.read_bytes()).hexdigest(),
        "signed_trixie_apt_and_offline_install": True,
        "isolated_apt_closure_verified": True,
        "gcc_tests_qualified": False,
        "abi_qualified": False,
        "consumers_qualified": False,
        "product_image_scan_passed": False,
        "release_authority": False,
    }


def verify(archive: Path, sha256: str, revision: str, output: Path, build_log: Path) -> dict:
    require(not output.exists() and not build_log.exists(), "existing_output")
    with artifact.verified_extract(archive, sha256, revision) as (root, candidate):
        require(
            set(root.iterdir()) == {root / "binaries", root / "candidate-report.json"},
            "context_set",
        )
        shutil.copyfile(DOCKERFILE, root / "install-closure.Dockerfile")
        image_path = root / "image-id.txt"
        run(
            [
                "docker",
                "build",
                "--pull",
                "--no-cache",
                "--platform",
                "linux/amd64",
                "--progress=plain",
                "--file",
                str(root / "install-closure.Dockerfile"),
                "--target",
                "isolated-install",
                "--iidfile",
                str(image_path),
                str(root),
            ],
            timeout=3600,
            log=build_log,
        )
        image_id = image_path.read_text(encoding="utf-8").strip()
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is not None, "image_id")
        container = run(
            [
                "docker",
                "create",
                "--network",
                "none",
                "--read-only",
                "--entrypoint",
                "/bin/true",
                image_id,
            ],
            timeout=60,
        )
        require(re.fullmatch(r"[0-9a-f]{64}", container) is not None, "container_id")
        try:
            status_path = root / "dpkg-status.raw"
            run(
                [
                    "docker",
                    "cp",
                    f"{container}:/var/lib/dpkg/status",
                    str(status_path),
                ],
                timeout=60,
            )
            installed_report = installed.inspect_status(read_regular_status(status_path))
            result = check_installation(candidate, installed_report, image_id)
        finally:
            run(["docker", "rm", container], timeout=60)
        output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--expected-archive-sha256", required=True)
    parser.add_argument("--expected-revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build-log", type=Path, required=True)
    args = parser.parse_args()
    verify(
        args.archive,
        args.expected_archive_sha256,
        args.expected_revision,
        args.output,
        args.build_log,
    )


if __name__ == "__main__":
    main()
