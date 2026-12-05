"""Bounded GCC binary *candidate* on an ephemeral public GitHub runner.

This never installs packages into PamOlive or grants image-scan authority.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import time
from email.parser import Parser
from pathlib import Path

REPO = "pamolive/PamOlive-Platform"
BRANCH = "refs/heads/agent/gcc14-102010-repro"
BASE = Path("qualification/gcc_102010")
SOURCE_HASHES = {
    "gcc-14_14.2.0-19+pamolive1.dsc": (
        "caef4e6b6db89cfe1cb45b037f0d9846440523a71845439a724a37e8998ce98c"
    ),
    "gcc-14_14.2.0-19+pamolive1.debian.tar.xz": (
        "5d2c1368d2c232279e68d4264b13606eb1eb60d7be2d3d2acb46bd2e0f3e438d"
    ),
    "gcc-14_14.2.0.orig.tar.gz": "e162a5ef3f0077ecae598c6556908d2ab80841532df3398072a96a6df6e6aa29",
}
PACKAGES = (
    "cpp-14",
    "cpp-14-x86-64-linux-gnu",
    "g++-14",
    "g++-14-x86-64-linux-gnu",
    "gcc-14",
    "gcc-14-base",
    "gcc-14-test-results",
    "gcc-14-x86-64-linux-gnu",
    "libasan8",
    "libcc1-0",
    "libgcc-s1",
    "libatomic1",
    "libgcc-14-dev",
    "libgomp1",
    "libhwasan0",
    "libitm1",
    "liblsan0",
    "libquadmath0",
    "libstdc++-14-dev",
    "libstdc++6",
    "libtsan2",
    "libubsan1",
)
VERSION = "14.2.0-19+pamolive1"


def valid_source_field(package: str, source: str) -> bool:
    # Debian omits Source when a binary package shares its source package name.
    return source in {"gcc-14", f"gcc-14 ({VERSION})"} or (package == "gcc-14" and source == "")


GIB = 1024**3
MAX_LOG = GIB
MAX_TEST_ARCHIVE = 512 * 1024 * 1024
MAX_PACKAGE_SET = 128 * 1024 * 1024
BUILD_SECONDS = 330 * 60
PREP_SECONDS = 10 * 60


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise RuntimeError(reason)


def run(
    args: list[str],
    *,
    log: Path | None = None,
    timeout: int = 60,
    reserve_paths: tuple[Path, ...] = (),
) -> str:
    if log is None:
        result = subprocess.run(args, check=True, text=True, capture_output=True, timeout=timeout)
        return result.stdout.strip()
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    written = 0
    error: list[str] = []

    def copy_output() -> None:
        nonlocal written
        try:
            with log.open("wb") as stream:
                while chunk := os.read(process.stdout.fileno(), 65536):
                    available = max(0, MAX_LOG - written)
                    stream.write(chunk[:available])
                    written += min(len(chunk), available)
                    if len(chunk) > available:
                        error.append("preparation_log_limit")
                        break
        except Exception as exc:
            error.append(f"preparation_log_error:{type(exc).__name__}")

    reader = threading.Thread(target=copy_output, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    while process.poll() is None and not error and time.monotonic() < deadline:
        if any(free_bytes(path) < 12 * GIB for path in reserve_paths):
            error.append("preparation_disk_reserve")
            break
        time.sleep(0.25)
    if process.poll() is None:
        process.kill()
    process.wait(timeout=10)
    reader.join(timeout=10)
    process.stdout.close()
    require(not reader.is_alive(), "preparation_log_reader_incomplete")
    require(not error, error[0] if error else "preparation_log_error")
    require(time.monotonic() < deadline, "preparation_timeout")
    require(process.returncode == 0, f"preparation_exit:{process.returncode}")
    return ""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def free_bytes(path: Path) -> int:
    return shutil.disk_usage(path).free


def mem_available() -> int:
    match = re.search(r"^MemAvailable:\s+(\d+) kB$", Path("/proc/meminfo").read_text(), re.M)
    require(match is not None, "meminfo")
    return int(match.group(1)) * 1024


def write_report(path: Path, report: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def source_context(revision: str, context: Path) -> None:
    paths = [
        BASE / "source-backport.Dockerfile",
        BASE / "source_backport.py",
        BASE / "debian-source.sha256",
        BASE / "debian-pbds-erase-if.diff",
        BASE / "standard-runner-candidate.Dockerfile",
        BASE / "standard-runner-candidate-inner.sh",
    ]
    archive = context.parent / "context.tar"
    with archive.open("wb") as stream:
        subprocess.run(
            ["git", "archive", revision, *(str(p).replace("\\", "/") for p in paths)],
            check=True,
            stdout=stream,
            timeout=30,
        )
    run(
        [
            "tar",
            "--extract",
            "--file",
            str(archive),
            "--directory",
            str(context),
            "--no-same-owner",
        ],
        timeout=30,
    )
    actual = {p.relative_to(context).as_posix() for p in context.rglob("*") if p.is_file()}
    require(actual == {p.as_posix() for p in paths}, "context_selection")
    require(not any(p.is_symlink() for p in context.rglob("*")), "context_symlink")


def verify_sources(source: Path) -> dict[str, str]:
    actual = {p.name for p in source.iterdir()}
    require(actual == set(SOURCE_HASHES), "source_file_set")
    for name, expected in SOURCE_HASHES.items():
        path = source / name
        require(path.is_file() and not path.is_symlink(), "source_file_type")
        require(sha256(path) == expected, f"source_hash:{name}")
    return SOURCE_HASHES.copy()


def inspect_container(cid: str, image_id: str, source: Path, work: Path) -> dict:
    value = json.loads(run(["docker", "inspect", cid], timeout=30))[0]
    cfg, host = value["Config"], value["HostConfig"]
    require(cfg["User"] == "1001:1001", "container_user")
    require(value["Image"] == image_id, "container_image")
    require(
        host["NetworkMode"] == "none" and not host["Privileged"], "container_network_or_privilege"
    )
    require(host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"], "container_rootfs_or_caps")
    require("no-new-privileges" in host["SecurityOpt"], "container_nnp")
    require(host["Memory"] == 12 * GIB and host["MemorySwap"] == 12 * GIB, "container_memory")
    require(
        host["NanoCpus"] == 2_000_000_000 and host["PidsLimit"] == 4096, "container_cpu_or_pids"
    )
    require(not host.get("Tmpfs"), "container_tmpfs")
    mounts = {(m.get("Type"), m["Destination"], m["Source"], m["RW"]) for m in value["Mounts"]}
    require(
        mounts
        == {
            ("bind", "/source", str(source), False),
            ("bind", "/work", str(work), True),
            ("bind", "/tmp", str(work / "tmp"), True),
            ("bind", "/var/tmp", str(work / "var_tmp"), True),
        },
        "container_mounts",
    )
    require(cfg["Cmd"] == ["/opt/pamolive-gcc-candidate/build.sh"], "container_command")
    return {
        "id": cid,
        "image_id": image_id,
        "user": cfg["User"],
        "network": host["NetworkMode"],
        "memory_bytes": host["Memory"],
        "cpus": 2,
        "pids_limit": host["PidsLimit"],
        "rootfs_readonly": True,
    }


def start_and_monitor(cid: str, evidence: Path, runner_temp: Path, docker_root: Path) -> dict:
    log_path = evidence / "build.log"
    stop_reason: list[str] = []
    log_limited = threading.Event()
    reader_errors: list[str] = []
    process = subprocess.Popen(
        ["docker", "start", "--attach", cid], stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )

    def drain() -> None:
        try:
            written = 0
            with log_path.open("wb") as stream:
                while chunk := os.read(process.stdout.fileno(), 65536):
                    available = max(0, MAX_LOG - written)
                    stream.write(chunk[:available])
                    written += min(len(chunk), available)
                    if len(chunk) > available:
                        log_limited.set()
        except Exception as error:
            reader_errors.append(f"{type(error).__name__}:{error}")

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    begin = time.monotonic()
    with (evidence / "resources.tsv").open("w", encoding="ascii") as resources:
        resources.write(
            "elapsed_s\tmem_available_bytes\trunner_free_bytes\tdocker_free_bytes\tlog_bytes\n"
        )
        while process.poll() is None:
            elapsed = int(time.monotonic() - begin)
            runner_free, docker_free = free_bytes(runner_temp), free_bytes(docker_root)
            log_bytes = log_path.stat().st_size if log_path.exists() else 0
            resources.write(
                f"{elapsed}\t{mem_available()}\t{runner_free}\t{docker_free}\t{log_bytes}\n"
            )
            resources.flush()
            if reader_errors:
                stop_reason.append("log_reader_error")
            elif log_limited.is_set():
                stop_reason.append("log_limit")
            elif min(runner_free, docker_free) < 12 * GIB:
                stop_reason.append("disk_reserve")
            elif elapsed >= BUILD_SECONDS:
                stop_reason.append("build_timeout")
            if stop_reason:
                subprocess.run(
                    ["docker", "stop", "--time", "30", cid],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=45,
                )
                break
            time.sleep(5)
    try:
        client_rc = process.wait(timeout=45)
    except subprocess.TimeoutExpired:
        process.kill()
        client_rc = process.wait(timeout=10)
        stop_reason.append("docker_client_timeout")
    reader.join(timeout=15)
    process.stdout.close()
    require(not reader.is_alive(), "log_reader_incomplete")
    require(not reader_errors, "log_reader_error")
    state = json.loads(run(["docker", "inspect", cid], timeout=30))[0]["State"]
    require(not state["Running"], "container_still_running")
    return {
        "client_rc": client_rc,
        "exit_code": state["ExitCode"],
        "oom_killed": state["OOMKilled"],
        "stop_reason": stop_reason,
        "elapsed_s": int(time.monotonic() - begin),
        "log_truncated": log_limited.is_set(),
    }


def regular_file(path: Path, *, max_size: int) -> bool:
    if not path.exists() or path.is_symlink():
        return False
    value = path.lstat()
    return stat.S_ISREG(value.st_mode) and value.st_nlink == 1 and 0 < value.st_size <= max_size


def link_evidence(source: Path, evidence: Path, *, max_size: int) -> None:
    require(regular_file(source, max_size=max_size), f"unsafe_evidence:{source.name}")
    require(not evidence.exists(), f"duplicate_evidence:{evidence.name}")
    os.link(source, evidence, follow_symlinks=False)
    value = evidence.lstat()
    require(
        stat.S_ISREG(value.st_mode)
        and value.st_nlink == 2
        and value.st_size == source.stat().st_size,
        f"evidence_link:{evidence.name}",
    )


def deb822(path: Path) -> dict[str, str]:
    require(regular_file(path, max_size=2 * 1024 * 1024), f"metadata_file:{path.name}")
    message = Parser().parsestr(path.read_text(encoding="utf-8"))
    require(not message.defects and not message.is_multipart(), f"metadata_format:{path.name}")
    for field in ("Source", "Version", "Architecture", "Checksums-Sha256"):
        require(len(message.get_all(field, [])) == 1, f"metadata_field:{field}")
    return {key: value for key, value in message.items()}


def checksum_rows(value: str) -> dict[str, tuple[str, int]]:
    rows = {}
    for line in value.splitlines():
        if not line.strip():
            continue
        pieces = line.split()
        require(len(pieces) == 3, "checksum_row")
        digest, size, name = pieces
        require(
            re.fullmatch(r"[0-9a-f]{64}", digest) is not None
            and size.isdecimal()
            and Path(name).name == name
            and name not in rows,
            "checksum_row_identity",
        )
        rows[name] = (digest, int(size))
    require(bool(rows), "checksum_rows_empty")
    return rows


def verify_build_metadata(work: Path, packages: list[dict]) -> dict:
    stem = f"gcc-14_{VERSION}_amd64"
    changes_path = work / f"{stem}.changes"
    buildinfo_path = work / f"{stem}.buildinfo"
    require({p.name for p in work.glob("*.changes")} == {changes_path.name}, "changes_set")
    require({p.name for p in work.glob("*.buildinfo")} == {buildinfo_path.name}, "buildinfo_set")
    changes, buildinfo = deb822(changes_path), deb822(buildinfo_path)
    for data in (changes, buildinfo):
        require(
            data.get("Source") == "gcc-14"
            and data.get("Version") == VERSION
            and data.get("Architecture") == "amd64",
            "metadata_identity",
        )
    require(buildinfo.get("Build-Architecture") == "amd64", "build_architecture")
    changes_hashes = checksum_rows(changes.get("Checksums-Sha256", ""))
    buildinfo_hashes = checksum_rows(buildinfo.get("Checksums-Sha256", ""))
    for package in packages:
        expected = (package["sha256"], package["size"])
        require(changes_hashes.get(package["path"]) == expected, "changes_package_hash")
        require(buildinfo_hashes.get(package["path"]) == expected, "buildinfo_package_hash")
    require(
        changes_hashes.get(buildinfo_path.name)
        == (sha256(buildinfo_path), buildinfo_path.stat().st_size),
        "changes_buildinfo_hash",
    )
    return {
        "changes": changes_path.name,
        "buildinfo": buildinfo_path.name,
        "checksums_sha256_verified": True,
    }


def collect(work: Path, evidence: Path, build: dict) -> dict:
    all_test_files = sorted(
        p for p in (work / "gcc-14-source").rglob("*") if p.suffix in {".sum", ".log"}
    )
    test_files = [p for p in all_test_files if regular_file(p, max_size=MAX_TEST_ARCHIVE)]
    total = sum(p.stat().st_size for p in test_files)
    sum_files = [path for path in test_files if path.suffix == ".sum"]
    tests: dict[str, object] = {
        "files": len(test_files),
        "sum_files": len(sum_files),
        "bytes": total,
        "archive_complete": total <= MAX_TEST_ARCHIVE and len(test_files) == len(all_test_files),
        "passes_observed": 0,
        "unexpected": 0,
    }
    if tests["archive_complete"] and test_files:
        with tarfile.open(evidence / "dejagnu-results.tar.gz", "w:gz") as archive:
            for path in test_files:
                archive.add(path, arcname=path.relative_to(work).as_posix(), recursive=False)
    for path in sum_files:
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                tests["passes_observed"] += line.startswith("PASS:")
                tests["unexpected"] += line.startswith(("FAIL:", "UNRESOLVED:", "XPASS:"))
    protocols = {}
    protocols_dir = evidence / "test-protocols"
    protocols_dir.mkdir(mode=0o700)
    for name in (
        "test-protocol",
        "test-protocol2",
        "raw-test-summary",
        "test-summary",
        "libstdc++-test-summary",
    ):
        path = work / "gcc-14-source" / name
        if regular_file(path, max_size=64 * 1024 * 1024):
            link_evidence(path, protocols_dir / name, max_size=64 * 1024 * 1024)
            protocols[name] = {"sha256": sha256(path), "size": path.stat().st_size}
    tests["protocols"] = protocols
    installed_logs = work / "gcc-14-source" / "installed-testlogs.tar"
    if regular_file(installed_logs, max_size=2 * GIB):
        link_evidence(
            installed_logs,
            protocols_dir / "installed-testlogs.tar",
            max_size=2 * GIB,
        )
        tests["installed_testlogs_tar"] = {
            "sha256": sha256(installed_logs),
            "size": installed_logs.stat().st_size,
        }
    else:
        tests["installed_testlogs_tar"] = None
    tests["coverage_verified"] = False
    packages = []
    for package in PACKAGES:
        path = work / f"{package}_{VERSION}_amd64.deb"
        if not regular_file(path, max_size=2 * GIB):
            continue
        fields = [
            run(["dpkg-deb", "-f", str(path), field], timeout=30)
            for field in ("Package", "Version", "Architecture", "Source", "Depends")
        ]
        packages.append(
            {
                "name": package,
                "path": path.name,
                "sha256": sha256(path),
                "size": path.stat().st_size,
                "fields": fields,
            }
        )
    valid_packages = (
        len(packages) == len(PACKAGES)
        and sum(package["size"] for package in packages) <= MAX_PACKAGE_SET
        and all(
            len(p["fields"]) == 5
            and p["fields"][:3] == [p["name"], VERSION, "amd64"]
            and valid_source_field(p["name"], p["fields"][3])
            for p in packages
        )
    )
    metadata: dict = {"checksums_sha256_verified": False}
    if valid_packages:
        try:
            metadata = verify_build_metadata(work, packages)
        except RuntimeError as error:
            metadata["reason"] = str(error)
    binaries_dir = evidence / "binaries"
    binaries_dir.mkdir(mode=0o700)
    package_build_completed = (
        build["client_rc"] == 0
        and build["exit_code"] == 0
        and not build["oom_killed"]
        and not build["stop_reason"]
        and not build["log_truncated"]
        and valid_packages
        and metadata["checksums_sha256_verified"]
    )
    if package_build_completed:
        for package in packages:
            path = work / package["path"]
            link_evidence(path, binaries_dir / path.name, max_size=2 * GIB)
        for name in (metadata["buildinfo"], metadata["changes"]):
            path = work / name
            link_evidence(path, binaries_dir / name, max_size=2 * 1024 * 1024)
    return {
        "packages": packages,
        "metadata": metadata,
        "tests": tests,
        "package_build_completed": package_build_completed,
        "binary_build_candidate": False,
    }


def main() -> int:
    env = os.environ
    require(
        env.get("GITHUB_REPOSITORY") == REPO and env.get("GITHUB_REF") == BRANCH, "wrong_ci_scope"
    )
    revision, run_id = env.get("GITHUB_SHA", ""), env.get("GITHUB_RUN_ID", "")
    require(
        re.fullmatch(r"[0-9a-f]{40}", revision) is not None and run_id.isdecimal(), "ci_identity"
    )
    runner_temp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    root = runner_temp / f"gcc14-candidate-{run_id}"
    require(not root.exists() and root.parent == runner_temp, "candidate_path")
    root.mkdir(mode=0o700)
    context, source, work, evidence = (
        root / name for name in ("context", "source", "work", "evidence")
    )
    for path in (context, source, work, evidence):
        path.mkdir(mode=0o700)
    report_path = evidence / "candidate-report.json"
    report: dict = {
        "schema": "pamolive.gcc-binary-lab-candidate/1",
        "revision": revision,
        "phase": "started",
        "binary_build_candidate": False,
        "authority": False,
        "abi_qualified": False,
        "dependency_closure_verified": False,
        "consumers_qualified": False,
        "image_scan_passed": False,
    }
    write_report(report_path, report)
    cid = ""
    try:
        require(run(["uname", "-m"]) == "x86_64" and os.cpu_count() >= 4, "host_arch_cpu")
        require(run(["id", "-u"]) == "1001" and run(["id", "-g"]) == "1001", "host_uid")
        require(
            mem_available() >= 14 * GIB and free_bytes(runner_temp) >= 75 * GIB,
            "host_initial_resources",
        )
        docker_root = Path(run(["docker", "info", "--format", "{{.DockerRootDir}}"], timeout=30))
        require(docker_root.is_dir() and free_bytes(docker_root) >= 75 * GIB, "docker_initial_disk")
        report["initial"] = {
            "cpus": os.cpu_count(),
            "mem_available": mem_available(),
            "runner_free": free_bytes(runner_temp),
            "docker_free": free_bytes(docker_root),
        }
        report["phase"] = "preparing"
        write_report(report_path, report)
        source_context(revision, context)
        prepare_begin = time.monotonic()
        run(
            [
                "docker",
                "build",
                "--platform",
                "linux/amd64",
                "--no-cache",
                "--progress=plain",
                "--target",
                "binary-candidate-input-export",
                "--output",
                f"type=local,dest={source}",
                "--file",
                str(context / BASE / "source-backport.Dockerfile"),
                str(context),
            ],
            log=evidence / "source-preparation.log",
            timeout=PREP_SECONDS,
            reserve_paths=(runner_temp, docker_root),
        )
        report["source_hashes"] = verify_sources(source)
        run(["sudo", "chown", "-R", "0:0", str(source)], timeout=30)
        for name in SOURCE_HASHES:
            run(["sudo", "chmod", "0444", str(source / name)], timeout=30)
        run(["sudo", "chmod", "0555", str(source)], timeout=30)
        image_tag = f"pamolive-gcc-candidate:{run_id}"
        remaining_prep = PREP_SECONDS - int(time.monotonic() - prepare_begin)
        require(remaining_prep >= 60, "preparation_timeout")
        run(
            [
                "docker",
                "build",
                "--platform",
                "linux/amd64",
                "--no-cache",
                "--progress=plain",
                "--tag",
                image_tag,
                "--file",
                str(context / BASE / "standard-runner-candidate.Dockerfile"),
                str(context),
            ],
            log=evidence / "builder-preparation.log",
            timeout=remaining_prep,
            reserve_paths=(runner_temp, docker_root),
        )
        image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", image_tag])
        report["postprepare"] = {
            "mem_available": mem_available(),
            "runner_free": free_bytes(runner_temp),
            "docker_free": free_bytes(docker_root),
        }
        write_report(report_path, report)
        require(
            report["postprepare"]["mem_available"] >= 13 * GIB
            and min(report["postprepare"]["runner_free"], report["postprepare"]["docker_free"])
            >= 60 * GIB,
            "host_postprepare_resources",
        )
        report["builder_image_id"] = image_id
        for temp_path in (work / "tmp", work / "var_tmp"):
            temp_path.mkdir(mode=0o700)
            value = temp_path.lstat()
            require(
                stat.S_ISDIR(value.st_mode)
                and value.st_uid == 1001
                and value.st_gid == 1001
                and stat.S_IMODE(value.st_mode) == 0o700,
                "temp_backing_permissions",
            )
        name = f"pamolive-gcc-candidate-{run_id}"
        cid = run(
            [
                "docker",
                "create",
                "--name",
                name,
                "--platform",
                "linux/amd64",
                "--user",
                "1001:1001",
                "--network",
                "none",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                "4096",
                "--memory",
                "12g",
                "--memory-swap",
                "12g",
                "--cpus",
                "2",
                "--read-only",
                "--mount",
                f"type=bind,src={source},dst=/source,readonly",
                "--mount",
                f"type=bind,src={work},dst=/work",
                "--mount",
                f"type=bind,src={work / 'tmp'},dst=/tmp",
                "--mount",
                f"type=bind,src={work / 'var_tmp'},dst=/var/tmp",
                "--env",
                "HOME=/work",
                "--env",
                "TMPDIR=/tmp",
                image_tag,
                "/opt/pamolive-gcc-candidate/build.sh",
            ],
            timeout=30,
        )
        report["container"] = inspect_container(cid, image_id, source, work)
        run(
            [
                "docker",
                "cp",
                f"{cid}:/opt/pamolive-gcc-candidate/apt-policy.txt",
                str(evidence / "apt-policy.txt"),
            ]
        )
        run(
            [
                "docker",
                "cp",
                f"{cid}:/opt/pamolive-gcc-candidate/installed-packages.tsv",
                str(evidence / "builder-packages.tsv"),
            ]
        )
        report["phase"] = "building"
        write_report(report_path, report)
        build = start_and_monitor(cid, evidence, runner_temp, docker_root)
        report["build"] = build
        report["collected"] = collect(work, evidence, build)
        report["binary_build_candidate"] = report["collected"]["binary_build_candidate"]
        report["phase"] = (
            "packages_built_unqualified"
            if report["collected"]["package_build_completed"]
            else "rejected"
        )
        write_report(report_path, report)
        return 0 if report["collected"]["package_build_completed"] else 1
    except Exception as error:  # evidence remains fail-closed and uploadable
        report["phase"] = "error"
        report["error"] = f"{type(error).__name__}:{error}"
        write_report(report_path, report)
        print(report["error"], file=sys.stderr)
        return 1
    finally:
        if cid:
            cleanup: dict[str, object] = {}
            for action, args in (
                ("stop", ["docker", "stop", "--time", "30", cid]),
                ("remove", ["docker", "rm", "--force", cid]),
            ):
                try:
                    result = subprocess.run(
                        args,
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=45,
                    )
                    cleanup[action] = result.returncode
                except Exception as error:
                    cleanup[action] = f"{type(error).__name__}:{error}"
            report["container_cleanup"] = cleanup
            write_report(report_path, report)


if __name__ == "__main__":
    raise SystemExit(main())
