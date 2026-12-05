"""Bounded, synthetic GCC PBDS regression on two pinned Debian headers."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HEADER = Path("usr/include/c++/14/ext/pb_ds/detail/binary_heap_/erase_fn_imps.hpp")
MATERIALS = {
    "old": (
        "libstdc++-14-dev_14.2.0-19_amd64.deb",
        2375760,
        "4b962fac5f1af0bd8b1b3f97e0f47b9d8e9a79e88802143f00ebfbd78ad87a7b",
        "eba1a715a0b15b2df92a9a8c8e65ae6c584c0ad6f1f74526f0c38c0927b9a0e0",
    ),
    "fixed": (
        "libstdc++-14-dev_14.4.0-4_amd64.deb",
        2682360,
        "a897e975e88a17cc9cd2ef99038283d6adb4e67f52e0d17f39e03dd82676565c",
        "525b8274c3335ea1a80c6448be2946ae78d32ea3c427a8ee06e67367653ab30e",
    ),
}
BASE = "https://deb.debian.org/debian/pool/main/g/gcc-14/"
BEFORE = (
    b"      s_entry_allocator.deallocate(m_a_entries, m_actual_size);\n"
    b"      m_actual_size = new_size;\n"
    b"      resize_policy::notify_arbitrary(m_actual_size);\n"
)
AFTER = BEFORE.replace(
    b"      m_actual_size = new_size;\n",
    b"      m_a_entries = new_entries;\n      m_actual_size = new_size;\n",
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def acquire(destination):
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    for filename, size, digest, _ in MATERIALS.values():
        request = urllib.request.Request(
            BASE + filename, headers={"User-Agent": "PamOlive-source-qualification/1"}
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            require(
                response.status == 200 and int(response.headers.get("Content-Length", 0)) == size,
                "material_length",
            )
            raw = response.read(size + 1)
        require(len(raw) == size and sha(raw) == digest, "material_digest")
        (destination / filename).write_bytes(raw)
    print(json.dumps({"schema": "pamolive.gcc-102010-materials/1", "materials_verified": 2}))


def command(argv, *, cwd=None, timeout=60, env=None):
    result = subprocess.run(
        argv, cwd=cwd, env=env, capture_output=True, timeout=timeout, check=False
    )
    require(len(result.stdout) <= 131072 and len(result.stderr) <= 131072, "command_output_budget")
    return result


def reproduce(materials):
    compiler = command(["/usr/bin/g++-14", "-dumpfullversion"])
    require(compiler.returncode == 0 and compiler.stdout.strip() == b"14.2.0", "compiler_version")
    installed = command(["dpkg-query", "-W", "-f=${Version}", "libstdc++-14-dev"])
    require(
        installed.returncode == 0 and installed.stdout.strip() == b"14.2.0-19",
        "installed_header_version",
    )
    raw_headers = {}
    with tempfile.TemporaryDirectory(prefix="pamolive-gcc-102010-") as temp:
        work = Path(temp)
        for label, (filename, size, digest, header_digest) in MATERIALS.items():
            archive = materials / filename
            require(archive.is_file() and not archive.is_symlink(), "material_type")
            raw = archive.read_bytes()
            require(len(raw) == size and sha(raw) == digest, "material_digest")
            extracted = work / (label + "-deb")
            unpack = command(["dpkg-deb", "-x", str(archive), str(extracted)])
            require(unpack.returncode == 0, "material_unpack")
            source = extracted / HEADER
            require(source.is_file() and not source.is_symlink(), "header_type")
            header = source.read_bytes()
            require(sha(header) == header_digest, "header_digest")
            raw_headers[label] = header
            overlay = work / (label + "-overlay") / HEADER.relative_to("usr/include/c++/14")
            overlay.parent.mkdir(parents=True)
            overlay.write_bytes(header)
        require(raw_headers["old"].count(BEFORE) == 1, "old_patch_site")
        require(
            raw_headers["old"].replace(BEFORE, AFTER) == raw_headers["fixed"], "single_line_delta"
        )

        result = {}
        for label in MATERIALS:
            overlay_root = work / (label + "-overlay")
            header_path = overlay_root / HEADER.relative_to("usr/include/c++/14")
            binary = work / (label + "-probe")
            depfile = work / (label + ".d")
            build = command(
                [
                    "/usr/bin/g++-14",
                    "-std=c++17",
                    "-O1",
                    "-g",
                    "-fdiagnostics-color=never",
                    "-fsanitize=address",
                    "-fno-omit-frame-pointer",
                    "-I",
                    str(overlay_root),
                    "-MD",
                    "-MF",
                    str(depfile),
                    str(ROOT / "upstream_test.cc"),
                    "-o",
                    str(binary),
                ],
                timeout=120,
            )
            if build.returncode != 0:
                detail = build.stderr.decode("utf-8", "replace")[:2048]
                raise ValueError(f"compiler_failed: {detail}")
            require(depfile.is_file(), "compiler_dependency_missing")
            with depfile.open("rb") as stream:
                dependencies = stream.read(131073)
            require(
                0 < len(dependencies) <= 131072 and header_path.as_posix().encode() in dependencies,
                "compiler_header_binding",
            )
            environment = dict(
                os.environ, ASAN_OPTIONS="abort_on_error=1:halt_on_error=1:detect_leaks=0"
            )
            run = command([str(binary)], env=environment, timeout=20)
            if label == "old":
                use_after_free = (
                    run.returncode != 0
                    and b"heap-use-after-free" in run.stderr
                    and b"erase_fn_imps.hpp" in run.stderr
                    and b"erase_if" in run.stderr
                )
                double_free = (
                    run.returncode != 0
                    and b"attempting double-free" in run.stderr
                    and b"erase_fn_imps.hpp" in run.stderr
                    and b"clear()" in run.stderr
                    and b"erase_if" in run.stderr
                )
                old_detected = use_after_free or double_free
                if not old_detected:
                    print(
                        json.dumps(
                            {
                                "phase": "old_behavior_diagnostic",
                                "returncode": run.returncode,
                                "asan_uaf": b"heap-use-after-free" in run.stderr,
                                "asan_double_free": b"attempting double-free" in run.stderr,
                                "source_frame": b"erase_fn_imps.hpp" in run.stderr,
                                "erase_if_frame": b"erase_if" in run.stderr,
                                "stderr_prefix": run.stderr[:1024].decode("utf-8", "replace"),
                            },
                            sort_keys=True,
                        ),
                        flush=True,
                    )
                require(old_detected, "old_behavior_not_reproduced")
            else:
                require(run.returncode == 0 and not run.stderr, "fixed_behavior_not_verified")
            result[label] = {
                "exit_code": run.returncode,
                "asan_uaf": b"heap-use-after-free" in run.stderr,
                "asan_double_free": b"attempting double-free" in run.stderr,
            }
    print(
        json.dumps(
            {
                "schema": "pamolive.gcc-102010-native-reproduction/1",
                "compiler": "g++-14 14.2.0",
                "old": result["old"],
                "fixed": result["fixed"],
                "source_delta_verified": True,
                "native_reproduction_verified": True,
                "precompiled_consumers_verified": False,
                "image_scan_passed": False,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    require(len(sys.argv) == 3 and sys.argv[1] in {"acquire", "reproduce"}, "usage")
    (acquire if sys.argv[1] == "acquire" else reproduce)(Path(sys.argv[2]))
