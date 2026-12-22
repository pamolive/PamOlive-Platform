"""Exercise the uninstalled 1.22.5 GSS libraries on a closed loopback realm.

This is diagnostic DATA after the strict ABI gate has refused the candidate.
It does not qualify every consumer or authorize product installation.
"""

import importlib
import os
import socket
import sys
import threading
import time
from pathlib import Path

from qualification.krb5_1225 import source_review as source

VERSION = "1.22.5-0+pamolive1"
CONSUMER_SHA256 = "f991391dc24c63aff32c2ce7b122419a51b78f7b41ecff6ae4f72210789e8e61"
CONFIG = """[libdefaults]
 default_realm = PAMOLIVE.INVALID
 dns_lookup_kdc = false
 dns_lookup_realm = false
 rdns = false
 canonicalize = false
 udp_preference_limit = 1
 request_timeout = 2s
[realms]
 PAMOLIVE.INVALID = {
  kdc = 127.0.0.1:PORT
 }
"""


def provider_check(value, abi, root):
    root = Path(root).resolve(strict=True)
    library_dir = (root / "usr/lib/x86_64-linux-gnu").resolve(strict=True)
    for key, package in (
        ("gss_provider", "libgssapi-krb5-2"),
        ("krb5_provider", "libkrb5-3"),
    ):
        row = abi["libraries"][package]
        path = Path(value[key])
        if not path.is_absolute() or path.name not in {row["file"], row["soname"]}:
            raise ValueError("candidate_provider_name")
        real = path.resolve(strict=True)
        if real.parent != library_dir or real.name != row["file"]:
            raise ValueError("candidate_provider_path")
        if source.sha(source.read(real, 64 * 1024**2)) != row["file_sha256"]:
            raise ValueError("candidate_provider_bytes")


def run(output):
    if sorted(path.name for path in Path("/sys/class/net").iterdir()) != ["lo"]:
        raise ValueError("loopback_only")
    common = importlib.import_module("common")
    abi_data = importlib.import_module("abi_data")
    output = Path(output).resolve(strict=True)
    root = output / "candidate-root"
    build = source.json_value(common.read(output / "build-result.json", 64 * 1024))
    refusal = source.json_value(common.read(output / "ABI-comparison-refusal.json", 64 * 1024))
    if (
        build["version"] != VERSION
        or not build["native_build_verified"]
        or build["product_admitted"]
        or refusal["code"] != "ABI_old_export_changed"
        or refusal["product_admitted"]
    ):
        raise ValueError("unexpected_build_or_abi_state")
    for package in ("libkrb5-dev", "krb5-multidev"):
        filename = f"{package}_{VERSION}_amd64.deb"
        path = output / filename
        expected = next((row for row in build["packages"] if row["name"] == filename), None)
        raw = common.read(path, 64 * 1024**2)
        if (
            expected is None
            or expected["bytes"] != len(raw)
            or expected["sha256"] != source.sha(raw)
        ):
            raise ValueError("candidate_sdk_bytes")
        common.command(
            ["/usr/bin/dpkg-deb", "--extract", str(path), str(root)],
            output,
            output / f"consumer-extract-{package}",
            seconds=30,
        )
    measured = abi_data.capture(root)
    recorded = source.json_value(common.read(output / "ABI-candidate.json", 2 * 1024**2))
    if measured != recorded:
        raise ValueError("candidate_runtime_changed")
    consumer_source = Path("/repo/deploy/krb5-remediation/gss_consumer.c")
    if source.sha(common.read(consumer_source, 64 * 1024)) != CONSUMER_SHA256:
        raise ValueError("consumer_source_changed")
    libdir = root / "usr/lib/x86_64-linux-gnu"
    binary = output / "candidate-gss-consumer"
    common.command(
        [
            "/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fPIE", "-pie", "-Wl,-z,relro,-z,now",
            "-I" + str(root / "usr/include/mit-krb5"),
            str(consumer_source),
            "-L" + str(libdir), "-Wl,-rpath-link," + str(libdir),
            "-lgssapi_krb5", "-lkrb5", "-ldl", "-o", str(binary),
        ],
        output,
        output / "consumer-compile",
        seconds=60,
    )
    binary_hash = source.sha(common.read(binary, 4 * 1024**2))
    work = output / "consumer-work"
    work.mkdir(mode=0o700)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    listener.settimeout(0.1)
    stop = threading.Event()
    overflow = threading.Event()
    accepted = []

    def silent_kdc():
        while not stop.is_set():
            try:
                connection, address = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if address[0] != "127.0.0.1" or len(accepted) >= 4:
                overflow.set()
                connection.close()
                break
            accepted.append(connection)
        for connection in accepted:
            connection.close()

    worker = threading.Thread(target=silent_kdc)
    worker.start()
    try:
        config = work / "krb5.conf"
        common.write_new(config, CONFIG.replace("PORT", str(listener.getsockname()[1])).encode())
        environment = common.ENV | {
            "LD_LIBRARY_PATH": str(libdir),
            "KRB5_CONFIG": str(config),
            "KRB5_KDC_PROFILE": "/dev/null",
            "KRB5CCNAME": "MEMORY:pamolive-synthetic",
            "KRB5_CLIENT_KTNAME": "/nonexistent",
            "KRB5_KTNAME": "/nonexistent",
        }
        mechanisms = source.json_value(common.command(
            ["/usr/bin/env", str(binary), "mechanisms"],
            work, work / "mechanisms", seconds=5, env=environment,
        ))
        provider_check(mechanisms, measured, root)
        if not (mechanisms["mechanisms_enumerated"] and mechanisms["kerberos_mechanism_present"]):
            raise ValueError("candidate_GSS_mechanisms")
        started = time.monotonic()
        silent = source.json_value(common.command(
            ["/usr/bin/env", str(binary), "silent-kdc"],
            work, work / "silent-kdc", seconds=6, env=environment,
        ))
        elapsed = time.monotonic() - started
        provider_check(silent, measured, root)
        if not (silent["synthetic_acquire_failed"] and accepted and not overflow.is_set()
                and 1.5 <= elapsed < 6):
            raise ValueError("candidate_silent_KDC_deadline")
        if source.sha(common.read(binary, 4 * 1024**2)) != binary_hash:
            raise ValueError("consumer_changed")
        common.record(output / "candidate-consumer-DATA.json", {
            "schema": "pamolive.krb5-1.22.5-candidate-consumer-DATA.v1",
            "candidate_library_sha256": {
                name: row["file_sha256"] for name, row in measured["libraries"].items()
            },
            "consumer_sha256": binary_hash,
            "mechanisms": mechanisms,
            "silent_KDC": silent,
            "accepted_loopback_connections": len(accepted),
            "elapsed_seconds": elapsed,
            "all_consumers_ABI_compatible": False,
            "abi_admitted": False,
            "product_admitted": False,
        })
    finally:
        stop.set()
        listener.close()
        worker.join(timeout=2)
        if worker.is_alive():
            raise ValueError("silent_KDC_worker_not_drained")


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.name != "posix":
        raise SystemExit("usage: candidate_consumer_probe.py OUTPUT_DIRECTORY (Linux only)")
    run(sys.argv[1])
