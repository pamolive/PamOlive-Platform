"""Bound a host diagnostic stream while retaining its beginning and ending."""

import json
import os
import sys
from pathlib import Path

ALLOWED_CAPS = frozenset({65536, 2097152, 8388608})
CHUNK = 65536


def capture(source, destination, status_path, cap):
    if type(cap) is not int or cap not in ALLOWED_CAPS:
        raise ValueError("host_log_cap")
    destination, status_path = Path(destination), Path(status_path)
    tail_budget = min(65536, cap // 4)
    head_budget = cap - tail_budget
    head_written, total = 0, 0
    tail = bytearray()
    with destination.open("xb") as output:
        destination.chmod(0o600)
        while True:
            block = source.read(CHUNK)
            if not block:
                break
            if type(block) is not bytes or len(block) > CHUNK:
                raise ValueError("host_log_read_contract")
            total += len(block)
            take = min(len(block), head_budget - head_written)
            if take:
                if output.write(block[:take]) != take:
                    raise OSError("host_log_short_write")
                head_written += take
            tail.extend(block[take:])
            if len(tail) > tail_budget:
                del tail[:len(tail) - tail_budget]
        if output.write(tail) != len(tail):
            raise OSError("host_log_short_write")
        output.flush()
        os.fsync(output.fileno())
    retained = head_written + len(tail)
    if retained != min(total, cap):
        raise ValueError("host_log_retained_count")
    status = {
        "schema": "pamolive.expat-137992-host-log/1",
        "cap_bytes": cap,
        "total_bytes": total,
        "retained_bytes": retained,
        "head_bytes": head_written,
        "tail_bytes": len(tail),
        "omitted_bytes": total - retained,
        "overflow": total > cap,
        "product_qualified": False,
    }
    with status_path.open("xb") as output:
        status_path.chmod(0o600)
        raw = (json.dumps(status, sort_keys=True) + "\n").encode()
        if output.write(raw) != len(raw):
            raise OSError("host_log_status_short_write")
        output.flush()
        os.fsync(output.fileno())
    return not status["overflow"]


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage OUTPUT STATUS CAP")
    success = capture(sys.stdin.buffer, sys.argv[1], sys.argv[2], int(sys.argv[3]))
    raise SystemExit(0 if success else 42)
