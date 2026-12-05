"""Private, test-only bridge to the disposable CredSSP peer in native-test.

The host browser worker never receives Docker access. Only the fixture's
short-lived password and certificate pin cross a mode-0600 Unix socket.
"""

import argparse
import asyncio
import json
import os
import re
import socket
import stat
import sys
from pathlib import Path

from tests.fixtures.rdp import BINARY, RDPFixture

MAX_MESSAGE = 1024
MAX_EVENTS = 4096
EVENTS = frozenset({"nla_verified", "authenticated", "activated", "key_a", "disconnected"})


def _socket_path(value):
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or len(os.fsencode(path)) > 100:
        raise ValueError("synthetic_rdp_socket_path_invalid")
    parent = path.parent.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or stat.S_IMODE(parent.st_mode) != 0o700
        or parent.st_uid != os.getuid()
        or path.exists()
        or path.is_symlink()
    ):
        raise ValueError("synthetic_rdp_socket_parent_invalid")
    return path


def _request(value):
    if type(value) is not dict or value.get("op") not in ("info", "wait", "stop"):
        raise ValueError("synthetic_rdp_request_invalid")
    if value["op"] != "wait":
        if set(value) != {"op"}:
            raise ValueError("synthetic_rdp_request_fields")
        return value
    if set(value) != {"op", "event", "after", "connection", "timeout"}:
        raise ValueError("synthetic_rdp_wait_fields")
    if (
        type(value["event"]) is not str
        or value["event"] not in EVENTS
        or type(value["after"]) is not int
        or not 0 <= value["after"] <= MAX_EVENTS
        or (
            value["connection"] is not None
            and (type(value["connection"]) is not int or value["connection"] <= 0)
        )
        or type(value["timeout"]) is not int
        or not 1 <= value["timeout"] <= 15
    ):
        raise ValueError("synthetic_rdp_wait_invalid")
    return value


async def _event(peer, request):
    deadline = asyncio.get_running_loop().time() + request["timeout"]
    while asyncio.get_running_loop().time() < deadline:
        if len(peer.events) > MAX_EVENTS:
            raise ValueError("synthetic_rdp_event_budget")
        for index in range(request["after"], len(peer.events)):
            item = peer.events[index]
            if item.get("event") == request["event"] and (
                request["connection"] is None or item.get("connection") == request["connection"]
            ):
                return {
                    "event": request["event"],
                    "connection": item.get("connection"),
                    "cursor": index + 1,
                }
        if peer.process.returncode is not None:
            raise ValueError("synthetic_rdp_peer_stopped")
        await asyncio.sleep(0.02)
    raise TimeoutError("synthetic_rdp_event_timeout")


async def serve(path):
    path = _socket_path(path)
    if not BINARY.is_file() or not os.access(BINARY, os.X_OK):
        raise ValueError("synthetic_rdp_binary_missing")
    os.umask(0o077)
    stop = asyncio.Event()
    async with RDPFixture() as peer:

        async def handler(reader, writer):
            response = {"error": "invalid_request"}
            should_stop = False
            try:
                raw = await asyncio.wait_for(reader.readuntil(b"\n"), timeout=3)
                if len(raw) > MAX_MESSAGE:
                    raise ValueError("synthetic_rdp_message_budget")
                request = _request(json.loads(raw))
                if request["op"] == "info":
                    response = {
                        "port": peer.port,
                        "pin": peer.pin,
                        "password": peer.password,
                        "cursor": len(peer.events),
                    }
                elif request["op"] == "wait":
                    response = await _event(peer, request)
                else:
                    response = {"stopped": True}
                    should_stop = True
            except (
                ValueError,
                TimeoutError,
                json.JSONDecodeError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
            ):
                pass
            finally:
                writer.write(json.dumps(response, separators=(",", ":")).encode() + b"\n")
                try:
                    await asyncio.wait_for(writer.drain(), timeout=3)
                except (OSError, TimeoutError):
                    pass
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                if should_stop:
                    stop.set()

        server = await asyncio.start_unix_server(handler, path=str(path), limit=MAX_MESSAGE + 1)
        path.chmod(0o600)
        inode = path.lstat().st_ino
        try:
            async with server:
                await stop.wait()
        finally:
            if path.exists() and path.lstat().st_ino == inode:
                path.unlink()


class RDPClient:
    """Synchronous browser-test client; never logs a reply or request payload."""

    def __init__(self, path):
        self.path = str(path)

    def _call(self, request):
        payload = json.dumps(request, separators=(",", ":")).encode() + b"\n"
        if len(payload) > MAX_MESSAGE:
            raise ValueError("synthetic_rdp_request_budget")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(18)
            client.connect(self.path)
            client.sendall(payload)
            response = bytearray()
            while b"\n" not in response and len(response) <= MAX_MESSAGE:
                part = client.recv(MAX_MESSAGE + 1 - len(response))
                if not part:
                    break
                response.extend(part)
        if not response.endswith(b"\n") or len(response) > MAX_MESSAGE:
            raise ValueError("synthetic_rdp_response_shape")
        value = json.loads(response)
        if type(value) is not dict or "error" in value:
            raise ValueError("synthetic_rdp_response_refused")
        return value

    def info(self):
        value = self._call({"op": "info"})
        if (
            type(value.get("port")) is not int
            or not 1024 <= value["port"] <= 65535
            or not isinstance(value.get("pin"), str)
            or re.fullmatch(r"[0-9a-f]{64}", value["pin"]) is None
            or not isinstance(value.get("password"), str)
            or not 16 <= len(value["password"]) <= 256
            or type(value.get("cursor")) is not int
            or not 0 <= value["cursor"] <= MAX_EVENTS
        ):
            raise ValueError("synthetic_rdp_info_shape")
        return value

    def wait(self, event, *, after=0, connection=None, timeout=10):
        request = _request(
            {
                "op": "wait",
                "event": event,
                "after": after,
                "connection": connection,
                "timeout": timeout,
            }
        )
        value = self._call(request)
        if (
            value.get("event") != event
            or type(value.get("cursor")) is not int
            or not after < value["cursor"] <= MAX_EVENTS
            or type(value.get("connection")) is not int
            or value["connection"] <= 0
            or (connection is not None and value["connection"] != connection)
        ):
            raise ValueError("synthetic_rdp_event_shape")
        return value

    def stop(self):
        if self._call({"op": "stop"}) != {"stopped": True}:
            raise ValueError("synthetic_rdp_stop_refused")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    arguments = parser.parse_args()
    if sys.platform != "linux" or os.getuid() == 0:
        raise SystemExit("synthetic_rdp_nonroot_linux_required")
    asyncio.run(serve(arguments.server))
