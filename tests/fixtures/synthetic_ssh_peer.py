"""Owned loopback SSH target for native and browser qualification tests."""

import asyncio
import socket
import threading
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import asyncssh


@dataclass
class SyntheticSSHPeer:
    port: int
    host_key: Any
    account_key: Any | None
    opened: asyncio.Event
    echoed: asyncio.Event
    lost: asyncio.Event
    closed: asyncio.Event
    processes: list[Any]


@asynccontextmanager
async def synthetic_ssh_peer(
    *, password: str, private_key: bool = False, listener=None, observer=None
):
    """Start and close a single disposable SSH listener on 127.0.0.1:0."""
    opened, echoed, lost, closed = (
        asyncio.Event(), asyncio.Event(), asyncio.Event(), asyncio.Event()
    )
    processes = []
    connections = set()
    account_key = asyncssh.generate_private_key("ssh-ed25519") if private_key else None

    def signal(name):
        {"opened": opened, "echoed": echoed, "lost": lost, "closed": closed}[name].set()
        if observer is not None:
            observer(name)

    class SSH(asyncssh.SSHServer):
        authenticated = False

        def connection_made(self, conn):
            self.connection = conn
            connections.add(conn)

        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return not private_key

        def public_key_auth_supported(self):
            return private_key

        def validate_public_key(self, username, key):
            self.authenticated = (
                username == "fixture" and key.public_data == account_key.public_data
            )
            return self.authenticated

        def validate_password(self, username, supplied):
            self.authenticated = username == "fixture" and supplied == password
            return self.authenticated

        def connection_lost(self, error):
            connections.discard(self.connection)
            if self.authenticated:
                signal("lost")

    async def terminal(process):
        processes.append(process)
        signal("opened")
        process.stdout.write("PAM-olive actual WebSocket SSH fixture\r\n")
        if (await process.stdin.readline()).strip() == "native-broker-proof":
            process.stdout.write("Round-trip confirmed\r\n")
            signal("echoed")
        await process.stdin.read()

    host_key = asyncssh.generate_private_key("ssh-ed25519")
    if listener is None:
        server = await asyncssh.create_server(
            SSH,
            "127.0.0.1",
            0,
            server_host_keys=[host_key],
            process_factory=terminal,
            connect_timeout=8,
        )
    else:
        server = await asyncssh.create_server(
            SSH,
            sock=listener,
            server_host_keys=[host_key],
            process_factory=terminal,
            connect_timeout=8,
        )
    try:
        yield SyntheticSSHPeer(
            port=server.get_port(),
            host_key=host_key,
            account_key=account_key,
            opened=opened,
            echoed=echoed,
            lost=lost,
            closed=closed,
            processes=processes,
        )
    finally:
        server.close()
        active = tuple(connections)
        for connection in active:
            connection.close()
        try:
            if active:
                await asyncio.wait_for(
                    asyncio.gather(*(connection.wait_closed() for connection in active)), timeout=5
                )
        finally:
            await server.wait_closed()
            signal("closed")


class ThreadedSyntheticSSHPeer:
    """Own the async SSH peer from a synchronous browser/Django test case."""

    def __init__(self, *, password: str, private_key: bool = False):
        self.password = password
        self.private_key = private_key
        self.peer = None
        self._started = Future()
        self._cancel_start = threading.Event()
        self._events = {name: threading.Event() for name in ("opened", "echoed", "lost", "closed")}
        self._thread = threading.Thread(target=self._serve, name="p1g-synthetic-ssh", daemon=True)
        self._loop = None
        self._stop = None
        self._error = None
        self._listener = None

    def _serve(self):
        loop = None
        try:
            loop = asyncio.new_event_loop()
            self._loop = loop
            asyncio.set_event_loop(loop)

            async def main():
                async with synthetic_ssh_peer(
                    password=self.password,
                    private_key=self.private_key,
                    listener=self._listener,
                    observer=lambda name: self._events[name].set(),
                ) as peer:
                    self._stop = asyncio.Event()
                    self._started.set_result(peer)
                    if self._cancel_start.is_set():
                        self._stop.set()
                    await self._stop.wait()

            loop.run_until_complete(main())
        except BaseException as error:
            self._error = error
            if not self._started.done():
                self._started.set_exception(error)
        finally:
            self._listener.close()
            if loop is not None:
                try:
                    pending = asyncio.all_tasks(loop)
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                    loop.run_until_complete(loop.shutdown_asyncgens())
                except BaseException as error:
                    self._error = error
                finally:
                    loop.close()
                    asyncio.set_event_loop(None)

    def __enter__(self):
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._listener.bind(("127.0.0.1", 0))
            self._listener.listen(16)
            self._listener.setblocking(False)
        except BaseException:
            self._listener.close()
            raise
        try:
            self._thread.start()
        except BaseException:
            self._listener.close()
            raise
        try:
            self.peer = self._started.result(timeout=10)
        except BaseException as startup_error:
            self._cancel_start.set()
            self._listener.close()
            if self._stop is not None and self._loop is not None and self._thread.is_alive():
                try:
                    self._loop.call_soon_threadsafe(self._stop.set)
                except RuntimeError:
                    pass
            self._thread.join(timeout=10)
            self.password = ""
            if self._thread.is_alive():
                raise RuntimeError("synthetic_SSH_startup_unverified") from startup_error
            raise
        return self

    def wait(self, event_name: str, *, timeout=10):
        if event_name not in {"opened", "echoed", "lost"} or self.peer is None:
            raise ValueError("synthetic_SSH_event_invalid")
        if self._events[event_name].wait(timeout=timeout):
            return True
        if not self._thread.is_alive():
            raise RuntimeError("synthetic_SSH_listener_closed")
        raise FutureTimeout("synthetic_SSH_event_timeout")

    def __exit__(self, _type, _value, _traceback):
        if self._stop is not None and self._loop is not None and self._thread.is_alive():
            try:
                self._loop.call_soon_threadsafe(self._stop.set)
            except RuntimeError as error:
                self._error = error
        self._thread.join(timeout=10)
        self.password = ""
        closed = self.peer is not None and self.peer.closed.is_set()
        self.peer = None
        if self._thread.is_alive() or self._error is not None or not closed:
            cleanup_error = RuntimeError("synthetic_SSH_shutdown_unverified")
            if _value is not None:
                raise BaseExceptionGroup("browser_and_SSH_cleanup_failed", [_value, cleanup_error])
            raise cleanup_error from self._error
