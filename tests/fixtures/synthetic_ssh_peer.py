"""Owned loopback SSH target for native and browser qualification tests."""

import asyncio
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
async def synthetic_ssh_peer(*, password: str, private_key: bool = False):
    """Start and close a single disposable SSH listener on 127.0.0.1:0."""
    opened, echoed, lost, closed = (
        asyncio.Event(), asyncio.Event(), asyncio.Event(), asyncio.Event()
    )
    processes = []
    account_key = asyncssh.generate_private_key("ssh-ed25519") if private_key else None

    class SSH(asyncssh.SSHServer):
        authenticated = False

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
            if self.authenticated:
                lost.set()

    async def terminal(process):
        processes.append(process)
        opened.set()
        process.stdout.write("PAM-olive actual WebSocket SSH fixture\r\n")
        if (await process.stdin.readline()).strip() == "native-broker-proof":
            process.stdout.write("Round-trip confirmed\r\n")
            echoed.set()
        await process.stdin.read()

    host_key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.create_server(
        SSH, "127.0.0.1", 0, server_host_keys=[host_key], process_factory=terminal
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
        await server.wait_closed()
        closed.set()
