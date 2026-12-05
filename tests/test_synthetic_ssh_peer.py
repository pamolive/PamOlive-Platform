"""Fast loopback proof for the target reused by the native PAM browser case."""

import asyncio
from unittest import IsolatedAsyncioTestCase

import asyncssh

from tests.fixtures.synthetic_ssh_peer import synthetic_ssh_peer

SYNTHETIC_PHRASE = "local-disposable"


class SyntheticSSHPeerTests(IsolatedAsyncioTestCase):
    async def test_authenticated_roundtrip_and_owned_close(self):
        async with synthetic_ssh_peer(password=SYNTHETIC_PHRASE) as target:
            async with asyncssh.connect(
                "127.0.0.1",
                target.port,
                config=None,
                agent_path=None,
                client_keys=[],
                known_hosts=([target.host_key.convert_to_public()], [], []),
                username="fixture",
                password=SYNTHETIC_PHRASE,
            ) as client:
                process = await client.create_process()
                await asyncio.wait_for(target.opened.wait(), timeout=5)
                self.assertEqual(
                    (await asyncio.wait_for(process.stdout.readline(), timeout=5)).rstrip("\r\n"),
                    "PAM-olive actual WebSocket SSH fixture",
                )
                process.stdin.write("native-broker-proof\n")
                self.assertEqual(
                    (await asyncio.wait_for(process.stdout.readline(), timeout=5)).rstrip("\r\n"),
                    "Round-trip confirmed",
                )
                await asyncio.wait_for(target.echoed.wait(), timeout=5)
                process.close()
                await asyncio.wait_for(process.wait_closed(), timeout=5)
            await asyncio.wait_for(target.lost.wait(), timeout=5)
            self.assertFalse(target.closed.is_set())
        self.assertTrue(target.closed.is_set())

    async def test_wrong_host_key_is_rejected_before_target_authentication(self):
        async with synthetic_ssh_peer(password=SYNTHETIC_PHRASE) as target:
            other = asyncssh.generate_private_key("ssh-ed25519")
            with self.assertRaises(asyncssh.HostKeyNotVerifiable):
                async with asyncssh.connect(
                    "127.0.0.1",
                    target.port,
                    config=None,
                    agent_path=None,
                    client_keys=[],
                    known_hosts=([other.convert_to_public()], [], []),
                    username="fixture",
                    password=SYNTHETIC_PHRASE,
                ):
                    self.fail("unexpected SSH connection with a different host key")
            self.assertFalse(target.opened.is_set())

    async def test_private_key_authentication_stays_available_for_native_relay(self):
        async with synthetic_ssh_peer(password=SYNTHETIC_PHRASE, private_key=True) as target:
            self.assertIsNotNone(target.account_key)
            async with asyncssh.connect(
                "127.0.0.1",
                target.port,
                config=None,
                agent_path=None,
                client_keys=[target.account_key],
                known_hosts=([target.host_key.convert_to_public()], [], []),
                username="fixture",
            ) as client:
                process = await client.create_process()
                await asyncio.wait_for(target.opened.wait(), timeout=5)
                process.close()
                await asyncio.wait_for(process.wait_closed(), timeout=5)
            await asyncio.wait_for(target.lost.wait(), timeout=5)
        self.assertTrue(target.closed.is_set())
