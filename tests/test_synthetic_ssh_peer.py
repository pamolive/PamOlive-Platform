"""Fast loopback proof for the target reused by the native PAM browser case."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

import asyncssh

from tests.fixtures.synthetic_ssh_peer import ThreadedSyntheticSSHPeer, synthetic_ssh_peer

SYNTHETIC_PHRASE = "local-disposable"


class SyntheticSSHPeerTests(IsolatedAsyncioTestCase):
    async def test_thread_event_wait_fails_after_listener_teardown(self):
        with ThreadPoolExecutor(max_workers=1) as executor:
            with ThreadedSyntheticSSHPeer(password=SYNTHETIC_PHRASE) as owner:
                pending = executor.submit(owner.wait, "echoed", timeout=2)
                await asyncio.sleep(0.05)
            with self.assertRaisesRegex(RuntimeError, "listener_closed"):
                pending.result(timeout=3)
        self.assertFalse(owner._thread.is_alive())

    async def test_thread_owned_target_fails_closed_after_listener_start_error(self):
        owner = ThreadedSyntheticSSHPeer(password=SYNTHETIC_PHRASE)
        with patch(
            "tests.fixtures.synthetic_ssh_peer.asyncssh.create_server",
            side_effect=RuntimeError("synthetic_listener_start_failed"),
        ):
            with self.assertRaisesRegex(RuntimeError, "synthetic_listener_start_failed"):
                with owner:
                    self.fail("failed listener entered browser fixture")
        self.assertFalse(owner._thread.is_alive())
        self.assertEqual(owner._listener.fileno(), -1)
        self.assertEqual(owner.password, "")

    async def test_thread_owned_target_serves_browser_style_sync_fixture(self):
        with ThreadedSyntheticSSHPeer(password=SYNTHETIC_PHRASE) as owner:
            target = owner.peer
            self.assertGreater(target.port, 0)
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
                await asyncio.to_thread(owner.wait, "opened")
                process.stdin.write("native-broker-proof\n")
                self.assertEqual(
                    (await asyncio.wait_for(process.stdout.readline(), timeout=5)).rstrip("\r\n"),
                    "PAM-olive actual WebSocket SSH fixture",
                )
                self.assertEqual(
                    (await asyncio.wait_for(process.stdout.readline(), timeout=5)).rstrip("\r\n"),
                    "Round-trip confirmed",
                )
                await asyncio.to_thread(owner.wait, "echoed")
                process.close()
                await process.wait_closed()
            await asyncio.to_thread(owner.wait, "lost")
            self.assertFalse(target.closed.is_set())
        self.assertTrue(target.closed.is_set())

    async def test_thread_owned_target_closes_active_ssh_session_on_teardown(self):
        with ThreadedSyntheticSSHPeer(password=SYNTHETIC_PHRASE) as owner:
            target = owner.peer
            client = await asyncssh.connect(
                "127.0.0.1",
                target.port,
                config=None,
                agent_path=None,
                client_keys=[],
                known_hosts=([target.host_key.convert_to_public()], [], []),
                username="fixture",
                password=SYNTHETIC_PHRASE,
            )
            try:
                await client.create_process()
                await asyncio.to_thread(owner.wait, "opened")
            except BaseException:
                client.close()
                await client.wait_closed()
                raise
        await asyncio.wait_for(client.wait_closed(), timeout=5)
        self.assertTrue(target.lost.is_set())
        self.assertTrue(target.closed.is_set())
        self.assertFalse(owner._thread.is_alive())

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
