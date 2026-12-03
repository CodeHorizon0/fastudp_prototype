from __future__ import annotations

import asyncio
import json
import os
import socket
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastudp import FastUDPClient, FastUDPServer, PostQuantumKeyPair
from fastudp.codec import PacketCodec
from fastudp.constants import MAX_PACKET_SIZE, MSG_ACK, MSG_HELLO
from fastudp.exceptions import HandshakeError, SecurityError
from fastudp.handshake import make_hello
from fastudp.pairing import PairingCode
from fastudp.storage import SecurityStore, _dpapi, protect, unprotect


class StorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.store = SecurityStore(self.root / "profile")

    def test_identity_is_created_once_and_reused_concurrently(self) -> None:
        with ThreadPoolExecutor(max_workers=8) as executor:
            keys = list(executor.map(self.load_identity, range(16)))
        self.assertEqual(len(set(keys)), 1)
        self.assertEqual(SecurityStore(self.store.directory).identity().public_key, keys[0])
        if os.name != "nt":
            self.assertEqual((self.store.directory / "identity.key").stat().st_mode & 0o777, 0o600)

    def load_identity(self, index):
        return SecurityStore(self.store.directory).identity().public_key

    def test_trust_updates_are_atomic_and_do_not_replace_keys(self) -> None:
        identity = self.store.identity()
        def save(index):
            SecurityStore(self.store.directory).trust_client(str(index), identity.public_key)
        with ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(save, range(16)))
        self.assertEqual(len(self.store.clients()), 16)
        with self.assertRaises(SecurityError):
            self.store.trust_client("0", PostQuantumKeyPair().public_key)
        self.assertEqual(self.store.clients()["0"], identity.public_key)
        self.assertEqual(list(self.store.directory.glob("*.tmp")), [])

    def test_damaged_and_lost_identity_do_not_regenerate(self) -> None:
        identity = self.store.identity()
        self.store.trust_client("client", identity.public_key)
        path = self.store.directory / "identity.key"
        path.write_bytes(b"corrupt")
        with self.assertRaises(SecurityError):
            self.store.identity()
        self.assertEqual(path.read_bytes(), b"corrupt")
        path.unlink()
        with self.assertRaises(SecurityError):
            self.store.identity()
        self.assertFalse(path.exists())

    def test_damaged_trust_database_is_not_reset(self) -> None:
        self.store.identity()
        path = self.store.directory / "peers.json"
        path.write_text('{"version":1,"clients":{},"clients":{},"servers":{}}')
        with self.assertRaises(SecurityError):
            self.store.clients()
        self.assertIn('"clients":{},"clients"', path.read_text())

    def test_failed_write_preserves_previous_trust(self) -> None:
        identity = self.store.identity()
        self.store.trust_client("first", identity.public_key)
        before = (self.store.directory / "peers.json").read_bytes()
        with patch("fastudp.storage.os.replace", side_effect=OSError("disk error")):
            with self.assertRaises(OSError):
                self.store.trust_client("second", identity.public_key)
        self.assertEqual((self.store.directory / "peers.json").read_bytes(), before)
        self.assertEqual(list(self.store.directory.glob("*.tmp")), [])

    def test_pins_are_normalized_and_immutable(self) -> None:
        identity = self.store.identity()
        self.store.trust_server("LOCALHOST.", 9999, identity.public_key)
        self.assertEqual(self.store.server("localhost", 9999), identity.public_key)
        self.assertEqual(self.store.server("127.0.0.1", 9999), identity.public_key)
        self.assertEqual(self.store.server("::1", 9999), identity.public_key)
        with self.assertRaises(SecurityError):
            self.store.trust_server("localhost", 9999, PostQuantumKeyPair().public_key)

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI is unavailable")
    def test_dpapi_protects_and_authenticates_state(self) -> None:
        secret = b"private identity data"
        protected = protect(secret)
        self.assertNotIn(secret, protected)
        self.assertEqual(unprotect(protected), secret)
        changed = protected[:-1] + bytes([protected[-1] ^ 1])
        with self.assertRaises(SecurityError):
            unprotect(changed)

    def test_pairing_code_round_trip_and_invalid_codes(self) -> None:
        code = PairingCode.create(self.store.identity().public_key)
        parsed = PairingCode.parse(code.encode())
        self.assertEqual(parsed, code)
        parsed.verify_server(self.store.identity().public_key)
        with self.assertRaises(SecurityError):
            parsed.verify_server(PostQuantumKeyPair().public_key)
        with self.assertRaises(ValueError):
            PairingCode.parse("fudp1:invalid:invalid")
        self.assertNotIn(code.encode(), repr(code))

    def test_enrollment_hello_fits_native_packet_limit(self) -> None:
        client, server = PostQuantumKeyPair(), PostQuantumKeyPair()
        hello = make_hello(client, server.public_key, "x" * 128, PairingCode.create(server.public_key).token)
        self.assertLessEqual(len(hello.packet), MAX_PACKET_SIZE)


class AutomaticSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.server = None
        self.server_task = None
        self.clients = []
        await self.start_server()

    async def start_server(self, **kwargs):
        values = {"bind": "127.0.0.1", "port": self.port, "state_dir": self.root / "server-state"}
        values.update(kwargs)
        self.server = FastUDPServer(**values)
        @self.server.get("/test")
        async def handler():
            return {"ok": True}
        self.server_task = asyncio.create_task(self.server.serve())
        async with asyncio.timeout(3):
            while self.server.transport is None:
                if self.server_task.done():
                    self.server_task.result()
                await asyncio.sleep(.005)

    async def stop_server(self):
        if self.server is not None:
            await self.server.close()
            await asyncio.wait_for(self.server_task, 3)

    def client(self, name="client-state", **kwargs):
        values = {"host": "127.0.0.1", "port": self.port, "state_dir": self.root / name,
                  "timeout": .08, "retries": 1}
        values.update(kwargs)
        client = FastUDPClient(**values)
        self.clients.append(client)
        return client

    async def asyncTearDown(self) -> None:
        for client in self.clients:
            await client.close()
        await self.stop_server()
        self.temporary.cleanup()

    async def pair(self):
        client = self.client(pairing_code=self.server.pairing_code)
        await client.connect()
        self.assertEqual((await client.get("/test")).status_code, 200)
        return client

    async def test_auto_pairing_persists_identity_and_both_peers(self) -> None:
        client = await self.pair()
        self.assertIn(client.client_id, self.server.trusted_clients)
        self.assertIsNone(self.server.pairing_code)
        self.assertEqual(client._state.server(client.host, client.port), self.server.identity.public_key)
        self.assertEqual(self.server._state.clients()[client.client_id], client.identity.public_key)
        await client.close()
        other = self.client()
        self.assertEqual(other.client_id, client.client_id)
        await other.connect()
        self.assertEqual((await other.get("/test")).status_code, 200)

    async def test_server_restart_needs_no_new_pairing(self) -> None:
        client = await self.pair()
        identity = self.server.identity.public_key
        await client.close()
        await self.stop_server()
        await self.start_server()
        self.assertEqual(self.server.identity.public_key, identity)
        self.assertIsNone(self.server.pairing_code)
        other = self.client()
        await other.connect()
        self.assertEqual((await other.get("/test")).status_code, 200)

    async def test_local_pairing_requires_no_code_or_key_files(self) -> None:
        client = self.client(name="server-state")
        await client.connect()
        self.assertEqual((await client.get("/test")).status_code, 200)
        self.assertIn(client.client_id, self.server.trusted_clients)

    async def test_unknown_server_is_not_accepted_without_invitation(self) -> None:
        client = self.client()
        with self.assertRaises(SecurityError):
            await client.connect()
        self.assertIsNone(client.transport)
        self.assertFalse(self.server.trusted_clients)
        self.assertIsNone(client._state.server(client.host, client.port))

    async def test_local_client_can_recover_pin_after_completed_enrollment(self) -> None:
        client = self.client(name="server-state")
        await client.connect()
        await client.close()
        (client._state.directory / "peers.json").unlink()
        other = self.client(name="server-state")
        await other.connect()
        self.assertEqual((await other.get("/test")).status_code, 200)

    async def test_used_invitation_cannot_enroll_another_client(self) -> None:
        code = self.server.pairing_code
        await self.pair()
        other = self.client(name="other-client", pairing_code=code, retries=0)
        with self.assertRaises(HandshakeError):
            await other.connect()
        self.assertNotIn(other.client_id, self.server.trusted_clients)
        self.assertIsNone(other._state.server(other.host, other.port))

    async def test_expired_invitation_is_rejected(self) -> None:
        code = self.server.create_invitation(ttl=.02)
        await asyncio.sleep(.04)
        client = self.client(pairing_code=code, retries=0)
        with self.assertRaises(HandshakeError):
            await client.connect()
        self.assertFalse(self.server.trusted_clients)

    async def test_wrong_server_fingerprint_is_not_saved(self) -> None:
        code = PairingCode.create(PostQuantumKeyPair().public_key).encode()
        client = self.client(pairing_code=code)
        with self.assertRaises(SecurityError):
            await client.connect()
        self.assertIsNone(client._state.server(client.host, client.port))
        self.assertFalse(self.server.pending)

    async def test_changed_server_key_is_rejected_without_overwriting_pin(self) -> None:
        client = await self.pair()
        old = self.server.identity.public_key
        trusted = dict(self.server.trusted_clients)
        await client.close()
        await self.stop_server()
        await self.start_server(state_dir=None, identity=PostQuantumKeyPair(), trusted_clients=trusted)
        other = self.client()
        with self.assertRaises(SecurityError):
            await other.connect()
        self.assertEqual(other._state.server(other.host, other.port), old)
        self.assertFalse(self.server.sessions)

    async def test_lost_pairing_ack_is_retransmitted_after_persistence(self) -> None:
        code = self.server.pairing_code
        client = self.client(pairing_code=code)
        original = self.server._send_packet
        dropped = False
        def send(addr, data):
            nonlocal dropped
            if PacketCodec.decode(data).msg_type == MSG_ACK and not dropped:
                dropped = True
                return
            original(addr, data)
        with patch.object(self.server, "_send_packet", side_effect=send):
            await client.connect()
        self.assertTrue(dropped)
        self.assertEqual(self.server._state.clients()[client.client_id], client.identity.public_key)
        self.assertEqual((await client.get("/test")).status_code, 200)

    async def test_enrollment_code_is_not_visible_on_wire(self) -> None:
        code = self.server.pairing_code
        token = PairingCode.parse(code).token
        client = self.client(pairing_code=code)
        packets = []
        original = client._send
        def send(data):
            packets.append(data)
            original(data)
        with patch.object(client, "_send", side_effect=send):
            await client.connect()
        hello = next(data for data in packets if PacketCodec.decode(data).msg_type == MSG_HELLO)
        self.assertNotIn(token, hello)
        self.assertNotIn(code.encode(), hello)
        self.assertLessEqual(len(hello), MAX_PACKET_SIZE)


if __name__ == "__main__":
    unittest.main()
