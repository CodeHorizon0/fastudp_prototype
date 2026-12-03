from __future__ import annotations

import asyncio
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastudp import FastUDPClient, FastUDPServer, PostQuantumKeyPair, load_public_key
from fastudp.codec import PacketCodec
from fastudp.constants import (
    CONTROL_STREAM_ID, HEADER_SIZE, MAX_PACKET_SIZE, MSG_ACK, MSG_CHALLENGE,
    MSG_CLOSE, MSG_HELLO, MSG_PROVE, MSG_REQUEST, MSG_RESPONSE, VERSION,
)
from fastudp.exceptions import HandshakeError, ProtocolError, SecurityError
from fastudp.handshake import (
    accept_challenge, confirmation, make_challenge, make_hello, open_hello, verify_confirmation,
)
from fastudp.pq import seal
from fastudp.security import TrafficState


class KeyExchangeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = PostQuantumKeyPair()
        self.client = PostQuantumKeyPair()

    def exchange(self):
        hello = make_hello(self.client, self.server.public_key, "client")
        opened = open_hello(self.server, {"client": self.client.public_key}, hello.packet)
        server = make_challenge(opened, hello.packet, 123)
        client = accept_challenge(self.client, hello, server.challenge)
        return hello, server, client

    def test_key_schedule_confirmation_and_packet_sizes(self) -> None:
        hello, server, client = self.exchange()
        self.assertEqual(server.keys, client.keys)
        self.assertEqual(server.transcript, client.transcript)
        values = (client.keys.client_write, client.keys.server_write,
                  client.keys.client_confirm, client.keys.server_confirm)
        self.assertEqual(len(set(values)), 4)
        self.assertLessEqual(len(hello.packet), MAX_PACKET_SIZE)
        self.assertLessEqual(len(server.challenge), MAX_PACKET_SIZE)
        for kind in (MSG_PROVE, MSG_ACK):
            packet = confirmation(client, kind)
            self.assertTrue(verify_confirmation(server, packet, kind))
            self.assertFalse(verify_confirmation(server, packet[:-1] + bytes([packet[-1] ^ 1]), kind))
        self.assertFalse(verify_confirmation(server, confirmation(client, MSG_ACK), MSG_PROVE))

    def test_pinned_server_and_client_keys_are_required(self) -> None:
        hello = make_hello(self.client, self.server.public_key, "client")
        with self.assertRaises(SecurityError):
            open_hello(PostQuantumKeyPair(), {"client": self.client.public_key}, hello.packet)
        with self.assertRaises(ProtocolError):
            open_hello(self.server, {"client": PostQuantumKeyPair().public_key}, hello.packet)
        with self.assertRaises(SecurityError):
            open_hello(self.server, {}, hello.packet)

    def test_static_keys_cannot_open_ephemeral_challenge(self) -> None:
        hello, server, _ = self.exchange()
        ciphertext = PacketCodec.decode(server.challenge).body
        self.assertTrue(hello.ephemeral.open(ciphertext))
        for identity in (self.server, self.client):
            with self.assertRaises(SecurityError):
                identity.open(ciphertext)

    def test_changed_hello_transcript_and_challenge_are_rejected(self) -> None:
        hello, server, _ = self.exchange()
        with self.assertRaises(SecurityError):
            accept_challenge(self.client, hello, server.challenge[:-1] + bytes([server.challenge[-1] ^ 1]))
        other_hello = make_hello(self.client, self.server.public_key, "client")
        with self.assertRaises(ProtocolError):
            accept_challenge(self.client, other_hello, server.challenge)
        changed_header = bytearray(server.challenge)
        changed_header[15] ^= 1
        with self.assertRaises(SecurityError):
            accept_challenge(self.client, hello, bytes(changed_header))

    def test_tampered_hello_and_invalid_key_sizes(self) -> None:
        hello = make_hello(self.client, self.server.public_key, "client")
        with self.assertRaises(SecurityError):
            open_hello(self.server, {"client": self.client.public_key}, hello.packet[:-1] + bytes([hello.packet[-1] ^ 1]))
        with self.assertRaises(ValueError):
            PostQuantumKeyPair(b"x")
        with self.assertRaises(SecurityError):
            seal(b"x", b"message")

    def test_key_files_round_trip_and_refuse_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            private, public = Path(directory) / "client.key", Path(directory) / "client.pub"
            self.client.save(private, public)
            restored = PostQuantumKeyPair.load(private)
            self.assertEqual(restored.public_key, self.client.public_key)
            self.assertEqual(load_public_key(public), self.client.public_key)
            self.assertEqual(restored.open(seal(restored.public_key, b"test")), b"test")
            with self.assertRaises(FileExistsError):
                self.client.save(private, public)

    def test_authentication_precedes_replay_state_changes(self) -> None:
        _, server, client = self.exchange()
        sender = TrafficState(123, client.keys.client_write, client.keys.server_write)
        receiver = TrafficState(123, server.keys.server_write, server.keys.client_write)
        good = sender.seal(MSG_REQUEST, 0, 1, PacketCodec.encode_request("/private", b"secret"), method=1)
        bad = bytearray(good)
        bad[20:24] = (0xFFFFFFFF).to_bytes(4, "big")
        with self.assertRaises(SecurityError):
            receiver.open(PacketCodec.decode(bytes(bad)))
        self.assertFalse(receiver.recv_windows)
        packet = PacketCodec.decode(good)
        self.assertEqual(receiver.open(packet), PacketCodec.encode_request("/private", b"secret"))
        self.assertTrue(receiver.accept(packet))
        self.assertFalse(receiver.accept(packet))
        self.assertNotIn(b"/private", good)
        self.assertNotIn(b"secret", good)
        reply = receiver.seal(MSG_RESPONSE, 0, 1, b"reply")
        self.assertEqual(sender.open(PacketCodec.decode(reply)), b"reply")
        self.assertNotEqual(sender.send_key, receiver.send_key)

    def test_counter_exhaustion_and_no_legacy_downgrade(self) -> None:
        sender = TrafficState(1, secrets.token_bytes(32), secrets.token_bytes(32))
        sender.send_seqs[0] = 0x100000000
        with self.assertRaises(ProtocolError):
            sender.seal(MSG_REQUEST, 0, 1, b"", 1)
        unencrypted = PacketCodec.handshake(MSG_CLOSE, 1, b"")
        with self.assertRaises(ProtocolError):
            PacketCodec.decode(unencrypted)
        hello = bytearray(make_hello(self.client, self.server.public_key, "client").packet)
        hello[4] = 2
        with self.assertRaises(ProtocolError):
            PacketCodec.decode(bytes(hello))
        hello[4] = VERSION
        with self.assertRaises(ProtocolError):
            PacketCodec.decode(bytes(hello) + b"extra")


class ProtocolSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server_identity, self.client_identity = PostQuantumKeyPair(), PostQuantumKeyPair()
        self.server = FastUDPServer(identity=self.server_identity,
                                    trusted_clients={"client": self.client_identity.public_key},
                                    bind="127.0.0.1", port=0)
        self.calls = 0

        @self.server.get("/count")
        async def count():
            self.calls += 1
            return {"calls": self.calls}

        self.server_task = asyncio.create_task(self.server.serve())
        async with asyncio.timeout(2):
            while self.server.transport is None:
                if self.server_task.done():
                    self.server_task.result()
                await asyncio.sleep(0.005)
        self.port = self.server.transport.get_extra_info("sockname")[1]
        self.clients = []

    def client(self, **kwargs):
        values = {"host": "127.0.0.1", "port": self.port, "identity": self.client_identity,
                  "server_public_key": self.server_identity.public_key, "client_id": "client",
                  "timeout": 0.1, "retries": 3}
        values.update(kwargs)
        client = FastUDPClient(**values)
        self.clients.append(client)
        return client

    async def asyncTearDown(self) -> None:
        for client in self.clients:
            await client.close()
        await self.server.close()
        await asyncio.wait_for(self.server_task, 2)

    async def test_untrusted_or_impersonated_client_cannot_connect(self) -> None:
        for values in ({"identity": PostQuantumKeyPair()}, {"client_id": "unknown"}):
            client = self.client(timeout=0.03, retries=0, **values)
            with self.assertRaises(HandshakeError):
                await client.connect()
            self.assertIsNone(client.transport)
            self.assertFalse(self.server.sessions)

    async def test_each_handshake_flight_can_be_retransmitted(self) -> None:
        for kind in (MSG_HELLO, MSG_CHALLENGE, MSG_PROVE, MSG_ACK):
            with self.subTest(kind=kind):
                client = self.client()
                client_send = client._send
                server_send = self.server._send_packet
                dropped = False

                def send_client(data):
                    nonlocal dropped
                    if PacketCodec.decode(data).msg_type == kind and not dropped:
                        dropped = True
                        return
                    client_send(data)

                def send_server(addr, data):
                    nonlocal dropped
                    if PacketCodec.decode(data).msg_type == kind and not dropped:
                        dropped = True
                        return
                    server_send(addr, data)

                with patch.object(client, "_send", side_effect=send_client), patch.object(self.server, "_send_packet", side_effect=send_server):
                    await client.connect()
                    self.assertTrue(dropped)
                    self.assertEqual((await client.get("/count")).status_code, 200)
                await client.close()

    async def test_replayed_request_uses_cached_response_without_handler_repeat(self) -> None:
        client = self.client()
        await client.connect()
        recorded = []
        original = client._send

        def send(data):
            recorded.append(data)
            original(data)

        with patch.object(client, "_send", side_effect=send):
            response = await client.get("/count")
        self.assertEqual(response.json_body(), {"calls": 1})
        request = next(data for data in recorded if PacketCodec.decode(data).msg_type == MSG_REQUEST)
        session = self.server.sessions[client.session.session_id]
        self.server.datagram_received(request, session.client_addr)
        await asyncio.sleep(0.03)
        self.assertEqual(self.calls, 1)

    async def test_tampered_request_does_not_consume_replay_window(self) -> None:
        client = self.client()
        await client.connect()
        request = client.session.crypto.seal(MSG_REQUEST, 7, 42, PacketCodec.encode_request("/count", b""), 1)
        bad = request[:-1] + bytes([request[-1] ^ 1])
        session = self.server.sessions[client.session.session_id]
        self.server.datagram_received(bad, session.client_addr)
        self.assertNotIn(7, session.crypto.recv_windows)
        self.server.datagram_received(request, session.client_addr)
        await asyncio.sleep(0.03)
        self.assertEqual(self.calls, 1)

    async def test_forged_close_and_ack_cannot_change_active_session(self) -> None:
        client = self.client()
        await client.connect()
        sid = client.session.session_id
        server_session = self.server.sessions[sid]
        forged_close = PacketCodec.handshake(MSG_CLOSE, sid, b"")
        self.server.datagram_received(forged_close, server_session.client_addr)
        client._on_datagram(forged_close, client.server_addr)
        client._on_datagram(PacketCodec.handshake(MSG_ACK, sid, b"\x00" * 32), client.server_addr)
        self.assertFalse(client.session.closed)
        self.assertIn(sid, self.server.sessions)
        self.assertEqual((await client.get("/count")).status_code, 200)

    async def test_replayed_prove_cannot_restore_closed_session(self) -> None:
        client = self.client()
        packets = []
        original = client._send

        def send(data):
            packets.append(data)
            original(data)

        with patch.object(client, "_send", side_effect=send):
            await client.connect()
        sid = client.session.session_id
        addr = self.server.sessions[sid].client_addr
        proof = next(data for data in packets if PacketCodec.decode(data).msg_type == MSG_PROVE)
        await client.close()
        await asyncio.sleep(0.03)
        self.assertNotIn(sid, self.server.sessions)
        self.server.datagram_received(proof, addr)
        self.assertNotIn(sid, self.server.sessions)

    async def test_lost_response_reuses_ciphertext_and_does_not_reexecute(self) -> None:
        client = self.client()
        await client.connect()
        responses = []
        original = self.server._send_packet

        def send(addr, data):
            if PacketCodec.decode(data).msg_type == MSG_RESPONSE:
                responses.append(data)
                if len(responses) == 1:
                    return
            original(addr, data)

        with patch.object(self.server, "_send_packet", side_effect=send):
            self.assertEqual((await client.get("/count")).json_body(), {"calls": 1})
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0], responses[1])
        self.assertEqual(self.calls, 1)


if __name__ == "__main__":
    unittest.main()
