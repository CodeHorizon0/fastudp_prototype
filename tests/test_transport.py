from __future__ import annotations

import asyncio
import socket
import unittest
from unittest.mock import patch

from fastudp import FastUDPClient, FastUDPServer, PostQuantumKeyPair
from fastudp import _native
from fastudp.exceptions import ConnectionClosed, HandshakeError, PacketTooLarge


class NativeTransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.endpoints = []
        self.sockets = []
        self.loop = asyncio.get_running_loop()

    async def asyncTearDown(self) -> None:
        for endpoint in self.endpoints:
            endpoint.close()
        for endpoint in self.endpoints:
            await asyncio.wait_for(endpoint.wait_closed(), 2)
        for sock in self.sockets:
            sock.close()

    def raw_socket(self, family: int = socket.AF_INET) -> socket.socket:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        sock.setblocking(False)
        self.sockets.append(sock)
        return sock

    async def listener(self, **kwargs):
        endpoint = await _native.bind("127.0.0.1", 0, **kwargs)
        self.endpoints.append(endpoint)
        return endpoint

    async def client(self, addr, host="127.0.0.1", port=0):
        endpoint = await _native.connect(*addr, host, port)
        self.endpoints.append(endpoint)
        return endpoint

    async def receive(self, endpoint):
        return await asyncio.wait_for(endpoint.recv(), 2)

    async def test_native_client_matches_raw_udp_wire_format(self) -> None:
        raw = self.raw_socket()
        client = await self.client(raw.getsockname())
        for size in (1, 17, 512, 4096):
            payload = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
            client.sendto(payload, raw.getsockname())
            data, addr = await asyncio.wait_for(self.loop.sock_recvfrom(raw, 65536), 2)
            self.assertEqual(data, payload)
            self.assertEqual(addr, client.local_addr())
            await self.loop.sock_sendto(raw, data, addr)
            self.assertEqual(await self.receive(client), (payload, raw.getsockname()))

    async def test_listener_preserves_burst_datagram_boundaries(self) -> None:
        listener = await self.listener()
        raw = self.raw_socket()
        packets = [bytes([index]) * (index * 37 + 1) for index in range(32)]
        for packet in packets:
            await self.loop.sock_sendto(raw, packet, listener.local_addr())
        for packet in packets:
            data, peer = await self.receive(listener)
            self.assertEqual(data, packet)
            self.assertEqual(peer, raw.getsockname())
            listener.sendto(data, peer)
        for packet in packets:
            data, _ = await asyncio.wait_for(self.loop.sock_recvfrom(raw, 65536), 2)
            self.assertEqual(data, packet)

    async def test_multiple_peers_use_same_server_port(self) -> None:
        listener = await self.listener()
        clients = [await self.client(listener.local_addr()) for _ in range(8)]
        for index, client in enumerate(clients):
            client.sendto(bytes([index]), listener.local_addr())
        seen = set()
        for _ in clients:
            data, peer = await self.receive(listener)
            seen.add(data[0])
            listener.sendto(data, peer)
        self.assertEqual(seen, set(range(8)))
        for index, client in enumerate(clients):
            self.assertEqual(await self.receive(client), (bytes([index]), listener.local_addr()))

    async def test_custom_local_port(self) -> None:
        raw = self.raw_socket()
        reservation = self.raw_socket()
        port = reservation.getsockname()[1]
        reservation.close()
        client = await self.client(raw.getsockname(), port=port)
        self.assertEqual(client.local_addr()[1], port)
        client.sendto(b"port", raw.getsockname())
        data, peer = await asyncio.wait_for(self.loop.sock_recvfrom(raw, 65536), 2)
        self.assertEqual((data, peer[1]), (b"port", port))

    async def test_cancelled_receive_can_be_restarted(self) -> None:
        listener = await self.listener()
        with self.assertRaises(TimeoutError):
            await asyncio.wait_for(listener.recv(), 0.02)
        raw = self.raw_socket()
        await self.loop.sock_sendto(raw, b"after cancellation", listener.local_addr())
        self.assertEqual((await self.receive(listener))[0], b"after cancellation")

    async def test_idle_peers_release_capacity(self) -> None:
        listener = await self.listener(max_peers=1, idle_timeout=0.05)
        first = self.raw_socket()
        await self.loop.sock_sendto(first, b"first", listener.local_addr())
        self.assertEqual((await self.receive(listener))[0], b"first")
        await asyncio.sleep(0.1)
        second = self.raw_socket()
        await self.loop.sock_sendto(second, b"second", listener.local_addr())
        self.assertEqual((await self.receive(listener))[0], b"second")

    async def test_limits_and_closed_endpoint(self) -> None:
        listener = await self.listener()
        client = await self.client(listener.local_addr())
        with self.assertRaises(ValueError):
            client.sendto(b"x" * 4097, listener.local_addr())
        with self.assertRaises(ValueError):
            client.sendto(b"x", ("127.0.0.1", 1))
        client.close()
        await client.wait_closed()
        self.assertIsNone(await self.receive(client))
        with self.assertRaises(OSError):
            client.sendto(b"x", listener.local_addr())

    async def test_client_ignores_foreign_sender(self) -> None:
        trusted = self.raw_socket()
        foreign = self.raw_socket()
        client = await self.client(trusted.getsockname())
        await self.loop.sock_sendto(foreign, b"foreign", client.local_addr())
        await self.loop.sock_sendto(trusted, b"trusted", client.local_addr())
        self.assertEqual(await self.receive(client), (b"trusted", trusted.getsockname()))

    async def test_ipv6(self) -> None:
        try:
            raw = self.raw_socket(socket.AF_INET6)
        except OSError:
            self.skipTest("IPv6 loopback is unavailable")
        peer = ("::1", raw.getsockname()[1])
        client = await self.client(peer, host="::1")
        client.sendto(b"ipv6", peer)
        data, addr = await asyncio.wait_for(self.loop.sock_recvfrom(raw, 65536), 2)
        self.assertEqual(data, b"ipv6")
        await self.loop.sock_sendto(raw, data, addr)
        self.assertEqual(await self.receive(client), (b"ipv6", peer))


class FastUDPIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server_identity = PostQuantumKeyPair()
        self.client_identity = PostQuantumKeyPair()
        self.server = FastUDPServer(identity=self.server_identity,
                                    trusted_clients={"test": self.client_identity.public_key},
                                    bind="127.0.0.1", port=0)
        self.handler_entered = asyncio.Event()
        self.handler_release = asyncio.Event()

        @self.server.post("/echo/{name}")
        async def echo(request, name):
            return {"name": name, "body": request.json(), "query": request.query_params}

        @self.server.get("/slow")
        async def slow():
            self.handler_entered.set()
            await self.handler_release.wait()
            return "done"

        self.no_python_udp = patch.object(
            asyncio.get_running_loop(), "create_datagram_endpoint",
            side_effect=AssertionError("Python UDP endpoint must not be used"),
        )
        self.no_python_udp.start()
        self.server_task = asyncio.create_task(self.server.serve())
        async with asyncio.timeout(2):
            while self.server.transport is None:
                if self.server_task.done():
                    self.server_task.result()
                await asyncio.sleep(0.005)
        self.port = self.server.transport.get_extra_info("sockname")[1]
        self.clients = []

    async def asyncTearDown(self) -> None:
        self.handler_release.set()
        for client in self.clients:
            await client.close()
        await self.server.close()
        await asyncio.wait_for(self.server_task, 2)
        self.no_python_udp.stop()

    def client(self, **kwargs):
        client = FastUDPClient(host="localhost", port=self.port, identity=self.client_identity,
                               server_public_key=self.server_identity.public_key, client_id="test", **kwargs)
        self.clients.append(client)
        return client

    async def test_routes_streams_and_not_found_without_python_udp(self) -> None:
        client = self.client()
        session = await client.connect()
        self.assertEqual(client.transport.get_extra_info("backend"), "udp-stream")
        results = await asyncio.gather(*[
            session.channel(index).post(f"/echo/name{index}?key=value", json_data={"index": index})
            for index in range(8)
        ])
        for index, response in enumerate(results):
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json_body(), {
                "name": f"name{index}", "body": {"index": index}, "query": {"key": "value"},
            })
        self.assertEqual((await client.get("/missing")).status_code, 404)
        self.assertFalse(client.pending_requests)
        self.assertTrue(all(not stream.acked for stream in session.streams.values()))

    async def test_oversized_packet_cleans_pending_request(self) -> None:
        client = self.client()
        await client.connect()
        with self.assertRaises(PacketTooLarge):
            await client.post("/echo/large", body=b"x" * 4096)
        self.assertFalse(client.pending_requests)
        self.assertFalse(client.session.get_stream(0).acked)

    async def test_request_cancellation_cleans_pending_state(self) -> None:
        client = self.client()
        await client.connect()
        task = asyncio.create_task(client.get("/slow"))
        await asyncio.wait_for(self.handler_entered.wait(), 2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertFalse(client.pending_requests)
        self.assertFalse(client.session.get_stream(0).acked)
        self.handler_release.set()
        await asyncio.sleep(0.02)

    async def test_handshake_timeout_releases_endpoint(self) -> None:
        client = self.client(timeout=0.05)
        client.server_public_key = PostQuantumKeyPair().public_key
        with self.assertRaises(HandshakeError):
            await client.connect()
        self.assertIsNone(client.transport)
        await asyncio.sleep(0)
        pending = [task for task in asyncio.all_tasks() if "_wait_session_ready" in task.get_coro().__qualname__]
        self.assertEqual(pending, [])

    async def test_reconnect_uses_fresh_keys(self) -> None:
        client = self.client()
        session = await client.connect()
        await client.close()
        resumed = await client.connect()
        self.assertNotEqual(session.session_id, resumed.session_id)
        self.assertNotEqual(session.crypto.send_key, resumed.crypto.send_key)
        self.assertNotEqual(session.crypto.recv_key, resumed.crypto.recv_key)
        response = await client.post("/echo/resumed", json_data={"ok": True})
        self.assertEqual(response.status_code, 200)

    async def test_server_close_finishes_serve_and_releases_port(self) -> None:
        await self.server.close()
        await asyncio.wait_for(asyncio.shield(self.server_task), 2)
        endpoint = await _native.bind("127.0.0.1", self.port)
        endpoint.close()
        await endpoint.wait_closed()

    async def test_server_task_cancellation_closes_transport(self) -> None:
        self.server_task.cancel()
        await asyncio.wait_for(self.server_task, 2)
        self.assertIsNone(self.server.transport)

    async def test_client_close_fails_pending_request(self) -> None:
        client = self.client()
        await client.connect()
        task = asyncio.create_task(client.get("/slow"))
        await asyncio.wait_for(self.handler_entered.wait(), 2)
        await client.close()
        with self.assertRaises(ConnectionClosed):
            await asyncio.wait_for(task, 2)
        self.assertFalse(client.pending_requests)
        self.handler_release.set()
        await asyncio.sleep(0.02)


if __name__ == "__main__":
    unittest.main()
