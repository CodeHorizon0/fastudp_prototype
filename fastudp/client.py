from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import secrets
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any

from .codec import PacketCodec
from .constants import (
    CONTROL_STREAM_ID, DEFAULT_RETRIES, DEFAULT_STREAM_LIMIT, DEFAULT_TIMEOUT,
    MAX_BODY_BYTES, MAX_CLIENT_ID_BYTES, METHOD_CODES, MSG_ACK, MSG_CHALLENGE,
    MSG_CLOSE, MSG_FRAME_ACK, MSG_KEY_REQUEST, MSG_KEY_RESPONSE, MSG_PATH_CHALLENGE, MSG_PATH_RESPONSE, MSG_PONG,
    MSG_PROVE, MSG_REQUEST, MSG_RESPONSE,
)
from .exceptions import ConnectionClosed, HandshakeError, PacketTooLarge, ProtocolError, RequestTimeout, SecurityError
from .handshake import ClientHello, Negotiated, accept_challenge, confirmation, make_hello, verify_confirmation
from .pq import PostQuantumKeyPair, native, validate_public_key
from .pairing import PairingCode
from .routing import Response
from .security import TrafficState
from .storage import SecurityStore, default_state_directory, is_local_host
from .transport import RustDatagramTransport, create_rust_endpoint


@dataclass(slots=True)
class StreamState:
    stream_id: int
    next_request_id: int = 1
    acked: dict[int, asyncio.Event] = field(default_factory=dict)


@dataclass(slots=True)
class TransportSession:
    client: FastUDPClient
    session_id: int
    server_addr: tuple[str, int]
    client_id: str
    crypto: TrafficState = field(repr=False)
    streams: dict[int, StreamState] = field(default_factory=dict)
    closed: bool = False

    def channel(self, stream_id: int) -> TransportChannel:
        self.get_stream(stream_id)
        return TransportChannel(self, stream_id)

    def get_stream(self, stream_id: int) -> StreamState:
        if not isinstance(stream_id, int) or not 0 <= stream_id < CONTROL_STREAM_ID:
            raise ValueError("stream_id must be between 0 and 4294967294")
        if self.closed:
            raise ConnectionClosed("session is closed")
        stream = self.streams.get(stream_id)
        if stream is None:
            if len(self.streams) >= self.client.max_streams:
                raise ProtocolError("stream limit reached")
            stream = StreamState(stream_id)
            self.streams[stream_id] = stream
        return stream


class TransportChannel:
    def __init__(self, session: TransportSession, stream_id: int) -> None:
        self.session = session
        self.stream_id = stream_id

    async def request(self, method: str, path: str, *, body: bytes | None = None,
                      json_data: Any = None, timeout: float | None = None,
                      retries: int | None = None) -> Response:
        if self.session.closed or self.session.client.session is not self.session:
            raise ConnectionClosed("channel belongs to a closed session")
        return await self.session.client.request(method, path, body=body, json_data=json_data,
                                                 timeout=timeout, retries=retries, stream_id=self.stream_id)

    async def get(self, path: str, *, timeout: float | None = None, retries: int | None = None) -> Response:
        return await self.request("GET", path, timeout=timeout, retries=retries)

    async def post(self, path: str, *, body: bytes | None = None, json_data: Any = None,
                   timeout: float | None = None, retries: int | None = None) -> Response:
        return await self.request("POST", path, body=body, json_data=json_data, timeout=timeout, retries=retries)


class ClientDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, client: FastUDPClient) -> None:
        self.client = client

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.client.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.client._on_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        self.client._transport_error(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        self.client.transport = None
        self.client._transport_error(exc or ConnectionClosed("transport closed"))
        if self.client.closed is not None and not self.client.closed.done():
            self.client.closed.set_result(True)


class FastUDPClient:
    def __init__(self, *, host: str, port: int, identity: PostQuantumKeyPair | None = None,
                 server_public_key: bytes | None = None, client_id: str | None = None,
                 pairing_code: str | None = None, state_dir: str | Path | None = None,
                 local_host: str = "0.0.0.0",
                 local_port: int = 0, timeout: float = DEFAULT_TIMEOUT,
                 retries: int = DEFAULT_RETRIES, max_streams: int = DEFAULT_STREAM_LIMIT) -> None:
        self._state_base = Path(state_dir) if state_dir is not None else default_state_directory()
        self._state = None
        if identity is None or server_public_key is None or state_dir is not None:
            self._state = SecurityStore(self._state_base / "client")
            identity = self._state.identity(identity)
        if client_id is None:
            client_id = "client-" + identity.fingerprint[:24]
        if not client_id or len(client_id.encode("utf-8")) > MAX_CLIENT_ID_BYTES:
            raise ValueError("invalid client_id length")
        if timeout <= 0 or retries < 0 or max_streams < 1:
            raise ValueError("invalid timeout, retries or max_streams")
        self.host, self.port = host, port
        self.identity = identity
        self._automatic_pin = server_public_key is None
        self.server_public_key = validate_public_key(server_public_key) if server_public_key is not None else None
        self._configured_pairing = PairingCode.parse(pairing_code) if pairing_code is not None else None
        self._pairing: PairingCode | None = None
        self.client_id = client_id
        self.local_host, self.local_port = local_host, local_port
        self.timeout, self.retries, self.max_streams = timeout, retries, max_streams
        self.loop: asyncio.AbstractEventLoop | None = None
        self.transport: RustDatagramTransport | None = None
        self.protocol: ClientDatagramProtocol | None = None
        self.closed: asyncio.Future[bool] | None = None
        self.session: TransportSession | None = None
        self.server_addr = (host, port)
        self.pending_requests: dict[tuple[int, int], asyncio.Future[Response]] = {}
        self._ready: asyncio.Future[TransportSession] | None = None
        self._hello: ClientHello | None = None
        self._negotiated: Negotiated | None = None
        self._retry_packet = b""
        self._challenge_task: asyncio.Task[None] | None = None
        self._connecting = False
        self._discovery: asyncio.Future[bytes] | None = None
        self._discovery_nonce = b""

    async def _resolve_server_key(self) -> None:
        if not self._automatic_pin:
            self._pairing = self._configured_pairing
            if self._pairing is not None:
                self._pairing.verify_server(self.server_public_key)
            return
        cached = await asyncio.to_thread(self._state.server, self.host, self.port)
        self._pairing = self._configured_pairing
        if self._pairing is None and is_local_host(self.host):
            directory = self._state_base / f"server-{self.port}"
            if directory.is_dir():
                local_store = SecurityStore(directory)
                code = await asyncio.to_thread(local_store.local_invitation)
                if code is not None:
                    self._pairing = PairingCode.parse(code)
                if cached is None:
                    cached = await asyncio.to_thread(local_store.public_identity)
        if cached is None and self._pairing is None:
            raise SecurityError("First connection requires a pairing code from the server (--pair-code)")
        self.server_public_key = cached
        self._discovery = asyncio.get_running_loop().create_future()
        self._discovery_nonce = secrets.token_bytes(16)
        body = self._discovery_nonce + bytes(native().PQC_PUBLIC_KEY_SIZE)
        request = PacketCodec.handshake(MSG_KEY_REQUEST, 0, body)
        try:
            for attempt in range(self.retries + 1):
                self._send(request)
                try:
                    self.server_public_key = await asyncio.wait_for(asyncio.shield(self._discovery), self.timeout)
                    return
                except TimeoutError:
                    if attempt == self.retries:
                        raise HandshakeError("Server key discovery timed out") from None
        finally:
            if not self._discovery.done():
                self._discovery.cancel()
            elif not self._discovery.cancelled():
                self._discovery.exception()
            self._discovery = None
            self._discovery_nonce = b""

    async def connect(self) -> TransportSession:
        if self.transport is not None or self._connecting:
            raise ProtocolError("client is already connected or connecting")
        self._connecting = True
        self.loop = asyncio.get_running_loop()
        self.closed = self.loop.create_future()
        self._ready = self.loop.create_future()
        self.session = None
        try:
            self.protocol = ClientDatagramProtocol(self)
            self.transport = await create_rust_endpoint(
                self.protocol, local_addr=(self.local_host, self.local_port), remote_addr=(self.host, self.port),
            )
            self.server_addr = self.transport.get_extra_info("peername")
            await self._resolve_server_key()
            token = self._pairing.token if self._pairing is not None else None
            self._hello = await asyncio.to_thread(make_hello, self.identity, self.server_public_key, self.client_id, token)
            self._retry_packet = self._hello.packet
            for attempt in range(self.retries + 1):
                self._send(self._retry_packet)
                try:
                    session = await asyncio.wait_for(asyncio.shield(self._ready), self.timeout)
                    if self._automatic_pin:
                        await asyncio.to_thread(self._state.trust_server, self.host, self.port, self.server_public_key)
                    self._configured_pairing = None
                    self._pairing = None
                    return session
                except TimeoutError:
                    if attempt == self.retries:
                        raise HandshakeError("X-Wing handshake timeout or peer authentication failed") from None
            raise HandshakeError("handshake failed")
        except BaseException:
            await self.close()
            if self._ready.done() and not self._ready.cancelled():
                self._ready.exception()
            raise
        finally:
            self._connecting = False

    def channel(self, stream_id: int) -> TransportChannel:
        if self.session is None:
            raise ProtocolError("connect first")
        return self.session.channel(stream_id)

    async def close(self) -> None:
        if self._challenge_task is not None:
            self._challenge_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._challenge_task
            self._challenge_task = None
        transport = self.transport
        if transport is not None:
            try:
                if self.session is not None and not self.session.closed:
                    with contextlib.suppress(OSError, ProtocolError):
                        self._send(self.session.crypto.seal(MSG_CLOSE, CONTROL_STREAM_ID, 0, b""))
            finally:
                transport.close()
                await transport.wait_closed()
                self.transport = None
        self._transport_error(ConnectionClosed("client closed"))
        if self._ready is not None and not self._ready.done():
            self._ready.cancel()
        self._hello = None
        self._negotiated = None
        self._pairing = None
        self._retry_packet = b""
        if self.closed is not None and not self.closed.done():
            self.closed.set_result(True)

    def _transport_error(self, exc: Exception) -> None:
        if self._ready is not None and not self._ready.done():
            self._ready.set_exception(exc)
        if self._discovery is not None and not self._discovery.done():
            self._discovery.set_exception(exc)
        if self.session is not None:
            self.session.closed = True
        for future in self.pending_requests.values():
            if not future.done():
                future.set_exception(exc)
        self.pending_requests.clear()

    def _send(self, packet: bytes) -> None:
        if self.transport is None:
            raise ConnectionClosed("transport is closed")
        self.transport.sendto(packet, self.server_addr)

    async def _process_challenge(self, data: bytes) -> None:
        hello = self._hello
        if hello is None:
            return
        try:
            negotiated = await asyncio.to_thread(accept_challenge, self.identity, hello, data)
            if self._hello is not hello or self.transport is None:
                return
            self._negotiated = negotiated
            self._retry_packet = confirmation(negotiated, MSG_PROVE)
            self._send(self._retry_packet)
        except (ProtocolError, ValueError, UnicodeError):
            return

    def _on_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if addr != self.server_addr:
            return
        try:
            packet = PacketCodec.decode(data)
            if packet.msg_type == MSG_KEY_RESPONSE:
                if self._discovery is None or self._discovery.done() or len(packet.body) != 16 + native().PQC_PUBLIC_KEY_SIZE:
                    return
                if not hmac.compare_digest(packet.body[:16], self._discovery_nonce):
                    return
                public = validate_public_key(packet.body[16:])
                try:
                    if self.server_public_key is not None and not hmac.compare_digest(self.server_public_key, public):
                        raise SecurityError("Server identity key changed; automatic replacement refused")
                    if self._pairing is not None:
                        self._pairing.verify_server(public)
                except SecurityError as exc:
                    self._discovery.set_exception(exc)
                else:
                    self._discovery.set_result(public)
                return
            if packet.msg_type == MSG_CHALLENGE:
                if self._ready is None or self._ready.done() or self._hello is None:
                    return
                if self._negotiated is not None:
                    if self._negotiated.challenge == data:
                        self._send(self._retry_packet)
                    return
                if self._challenge_task is None or self._challenge_task.done():
                    self._challenge_task = asyncio.create_task(self._process_challenge(data))
                return
            if packet.msg_type == MSG_ACK:
                negotiated = self._negotiated
                if negotiated is None or self._ready is None or self._ready.done():
                    return
                if not verify_confirmation(negotiated, data, MSG_ACK):
                    return
                crypto = TrafficState(negotiated.session_id, negotiated.keys.client_write,
                                      negotiated.keys.server_write, self.max_streams)
                self.session = TransportSession(self, negotiated.session_id, self.server_addr, self.client_id, crypto)
                self._ready.set_result(self.session)
                self._hello = None
                self._negotiated = None
                self._retry_packet = b""
                return
            session = self.session
            if session is None or session.closed or packet.session_id != session.session_id:
                return
            plain = session.crypto.open(packet)
            if not session.crypto.accept(packet):
                return
            if packet.msg_type == MSG_RESPONSE:
                status, content_type, body = PacketCodec.decode_body_plain(plain)
                future = self.pending_requests.get((packet.stream_id, packet.request_id))
                if future is not None and not future.done():
                    future.set_result(Response(status, content_type, body))
            elif packet.msg_type == MSG_FRAME_ACK:
                stream = session.streams.get(packet.stream_id)
                if stream is not None and packet.request_id in stream.acked:
                    stream.acked[packet.request_id].set()
            elif packet.msg_type == MSG_PATH_CHALLENGE and packet.stream_id == CONTROL_STREAM_ID and len(plain) == 16:
                self._send(session.crypto.seal(MSG_PATH_RESPONSE, CONTROL_STREAM_ID, 0, plain))
            elif packet.msg_type == MSG_CLOSE and packet.stream_id == CONTROL_STREAM_ID and not plain:
                self._transport_error(ConnectionClosed("server closed session"))
        except (ProtocolError, ValueError, UnicodeError, OSError):
            return

    async def request(self, method: str, path: str, *, body: bytes | None = None,
                      json_data: Any = None, timeout: float | None = None,
                      retries: int | None = None, stream_id: int = 0) -> Response:
        session = self.session
        if session is None:
            raise ProtocolError("connect first")
        if session.closed:
            raise ConnectionClosed("session is closed")
        if body is not None and json_data is not None:
            raise ValueError("use body or json_data")
        if json_data is not None:
            body = json.dumps(json_data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        body = b"" if body is None else body
        if len(body) > MAX_BODY_BYTES:
            raise PacketTooLarge("request body too large")
        timeout = self.timeout if timeout is None else timeout
        retries = self.retries if retries is None else retries
        if timeout <= 0 or retries < 0:
            raise ValueError("invalid timeout or retries")
        method_code = METHOD_CODES.get(method.upper(), 0)
        if not method_code:
            raise ValueError("unsupported method")
        stream = session.get_stream(stream_id)
        request_id = stream.next_request_id
        if request_id > 0xFFFFFFFF:
            raise ProtocolError("request identifiers exhausted; reconnect")
        stream.next_request_id += 1
        packet = session.crypto.seal(MSG_REQUEST, stream_id, request_id, PacketCodec.encode_request(path, body), method_code)
        future = asyncio.get_running_loop().create_future()
        self.pending_requests[(stream_id, request_id)] = future
        stream.acked[request_id] = asyncio.Event()
        try:
            for attempt in range(retries + 1):
                self._send(packet)
                try:
                    return await asyncio.wait_for(asyncio.shield(future), timeout)
                except TimeoutError:
                    if attempt == retries:
                        raise RequestTimeout(f"request timed out: {method} {path}") from None
            raise RequestTimeout("request timed out")
        finally:
            self.pending_requests.pop((stream_id, request_id), None)
            stream.acked.pop(request_id, None)
            if not future.done():
                future.cancel()

    async def get(self, path: str, *, timeout: float | None = None, retries: int | None = None,
                  stream_id: int = 0) -> Response:
        return await self.request("GET", path, timeout=timeout, retries=retries, stream_id=stream_id)

    async def post(self, path: str, *, body: bytes | None = None, json_data: Any = None,
                   timeout: float | None = None, retries: int | None = None, stream_id: int = 0) -> Response:
        return await self.request("POST", path, body=body, json_data=json_data,
                                  timeout=timeout, retries=retries, stream_id=stream_id)
