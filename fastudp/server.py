from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import math
import secrets
import time
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from .codec import Packet, PacketCodec
from .constants import (
    CONTROL_STREAM_ID, DEFAULT_BURST, DEFAULT_PATH_VALIDATION_TTL, DEFAULT_RATE,
    DEFAULT_RESPONSE_CACHE_TTL, DEFAULT_STREAM_LIMIT, MAX_CLIENT_ID_BYTES, MAX_PENDING_TTL,
    MAX_SESSION_TTL, METHOD_NAMES, MSG_ACK, MSG_CLOSE, MSG_FRAME_ACK, MSG_HELLO,
    MSG_KEY_REQUEST, MSG_KEY_RESPONSE, MSG_PATH_CHALLENGE, MSG_PATH_RESPONSE, MSG_PING,
    MSG_PONG, MSG_PROVE, MSG_REQUEST, MSG_RESPONSE,
)
from .exceptions import PacketTooLarge, ProtocolError, RouteNotFound, SecurityError
from .handshake import Negotiated, confirmation, make_challenge, open_hello, verify_confirmation
from .pq import PostQuantumKeyPair, validate_public_key
from .pairing import PairingCode
from .routing import FastUDPApp, Request, Response, TransportSessionProxy, build_handler_kwargs, normalize_response, split_path
from .security import TokenBucket, TrafficState, digest
from .transport import RustDatagramTransport, create_rust_endpoint
from .storage import SecurityStore, default_state_directory

Address = tuple[str, int]


@dataclass(slots=True, repr=False)
class PendingHandshake:
    client_id: str
    client_addr: Address
    hello_hash: bytes
    negotiated: Negotiated
    expires_at: float
    activated: bool = False
    enrollment_digest: bytes | None = None
    enrollment_public: bytes | None = None
    activating: bool = False


@dataclass(slots=True)
class SessionState:
    session_id: int
    client_id: str
    client_addr: Address
    crypto: TrafficState = field(repr=False)
    expires_at: float
    closed: bool = False
    response_cache: dict[tuple[int, int], tuple[bytes, bytes, float]] = field(default_factory=dict, repr=False)
    inflight_requests: dict[tuple[int, int], bytes] = field(default_factory=dict, repr=False)
    tasks: set[asyncio.Task[None]] = field(default_factory=set, repr=False)
    path_validation: dict[Address, tuple[bytes, float]] = field(default_factory=dict, repr=False)


class FastUDPServer(asyncio.DatagramProtocol):
    def __init__(self, *, identity: PostQuantumKeyPair | None = None,
                 trusted_clients: Mapping[str, bytes] | None = None, state_dir: str | Path | None = None,
                 bind: str = "0.0.0.0", port: int = 9999,
                 rate_limit_per_ip: float = DEFAULT_RATE, burst_per_ip: float = DEFAULT_BURST,
                 session_ttl: float = MAX_SESSION_TTL, pending_ttl: float = MAX_PENDING_TTL,
                 max_clients: int = 65535, max_streams_per_session: int = DEFAULT_STREAM_LIMIT,
                 response_cache_ttl: float = DEFAULT_RESPONSE_CACHE_TTL,
                 path_validation_ttl: float = DEFAULT_PATH_VALIDATION_TTL,
                 max_pending: int = 1024, max_crypto_tasks: int = 16,
                 max_cached_responses: int = 1024, logger: logging.Logger | None = None) -> None:
        if min(session_ttl, pending_ttl, response_cache_ttl, path_validation_ttl) <= 0:
            raise ValueError("timeouts must be positive")
        if min(max_clients, max_streams_per_session, max_pending, max_crypto_tasks, max_cached_responses) < 1:
            raise ValueError("limits must be positive")
        self._state = None
        if identity is None or trusted_clients is None or state_dir is not None:
            base = Path(state_dir) if state_dir is not None else default_state_directory()
            self._state = SecurityStore(base / f"server-{port}")
            identity = self._state.identity(identity)
            if trusted_clients is None:
                trusted_clients = self._state.clients()
        self.identity = identity
        self.trusted_clients = {}
        for client_id, public in (trusted_clients or {}).items():
            if not client_id or len(client_id.encode("utf-8")) > MAX_CLIENT_ID_BYTES:
                raise ValueError("invalid trusted client_id")
            self.trusted_clients[client_id] = validate_public_key(public)
        self.bind, self.port = bind, port
        self.rate_limit_per_ip, self.burst_per_ip = rate_limit_per_ip, burst_per_ip
        self.session_ttl, self.pending_ttl = session_ttl, pending_ttl
        self.max_clients, self.max_streams_per_session = max_clients, max_streams_per_session
        self.response_cache_ttl, self.path_validation_ttl = response_cache_ttl, path_validation_ttl
        self.max_pending, self.max_crypto_tasks = max_pending, max_crypto_tasks
        self.max_cached_responses = max_cached_responses
        self.app = FastUDPApp()
        self.router = self.app.router
        self.loop: asyncio.AbstractEventLoop | None = None
        self.transport: RustDatagramTransport | None = None
        self.sessions: dict[int, SessionState] = {}
        self.pending: dict[int, PendingHandshake] = {}
        self._hello_index: dict[tuple[Address, bytes], int] = {}
        self._hello_tasks: dict[tuple[Address, bytes], asyncio.Task[None]] = {}
        self.rate_limits: dict[str, TokenBucket] = {}
        self._cleanup_task: asyncio.Task[None] | None = None
        self._closed = False
        self.logger = logger or logging.getLogger("fastudp.server")
        self._invitations: dict[bytes, float] = {}
        self._reserved_invitations: dict[bytes, int] = {}
        self._enrollment_tasks: set[asyncio.Task[None]] = set()
        self.pairing_code: str | None = None
        if self._state is not None and not self.trusted_clients:
            self.create_invitation()

    def create_invitation(self, ttl: float = 300.0) -> str:
        if not math.isfinite(ttl) or ttl <= 0 or ttl > 3600:
            raise ValueError("pairing lifetime must be between 0 and 3600 seconds")
        now = time.monotonic()
        self._invitations = {key: expiry for key, expiry in self._invitations.items() if expiry > now}
        if len(self._invitations) >= 16:
            raise ProtocolError("too many pending pairing invitations")
        invitation = PairingCode.create(self.identity.public_key)
        code = invitation.encode()
        if self._state is not None:
            self._state.save_local_invitation(code, time.time() + ttl)
        self._invitations[digest(invitation.token)] = now + ttl
        self.pairing_code = code
        return code

    def route(self, path: str, methods: Sequence[str]):
        return self.app.route(path, methods)

    def get(self, path: str):
        return self.app.get(path)

    def post(self, path: str):
        return self.app.post(path)

    def put(self, path: str):
        return self.app.put(path)

    def delete(self, path: str):
        return self.app.delete(path)

    def patch(self, path: str):
        return self.app.patch(path)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        self.loop = asyncio.get_running_loop()
        self._cleanup_task = self.loop.create_task(self._cleanup_loop())
        self.logger.info("X-Wing server listening on %s", transport.get_extra_info("sockname"))

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None:
            self.logger.error("connection lost: %r", exc)
        if self._cleanup_task is not None:
            self._cleanup_task.cancel()
        self.transport = None

    def error_received(self, exc: Exception) -> None:
        self.logger.warning("UDP transport error: %r", exc)

    async def serve(self) -> None:
        if self.transport is not None:
            raise ProtocolError("server is already running")
        self._closed = False
        if self._state is not None and not self.trusted_clients and not self._invitations:
            self.create_invitation()
        transport = await create_rust_endpoint(
            self, local_addr=(self.bind, self.port), max_peers=self.max_clients + self.max_pending,
            idle_timeout=max(self.session_ttl, self.pending_ttl, 1.0),
        )
        try:
            await transport.wait_closed()
        except asyncio.CancelledError:
            pass
        finally:
            await self.close()

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        tasks = list(self._hello_tasks.values()) + list(self._enrollment_tasks)
        for session in self.sessions.values():
            with contextlib.suppress(OSError, ProtocolError):
                self._send_packet(session.client_addr, session.crypto.seal(MSG_CLOSE, CONTROL_STREAM_ID, 0, b""))
            session.closed = True
            tasks.extend(session.tasks)
        if self._cleanup_task is not None:
            tasks.append(self._cleanup_task)
            self._cleanup_task = None
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self.transport is not None:
            transport = self.transport
            transport.close()
            await transport.wait_closed()
            self.transport = None
        self.pending.clear()
        self._hello_index.clear()
        self._hello_tasks.clear()
        self.sessions.clear()
        self.rate_limits.clear()
        self._invitations.clear()
        self._reserved_invitations.clear()
        self.pairing_code = None

    def _rate_allow(self, ip: str) -> bool:
        bucket = self.rate_limits.get(ip)
        if bucket is None:
            if len(self.rate_limits) >= self.max_clients + self.max_pending:
                return False
            bucket = TokenBucket(self.rate_limit_per_ip, self.burst_per_ip)
            self.rate_limits[ip] = bucket
        return bucket.allow()

    def datagram_received(self, data: bytes, addr: Address) -> None:
        if self.transport is None or self._closed or not self._rate_allow(addr[0]):
            return
        try:
            packet = PacketCodec.decode(data)
            if packet.msg_type == MSG_KEY_REQUEST:
                public = self.identity.public_key
                if len(packet.body) == 16 + len(public) and not any(packet.body[16:]):
                    response = PacketCodec.handshake(MSG_KEY_RESPONSE, 0, packet.body[:16] + public)
                    self._send_packet(addr, response)
                return
            if packet.msg_type == MSG_HELLO:
                self._schedule_hello(data, addr)
                return
            if packet.msg_type == MSG_PROVE:
                self._handle_prove(data, packet, addr)
                return
            session = self.sessions.get(packet.session_id)
            if session is None or session.closed or session.expires_at <= time.monotonic():
                return
            if packet.msg_type not in (MSG_REQUEST, MSG_CLOSE, MSG_PING, MSG_PONG, MSG_PATH_RESPONSE):
                return
            plain = session.crypto.open(packet)
            if not self._validate_address(session, packet, plain, addr):
                return
            session.expires_at = time.monotonic() + self.session_ttl
            if packet.msg_type == MSG_REQUEST:
                self._handle_request(session, packet, plain, digest(data))
                return
            if packet.stream_id != CONTROL_STREAM_ID or not session.crypto.accept(packet):
                return
            if packet.msg_type == MSG_CLOSE and not plain:
                self._drop_session(session.session_id)
            elif packet.msg_type == MSG_PING:
                self._send_packet(addr, session.crypto.seal(MSG_PONG, CONTROL_STREAM_ID, packet.request_id, plain))
        except (ProtocolError, ValueError, UnicodeError, OSError) as exc:
            self.logger.debug("packet rejected from %s: %s", addr, exc)

    def _schedule_hello(self, data: bytes, addr: Address) -> None:
        key = (addr, digest(data))
        sid = self._hello_index.get(key)
        pending = self.pending.get(sid) if sid is not None else None
        if pending is not None and pending.expires_at > time.monotonic():
            self._send_packet(addr, pending.negotiated.challenge)
            return
        if key in self._hello_tasks or len(self._hello_tasks) >= self.max_crypto_tasks:
            return
        if len(self.pending) + len(self._hello_tasks) >= self.max_pending:
            return
        if len(self.sessions) >= self.max_clients:
            return
        self._hello_tasks[key] = asyncio.create_task(self._handle_hello(data, addr, key))

    async def _handle_hello(self, data: bytes, addr: Address, key: tuple[Address, bytes]) -> None:
        reserved = None
        sid = None
        try:
            hello = await asyncio.to_thread(open_hello, self.identity, dict(self.trusted_clients), data,
                                             dict(self._invitations))
            sid = secrets.randbits(64) or 1
            while sid in self.pending or sid in self.sessions:
                sid = secrets.randbits(64) or 1
            reserved = hello.enrollment_digest
            if reserved is not None:
                if self._invitations.get(reserved, 0) <= time.monotonic() or reserved in self._reserved_invitations:
                    return
                self._reserved_invitations[reserved] = sid
            negotiated = await asyncio.to_thread(make_challenge, hello, data, sid)
            if self._closed:
                return
            self.pending[sid] = PendingHandshake(
                hello.client_id, addr, key[1], negotiated, time.monotonic() + self.pending_ttl,
                enrollment_digest=reserved,
                enrollment_public=hello.client_public if reserved is not None else None,
            )
            self._hello_index[key] = sid
            self._send_packet(addr, negotiated.challenge)
        except (ProtocolError, ValueError, UnicodeError, OSError) as exc:
            self.logger.debug("handshake rejected from %s: %s", addr, exc)
        finally:
            self._hello_tasks.pop(key, None)
            if reserved is not None and sid not in self.pending and self._reserved_invitations.get(reserved) == sid:
                self._reserved_invitations.pop(reserved, None)

    def _handle_prove(self, data: bytes, packet: Packet, addr: Address) -> None:
        pending = self.pending.get(packet.session_id)
        if pending is None or pending.client_addr != addr or pending.expires_at <= time.monotonic():
            return
        if not verify_confirmation(pending.negotiated, data, MSG_PROVE):
            return
        if pending.enrollment_digest is not None and not pending.activated:
            if not pending.activating and self._invitations.get(pending.enrollment_digest, 0) > time.monotonic():
                pending.activating = True
                task = asyncio.create_task(self._finish_enrollment(pending))
                self._enrollment_tasks.add(task)
                task.add_done_callback(self._enrollment_tasks.discard)
            return
        self._activate_session(pending)

    async def _finish_enrollment(self, pending: PendingHandshake) -> None:
        try:
            if len(self.sessions) >= self.max_clients:
                return
            public = pending.enrollment_public
            if public is None:
                raise SecurityError("missing enrollment public key")
            old = self.trusted_clients.get(pending.client_id)
            if old is not None and not secrets.compare_digest(old, public):
                raise SecurityError("client identity changed during enrollment")
            if self._state is not None:
                await asyncio.to_thread(self._state.trust_client, pending.client_id, public)
            if self._closed:
                return
            self.trusted_clients[pending.client_id] = public
            self._invitations.pop(pending.enrollment_digest, None)
            self._reserved_invitations.pop(pending.enrollment_digest, None)
            if self.pairing_code is not None and digest(PairingCode.parse(self.pairing_code).token) == pending.enrollment_digest:
                self.pairing_code = None
            self._activate_session(pending)
            if self._state is not None:
                try:
                    await asyncio.to_thread(self._state.clear_local_invitation, pending.enrollment_digest)
                except (OSError, ValueError, ProtocolError) as exc:
                    self.logger.debug("local pairing file cleanup failed: %s", exc)
        except (OSError, ProtocolError) as exc:
            self.logger.error("pairing could not be saved: %s", exc)
        finally:
            pending.activating = False

    def _activate_session(self, pending: PendingHandshake) -> None:
        sid = pending.negotiated.session_id
        if not pending.activated:
            if len(self.sessions) >= self.max_clients:
                return
            keys = pending.negotiated.keys
            crypto = TrafficState(sid, keys.server_write, keys.client_write, self.max_streams_per_session)
            self.sessions[sid] = SessionState(sid, pending.client_id, pending.client_addr,
                                                           crypto, time.monotonic() + self.session_ttl)
            pending.activated = True
        session = self.sessions.get(sid)
        if session is not None and not session.closed:
            self._send_packet(pending.client_addr, confirmation(pending.negotiated, MSG_ACK))

    def _validate_address(self, session: SessionState, packet: Packet, plain: bytes, addr: Address) -> bool:
        if addr == session.client_addr:
            return True
        pending = session.path_validation.get(addr)
        if packet.msg_type == MSG_PATH_RESPONSE and packet.stream_id == CONTROL_STREAM_ID:
            if pending is not None and pending[1] > time.monotonic() and secrets.compare_digest(pending[0], plain):
                session.path_validation.pop(addr, None)
                session.client_addr = addr
                return True
            return False
        if pending is None or pending[1] <= time.monotonic():
            if len(session.path_validation) >= 8:
                return False
            token = secrets.token_bytes(16)
            session.path_validation[addr] = (token, time.monotonic() + self.path_validation_ttl)
            self._send_packet(addr, session.crypto.seal(MSG_PATH_CHALLENGE, CONTROL_STREAM_ID, 0, token))
        return False

    def _handle_request(self, session: SessionState, packet: Packet, plain: bytes, request_hash: bytes) -> None:
        if packet.stream_id == CONTROL_STREAM_ID or not packet.request_id:
            return
        key = (packet.stream_id, packet.request_id)
        cached = session.response_cache.get(key)
        if cached is not None:
            if cached[0] == request_hash and cached[2] > time.monotonic():
                self._send_packet(session.client_addr, cached[1])
            return
        if key in session.inflight_requests:
            return
        if not session.crypto.accept(packet):
            return
        path, body = PacketCodec.decode_request(plain)
        route_path, query = split_path(path)
        if len(session.inflight_requests) >= self.max_streams_per_session:
            self._send_response(session, packet, request_hash, Response.text("too many requests", 429))
            return
        self._send_packet(session.client_addr, session.crypto.seal(MSG_FRAME_ACK, packet.stream_id, packet.request_id, b""))
        try:
            handler, params = self.router.match(METHOD_NAMES[packet.method], route_path)
        except RouteNotFound:
            self._send_response(session, packet, request_hash, Response.json({"detail": "not found"}, 404))
            return
        request = Request(self.app, TransportSessionProxy(session, self), METHOD_NAMES[packet.method],
                          route_path, path, query, params, body, packet.stream_id, packet.request_id)
        session.inflight_requests[key] = request_hash
        task = asyncio.create_task(self._run_request(session, packet, request_hash, handler, request))
        session.tasks.add(task)
        task.add_done_callback(session.tasks.discard)

    async def _run_request(self, session: SessionState, packet: Packet, request_hash: bytes,
                           handler: Callable[..., Any], request: Request) -> None:
        try:
            result = handler(**build_handler_kwargs(handler, request))
            if inspect.isawaitable(result):
                result = await result
            response = normalize_response(result)
        except asyncio.CancelledError:
            return
        except Exception:
            self.logger.exception("request handler failed")
            response = Response.json({"detail": "internal server error"}, 500)
        finally:
            session.inflight_requests.pop((packet.stream_id, packet.request_id), None)
        if not self._closed and not session.closed:
            try:
                self._send_response(session, packet, request_hash, response)
            except (OSError, ProtocolError) as exc:
                self.logger.debug("response send failed: %s", exc)

    def _send_response(self, session: SessionState, request: Packet, request_hash: bytes, response: Response) -> None:
        try:
            plain = PacketCodec.encode_body_plain(response.status_code, response.content_type, response.body)
            packet = session.crypto.seal(MSG_RESPONSE, request.stream_id, request.request_id, plain)
        except (PacketTooLarge, ProtocolError):
            plain = PacketCodec.encode_body_plain(500, "text/plain", b"response exceeds protocol limit")
            packet = session.crypto.seal(MSG_RESPONSE, request.stream_id, request.request_id, plain)
        if len(session.response_cache) >= self.max_cached_responses:
            session.response_cache.pop(next(iter(session.response_cache)))
        session.response_cache[(request.stream_id, request.request_id)] = (
            request_hash, packet, time.monotonic() + self.response_cache_ttl,
        )
        self._send_packet(session.client_addr, packet)

    def _send_packet(self, addr: Address, packet: bytes) -> None:
        if self.transport is not None:
            self.transport.sendto(packet, addr)

    def _drop_session(self, sid: int) -> None:
        session = self.sessions.pop(sid, None)
        if session is not None:
            session.closed = True
            for task in session.tasks:
                task.cancel()

    async def _cleanup_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(1)
                now = time.monotonic()
                for sid, pending in list(self.pending.items()):
                    if pending.expires_at <= now:
                        if pending.activating:
                            continue
                        self.pending.pop(sid, None)
                        self._hello_index.pop((pending.client_addr, pending.hello_hash), None)
                        if self._reserved_invitations.get(pending.enrollment_digest) == sid:
                            self._reserved_invitations.pop(pending.enrollment_digest, None)
                for sid, session in list(self.sessions.items()):
                    if session.closed or session.expires_at <= now:
                        self._drop_session(sid)
                        continue
                    for key, cached in list(session.response_cache.items()):
                        if cached[2] <= now:
                            session.response_cache.pop(key, None)
                    for addr, (_, expiry) in list(session.path_validation.items()):
                        if expiry <= now:
                            session.path_validation.pop(addr, None)
                for ip, bucket in list(self.rate_limits.items()):
                    if now - bucket.updated > max(self.session_ttl, 60):
                        self.rate_limits.pop(ip, None)
        except asyncio.CancelledError:
            pass
