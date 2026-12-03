from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .codec import Packet, PacketCodec
from .constants import (
    CONTROL_STREAM_ID, DEFAULT_STREAM_LIMIT, FLAG_ENCRYPTED, FLAG_RESPONSE,
    HEADER_SIZE, MAX_PACKET_SIZE, MSG_RESPONSE, REPLAY_WINDOW,
)
from .exceptions import PacketTooLarge, ProtocolError, SecurityError


class TokenBucket:
    def __init__(self, rate: float, burst: float) -> None:
        self.rate = float(rate)
        self.burst = float(burst)
        self.tokens = float(burst)
        self.updated = time.monotonic()

    def allow(self, cost: float = 1.0) -> bool:
        current = time.monotonic()
        elapsed = current - self.updated
        self.updated = current
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False


class ReplayWindow:
    __slots__ = ("highest", "bitmap")

    def __init__(self) -> None:
        self.highest = -1
        self.bitmap = 0

    def accept(self, seq: int) -> bool:
        if seq < 0:
            return False
        if self.highest == -1:
            self.highest = seq
            self.bitmap = 1
            return True
        if seq > self.highest:
            shift = seq - self.highest
            if shift >= REPLAY_WINDOW:
                self.bitmap = 1
            else:
                self.bitmap = (self.bitmap << shift) | 1
                self.bitmap &= (1 << REPLAY_WINDOW) - 1
            self.highest = seq
            return True
        delta = self.highest - seq
        if delta >= REPLAY_WINDOW:
            return False
        bit = 1 << delta
        if self.bitmap & bit:
            return False
        self.bitmap |= bit
        return True


def digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def mac(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, "sha256")


@dataclass(frozen=True, slots=True, repr=False)
class SessionKeys:
    client_write: bytes
    server_write: bytes
    client_confirm: bytes
    server_confirm: bytes


def derive_session_keys(client_random: bytes, server_random: bytes, transcript: bytes) -> SessionKeys:
    if len(client_random) != 32 or len(server_random) != 32 or len(transcript) != 32:
        raise SecurityError("invalid key schedule input")
    def derive(label: bytes) -> bytes:
        return HKDF(algorithm=SHA256(), length=32, salt=transcript,
                    info=b"FastUDP-v4/X-Wing/" + label).derive(client_random + server_random)
    return SessionKeys(derive(b"client-write"), derive(b"server-write"),
                       derive(b"client-confirm"), derive(b"server-confirm"))


@dataclass(slots=True, repr=False)
class TrafficState:
    session_id: int
    send_key: bytes
    recv_key: bytes
    max_streams: int = DEFAULT_STREAM_LIMIT
    send_seqs: dict[int, int] = field(default_factory=dict)
    recv_windows: dict[int, ReplayWindow] = field(default_factory=dict)

    def _check_limit(self, mapping: dict, stream_id: int) -> None:
        if stream_id not in mapping and stream_id != CONTROL_STREAM_ID:
            if len(mapping) - int(CONTROL_STREAM_ID in mapping) >= self.max_streams:
                raise ProtocolError("stream limit reached")

    def seal(self, kind: int, stream_id: int, request_id: int, plain: bytes, method: int = 0) -> bytes:
        if len(plain) + HEADER_SIZE + 16 > MAX_PACKET_SIZE:
            raise PacketTooLarge("encrypted packet exceeds 4096 bytes")
        self._check_limit(self.send_seqs, stream_id)
        seq = self.send_seqs.get(stream_id, 0)
        nonce = PacketCodec.nonce(stream_id, seq)
        flags = FLAG_ENCRYPTED | (FLAG_RESPONSE if kind == MSG_RESPONSE else 0)
        header = PacketCodec.pack_header(kind, flags, self.session_id, stream_id, seq,
                                        request_id, 0, len(plain) + 16, method)
        encrypted = ChaCha20Poly1305(self.send_key).encrypt(nonce, plain, header)
        self.send_seqs[stream_id] = seq + 1
        return header + encrypted

    def open(self, packet: Packet) -> bytes:
        if packet.session_id != self.session_id:
            raise SecurityError("session mismatch")
        try:
            return ChaCha20Poly1305(self.recv_key).decrypt(
                PacketCodec.nonce(packet.stream_id, packet.seq), packet.body, packet.header,
            )
        except Exception as exc:
            raise SecurityError("packet authentication failed") from exc

    def accept(self, packet: Packet) -> bool:
        self._check_limit(self.recv_windows, packet.stream_id)
        window = self.recv_windows.setdefault(packet.stream_id, ReplayWindow())
        return window.accept(packet.seq)
