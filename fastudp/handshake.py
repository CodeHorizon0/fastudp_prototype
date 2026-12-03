from __future__ import annotations

import hmac
import secrets
import struct
import time
from dataclasses import dataclass

from .codec import PacketCodec
from .constants import MAX_CLIENT_ID_BYTES, MAX_CLOCK_SKEW, MSG_ACK, MSG_CHALLENGE, MSG_HELLO, MSG_PROVE
from .exceptions import HandshakeError, SecurityError
from .pq import PostQuantumKeyPair, native, seal, validate_public_key
from .security import SessionKeys, derive_session_keys, digest, mac

HELLO_CONTEXT = b"FUDP4H01"
CHALLENGE_CONTEXT = b"FUDP4C01"
SECRET_CONTEXT = b"FUDP4S01"


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def take(self, length: int) -> bytes:
        if length < 0 or self.offset + length > len(self.data):
            raise HandshakeError("truncated handshake")
        result = self.data[self.offset:self.offset + length]
        self.offset += length
        return result

    def expect(self, value: bytes) -> None:
        if not hmac.compare_digest(self.take(len(value)), value):
            raise HandshakeError("handshake context mismatch")

    def finish(self) -> None:
        if self.offset != len(self.data):
            raise HandshakeError("trailing handshake data")


@dataclass(slots=True, repr=False)
class ClientHello:
    packet: bytes
    client_random: bytes
    nonce: bytes
    ephemeral: PostQuantumKeyPair


@dataclass(slots=True, repr=False)
class ServerHello:
    client_id: str
    client_random: bytes
    nonce: bytes
    ephemeral_public: bytes
    client_public: bytes
    enrollment_digest: bytes | None = None


@dataclass(slots=True, repr=False)
class Negotiated:
    session_id: int
    keys: SessionKeys
    transcript: bytes
    challenge: bytes


def make_hello(identity: PostQuantumKeyPair, server_public: bytes, client_id: str,
               enrollment_token: bytes | None = None) -> ClientHello:
    client = client_id.encode("utf-8")
    if not client or len(client) > MAX_CLIENT_ID_BYTES:
        raise ValueError("invalid client_id length")
    validate_public_key(server_public)
    ephemeral = PostQuantumKeyPair()
    random = secrets.token_bytes(32)
    nonce = secrets.token_bytes(16)
    plain = (HELLO_CONTEXT + struct.pack("!Q", int(time.time())) + nonce
             + struct.pack("!H", len(client)) + client + digest(server_public)
             + digest(identity.public_key) + ephemeral.public_key + random)
    if enrollment_token is None:
        plain += b"\x00"
    else:
        if len(enrollment_token) != 32:
            raise ValueError("invalid enrollment token")
        plain += b"\x01" + identity.public_key + enrollment_token
    packet = PacketCodec.handshake(MSG_HELLO, 0, seal(server_public, plain))
    return ClientHello(packet, random, nonce, ephemeral)


def open_hello(identity: PostQuantumKeyPair, trusted_clients: dict[str, bytes], packet: bytes,
               invitations: dict[bytes, float] | None = None) -> ServerHello:
    decoded = PacketCodec.decode(packet)
    if decoded.msg_type != MSG_HELLO:
        raise HandshakeError("expected hello")
    reader = Reader(identity.open(decoded.body))
    reader.expect(HELLO_CONTEXT)
    timestamp = int.from_bytes(reader.take(8), "big")
    if abs(int(time.time()) - timestamp) > MAX_CLOCK_SKEW:
        raise HandshakeError("expired hello")
    nonce = reader.take(16)
    name_len = int.from_bytes(reader.take(2), "big")
    if not 0 < name_len <= MAX_CLIENT_ID_BYTES:
        raise HandshakeError("invalid client_id")
    client_id = reader.take(name_len).decode("utf-8")
    reader.expect(digest(identity.public_key))
    client_fingerprint = reader.take(32)
    ephemeral = reader.take(native().PQC_PUBLIC_KEY_SIZE)
    client_random = reader.take(32)
    enrollment_flag = reader.take(1)
    enrolling_public = None
    token_digest = None
    if enrollment_flag == b"\x01":
        enrolling_public = reader.take(native().PQC_PUBLIC_KEY_SIZE)
        token_digest = digest(reader.take(32))
    elif enrollment_flag != b"\x00":
        raise HandshakeError("invalid enrollment flag")
    reader.finish()
    client_public = trusted_clients.get(client_id)
    enrollment_digest = None
    if client_public is None:
        expiry = (invitations or {}).get(token_digest)
        if enrolling_public is None or expiry is None or expiry <= time.monotonic():
            raise SecurityError("untrusted client or expired pairing code")
        client_public = validate_public_key(enrolling_public)
        enrollment_digest = token_digest
    elif enrolling_public is not None and not hmac.compare_digest(enrolling_public, client_public):
        raise SecurityError("client identity key changed")
    if not hmac.compare_digest(client_fingerprint, digest(client_public)):
        raise SecurityError("client key fingerprint mismatch")
    return ServerHello(client_id, client_random, nonce, ephemeral, client_public, enrollment_digest)


def make_challenge(hello: ServerHello, hello_packet: bytes, session_id: int) -> Negotiated:
    hello_hash = digest(hello_packet)
    snonce = secrets.token_bytes(16)
    server_random = secrets.token_bytes(32)
    inner = seal(hello.client_public, SECRET_CONTEXT + hello_hash + snonce + server_random)
    prefix = (CHALLENGE_CONTEXT + hello_hash + hello.nonce + snonce
              + struct.pack("!H", len(inner)) + inner)
    length = len(prefix) + 32 + native().PQC_OVERHEAD
    header = PacketCodec.pack_header(MSG_CHALLENGE, 0, session_id, 0, 0, 0, 0, length)
    proof = mac(hello.client_random, CHALLENGE_CONTEXT + header + prefix)
    challenge = header + seal(hello.ephemeral_public, prefix + proof)
    transcript = digest(hello_packet + challenge)
    keys = derive_session_keys(hello.client_random, server_random, transcript)
    return Negotiated(session_id, keys, transcript, challenge)


def accept_challenge(identity: PostQuantumKeyPair, hello: ClientHello, packet: bytes) -> Negotiated:
    decoded = PacketCodec.decode(packet)
    if decoded.msg_type != MSG_CHALLENGE:
        raise HandshakeError("expected challenge")
    plain = hello.ephemeral.open(decoded.body)
    reader = Reader(plain)
    reader.expect(CHALLENGE_CONTEXT)
    hello_hash = digest(hello.packet)
    reader.expect(hello_hash)
    reader.expect(hello.nonce)
    snonce = reader.take(16)
    length = int.from_bytes(reader.take(2), "big")
    inner = reader.take(length)
    prefix = plain[:reader.offset]
    proof = reader.take(32)
    reader.finish()
    if not hmac.compare_digest(proof, mac(hello.client_random, CHALLENGE_CONTEXT + decoded.header + prefix)):
        raise SecurityError("server key confirmation failed")
    secret = Reader(identity.open(inner))
    secret.expect(SECRET_CONTEXT)
    secret.expect(hello_hash)
    secret.expect(snonce)
    server_random = secret.take(32)
    secret.finish()
    transcript = digest(hello.packet + packet)
    keys = derive_session_keys(hello.client_random, server_random, transcript)
    return Negotiated(decoded.session_id, keys, transcript, packet)


def confirmation(negotiated: Negotiated, kind: int) -> bytes:
    if kind not in (MSG_PROVE, MSG_ACK):
        raise ValueError("invalid confirmation kind")
    key = negotiated.keys.client_confirm if kind == MSG_PROVE else negotiated.keys.server_confirm
    header = PacketCodec.pack_header(kind, 0, negotiated.session_id, 0, 0, 0, 0, 32)
    return header + mac(key, b"FUDP4/confirmation" + header + negotiated.transcript)


def verify_confirmation(negotiated: Negotiated, packet: bytes, kind: int) -> bool:
    return hmac.compare_digest(confirmation(negotiated, kind), packet)
