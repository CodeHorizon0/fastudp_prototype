from __future__ import annotations

import struct
from dataclasses import dataclass

from .constants import (
    BOOTSTRAP_TYPES, DATA_TYPES, FLAG_ENCRYPTED, FLAG_RESPONSE, HANDSHAKE_TYPES, HEADER_SIZE,
    HEADER_STRUCT, MAGIC, MAX_PACKET_SIZE, MAX_PATH_BYTES, METHOD_NAMES,
    MSG_HELLO, MSG_REQUEST, MSG_RESPONSE, VERSION,
)
from .exceptions import PacketTooLarge, ProtocolError


@dataclass(frozen=True, slots=True)
class Packet:
    msg_type: int
    method: int
    flags: int
    session_id: int
    stream_id: int
    seq: int
    request_id: int
    header: bytes
    body: bytes


class PacketCodec:
    @staticmethod
    def pack_header(msg_type: int, flags: int, session_id: int, stream_id: int,
                    seq: int, request_id: int, path_len: int, body_len: int, method: int = 0) -> bytes:
        if path_len != 0:
            raise ProtocolError("request paths must be encrypted")
        try:
            return HEADER_STRUCT.pack(MAGIC, VERSION, msg_type, (method << 8) | flags,
                                      session_id, stream_id, seq, request_id, 0, body_len)
        except struct.error as exc:
            raise ProtocolError("invalid header field") from exc

    @staticmethod
    def unpack_header(data: bytes) -> tuple[int, int, int, int, int, int, int, int, int]:
        if len(data) < HEADER_SIZE:
            raise ProtocolError("truncated header")
        magic, version, kind, combined, session_id, stream, seq, request, path_len, length = HEADER_STRUCT.unpack_from(data)
        if magic != MAGIC or version != VERSION:
            raise ProtocolError("unsupported protocol version")
        return kind, combined >> 8, combined & 255, session_id, stream, seq, request, path_len, length

    @staticmethod
    def decode(data: bytes) -> Packet:
        if len(data) > MAX_PACKET_SIZE:
            raise PacketTooLarge("packet exceeds UDP protocol limit")
        kind, method, flags, sid, stream, seq, request, path_len, length = PacketCodec.unpack_header(data)
        if path_len or len(data) != HEADER_SIZE + length:
            raise ProtocolError("invalid packet length")
        if kind in HANDSHAKE_TYPES:
            if flags or method or stream or seq or request or (kind in BOOTSTRAP_TYPES and sid):
                raise ProtocolError("invalid handshake header")
            if kind not in BOOTSTRAP_TYPES and not sid:
                raise ProtocolError("missing handshake session")
        elif kind in DATA_TYPES:
            expected = FLAG_ENCRYPTED | (FLAG_RESPONSE if kind == MSG_RESPONSE else 0)
            if flags != expected or not sid or length < 16:
                raise ProtocolError("unencrypted or malformed session packet")
            if (kind == MSG_REQUEST and method not in METHOD_NAMES.keys() - {0}) or (kind != MSG_REQUEST and method):
                raise ProtocolError("invalid method")
        else:
            raise ProtocolError("unknown packet type")
        return Packet(kind, method, flags, sid, stream, seq, request, data[:HEADER_SIZE], data[HEADER_SIZE:])

    @staticmethod
    def handshake(kind: int, session_id: int, body: bytes) -> bytes:
        header = PacketCodec.pack_header(kind, 0, session_id, 0, 0, 0, 0, len(body))
        packet = header + body
        if len(packet) > MAX_PACKET_SIZE:
            raise PacketTooLarge("handshake exceeds packet limit")
        return packet

    @staticmethod
    def nonce(stream_id: int, seq: int) -> bytes:
        if not 0 <= stream_id <= 0xFFFFFFFF or not 0 <= seq <= 0xFFFFFFFF:
            raise ProtocolError("sequence exhausted; reconnect to renew keys")
        return struct.pack("!IQ", stream_id, seq)

    @staticmethod
    def encode_request(path: str, body: bytes) -> bytes:
        path_bytes = path.encode("utf-8")
        if not path_bytes or len(path_bytes) > MAX_PATH_BYTES:
            raise PacketTooLarge("invalid path length")
        return struct.pack("!H", len(path_bytes)) + path_bytes + body

    @staticmethod
    def decode_request(plain: bytes) -> tuple[str, bytes]:
        if len(plain) < 2:
            raise ProtocolError("truncated request")
        length = int.from_bytes(plain[:2], "big")
        if not 0 < length <= MAX_PATH_BYTES or len(plain) < 2 + length:
            raise ProtocolError("invalid request path")
        return plain[2:2 + length].decode("utf-8"), plain[2 + length:]

    @staticmethod
    def encode_body_plain(status_code: int, content_type: str, body: bytes) -> bytes:
        content = content_type.encode("utf-8")
        if not 100 <= status_code <= 599 or len(content) > 1024:
            raise ProtocolError("invalid response metadata")
        return struct.pack("!HH", status_code, len(content)) + content + body

    @staticmethod
    def decode_body_plain(plain: bytes) -> tuple[int, str, bytes]:
        if len(plain) < 4:
            raise ProtocolError("truncated response")
        status, length = struct.unpack_from("!HH", plain)
        if not 100 <= status <= 599 or length > 1024 or len(plain) < 4 + length:
            raise ProtocolError("invalid response metadata")
        return status, plain[4:4 + length].decode("utf-8"), plain[4 + length:]
