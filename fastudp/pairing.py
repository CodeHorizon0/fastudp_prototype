from __future__ import annotations

import base64
import hmac
import secrets
from dataclasses import dataclass, field

from .exceptions import SecurityError
from .security import digest


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode(text: str) -> bytes:
    if len(text) != 43:
        raise ValueError("invalid pairing code")
    value = base64.b64decode(text + "=", altchars=b"-_", validate=True)
    if len(value) != 32 or _encode(value) != text:
        raise ValueError("invalid pairing code")
    return value


@dataclass(frozen=True, slots=True, repr=False)
class PairingCode:
    fingerprint: bytes
    token: bytes = field(repr=False)

    @classmethod
    def create(cls, public_key: bytes) -> PairingCode:
        return cls(digest(public_key), secrets.token_bytes(32))

    @classmethod
    def parse(cls, code: str) -> PairingCode:
        try:
            prefix, fingerprint, token = code.strip().split(":")
            if prefix != "fudp1":
                raise ValueError("invalid pairing code prefix")
            return cls(_decode(fingerprint), _decode(token))
        except (ValueError, UnicodeError) as exc:
            raise ValueError("Invalid FastUDP pairing code") from exc

    def encode(self) -> str:
        return "fudp1:" + _encode(self.fingerprint) + ":" + _encode(self.token)

    def verify_server(self, public_key: bytes) -> None:
        if not hmac.compare_digest(self.fingerprint, digest(public_key)):
            raise SecurityError("Server key does not match the pairing code")
