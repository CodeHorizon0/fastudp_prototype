from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import TYPE_CHECKING

from .exceptions import SecurityError

if TYPE_CHECKING:
    from . import _native


def native():
    try:
        from . import _native
    except ImportError as exc:
        raise RuntimeError("Run python -m pip install --editable . to build the Rust transport and X-Wing.") from exc
    return _native


def validate_public_key(public_key: bytes) -> bytes:
    if not isinstance(public_key, bytes) or len(public_key) != native().PQC_PUBLIC_KEY_SIZE:
        raise ValueError("invalid X-Wing public key length")
    return public_key


def seal(public_key: bytes, plaintext: bytes) -> bytes:
    try:
        return native().pqc_seal(validate_public_key(public_key), plaintext)
    except ValueError as exc:
        raise SecurityError("X-Wing encryption failed") from exc


class PostQuantumKeyPair:
    __slots__ = ("_key",)

    def __init__(self, secret_key: bytes | None = None) -> None:
        self._key = native().PqcKeyPair(secret_key)

    @property
    def public_key(self) -> bytes:
        return self._key.public_bytes()

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()

    def open(self, ciphertext: bytes) -> bytes:
        try:
            return self._key.open(ciphertext)
        except ValueError as exc:
            raise SecurityError("X-Wing ciphertext authentication failed") from exc

    @classmethod
    def load(cls, private_file: str | Path) -> PostQuantumKeyPair:
        return cls(Path(private_file).read_bytes())

    def save(self, private_file: str | Path, public_file: str | Path) -> None:
        private_path = Path(private_file)
        public_path = Path(public_file)
        if private_path.resolve() == public_path.resolve():
            raise ValueError("private and public files must differ")
        if private_path.exists() or public_path.exists():
            raise FileExistsError("key files already exist")
        created: list[Path] = []
        try:
            for path, data, mode in (
                (private_path, self._key.secret_bytes(), 0o600),
                (public_path, self.public_key, 0o644),
            ):
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                descriptor = os.open(path, flags, mode)
                created.append(path)
                with os.fdopen(descriptor, "wb") as file:
                    file.write(data)
        except BaseException:
            for path in created:
                path.unlink(missing_ok=True)
            raise


def load_public_key(path: str | Path) -> bytes:
    return validate_public_key(Path(path).read_bytes())
