from __future__ import annotations

import base64
import contextlib
import errno
import hmac
import ipaddress
import json
import os
import secrets
import time
from pathlib import Path
from typing import Iterator

from .exceptions import SecurityError
from .pq import PostQuantumKeyPair, validate_public_key

PLAIN_MAGIC = b"FUDPSTORE1P\x00"
WINDOWS_MAGIC = b"FUDPSTORE1W\x00"


def default_state_directory() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        return (Path(base) if base else Path.home() / "AppData" / "Local") / "FastUDP"
    base = os.environ.get("XDG_STATE_HOME")
    return (Path(base) if base else Path.home() / ".local" / "state") / "fastudp"


def is_local_host(host: str) -> bool:
    if host.lower().rstrip(".") == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _dpapi(data: bytes, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise SecurityError("This state file is protected by Windows DPAPI")
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]

    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source = Blob(len(data), buffer)
    target = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if decrypt:
        function = crypt.CryptUnprotectData
        function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        args = (ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target))
    else:
        function = crypt.CryptProtectData
        function.argtypes = [ctypes.POINTER(Blob), wintypes.LPCWSTR, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        args = (ctypes.byref(source), "FastUDP", None, None, None, 1, ctypes.byref(target))
    function.restype = wintypes.BOOL
    if not function(*args):
        raise SecurityError("Windows DPAPI could not process the state file")
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        kernel.LocalFree(ctypes.cast(target.data, ctypes.c_void_p))


def protect(data: bytes) -> bytes:
    if os.name == "nt":
        return WINDOWS_MAGIC + _dpapi(data, False)
    return PLAIN_MAGIC + data


def unprotect(data: bytes) -> bytes:
    if data.startswith(WINDOWS_MAGIC):
        return _dpapi(data[len(WINDOWS_MAGIC):], True)
    if data.startswith(PLAIN_MAGIC):
        return data[len(PLAIN_MAGIC):]
    raise SecurityError("Unknown or damaged private state file")


def _unique_object(items: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate state key")
        result[key] = value
    return result


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(temporary, flags, 0o600)
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class SecurityStore:
    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            self.directory.chmod(0o700)

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
        descriptor = os.open(self.directory / "state.lock", flags, 0o600)
        with os.fdopen(descriptor, "r+b", buffering=0) as file:
            if os.name == "nt":
                import msvcrt
                deadline = time.monotonic() + 10
                while True:
                    file.seek(0)
                    try:
                        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK) or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.02)
                try:
                    if os.fstat(file.fileno()).st_size == 0:
                        file.write(b"0")
                    yield
                finally:
                    file.seek(0)
                    msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(file.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(file.fileno(), fcntl.LOCK_UN)

    def _read_peers(self) -> dict:
        path = self.directory / "peers.json"
        if not path.exists():
            return {"version": 1, "clients": {}, "servers": {}}
        try:
            data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
            if not isinstance(data, dict) or set(data) != {"version", "clients", "servers"} or data["version"] != 1:
                raise ValueError("invalid schema")
            for name in ("clients", "servers"):
                if not isinstance(data[name], dict):
                    raise ValueError("invalid peer mapping")
                for key, value in data[name].items():
                    if not isinstance(key, str) or not key or not isinstance(value, str):
                        raise ValueError("invalid peer")
                    validate_public_key(base64.b64decode(value, validate=True))
            return data
        except (ValueError, TypeError, UnicodeError) as exc:
            raise SecurityError("Damaged trust database; existing trust was not reset") from exc

    def identity(self, provided: PostQuantumKeyPair | None = None) -> PostQuantumKeyPair:
        with self._lock():
            path = self.directory / "identity.key"
            if path.exists():
                try:
                    stored = path.read_bytes()
                    secret = unprotect(stored)
                    loaded = PostQuantumKeyPair(secret)
                    if provided is not None and not hmac.compare_digest(loaded.public_key, provided.public_key):
                        raise SecurityError("Configured identity differs from the saved identity")
                    if os.name == "nt" and not stored.startswith(WINDOWS_MAGIC):
                        _atomic_write(path, protect(secret))
                    self._save_public(loaded)
                    return loaded
                except ValueError as exc:
                    raise SecurityError("Damaged identity key; it was not regenerated") from exc
            peers = self._read_peers()
            if provided is None and (peers["clients"] or peers["servers"]):
                raise SecurityError("Identity key is missing while trusted peers exist")
            identity = provided if provided is not None else PostQuantumKeyPair()
            _atomic_write(path, protect(identity._key.secret_bytes()))
            self._save_public(identity)
            return identity

    def _save_public(self, identity: PostQuantumKeyPair) -> None:
        path = self.directory / "identity.pub"
        if not path.exists() or path.read_bytes() != identity.public_key:
            _atomic_write(path, identity.public_key)

    def public_identity(self) -> bytes | None:
        with self._lock():
            path = self.directory / "identity.pub"
            return validate_public_key(path.read_bytes()) if path.exists() else None

    def clients(self) -> dict[str, bytes]:
        with self._lock():
            return {name: base64.b64decode(value, validate=True) for name, value in self._read_peers()["clients"].items()}

    @staticmethod
    def _endpoint(host: str, port: int) -> str:
        host = host.strip().lower().rstrip(".")
        try:
            host = ipaddress.ip_address(host).compressed
        except ValueError:
            host = host.encode("idna").decode("ascii")
        if host in ("localhost", "127.0.0.1", "::1"):
            host = "localhost"
        return json.dumps([host, port], separators=(",", ":"))

    def server(self, host: str, port: int) -> bytes | None:
        with self._lock():
            value = self._read_peers()["servers"].get(self._endpoint(host, port))
            return base64.b64decode(value, validate=True) if value is not None else None

    def _trust(self, group: str, name: str, public_key: bytes) -> None:
        validate_public_key(public_key)
        with self._lock():
            peers = self._read_peers()
            old = peers[group].get(name)
            if old is not None and not hmac.compare_digest(base64.b64decode(old, validate=True), public_key):
                raise SecurityError("Trusted peer key changed; automatic replacement refused")
            peers[group][name] = base64.b64encode(public_key).decode("ascii")
            _atomic_write(self.directory / "peers.json", json.dumps(peers, sort_keys=True).encode("utf-8"))

    def trust_client(self, client_id: str, public_key: bytes) -> None:
        self._trust("clients", client_id, public_key)

    def trust_server(self, host: str, port: int, public_key: bytes) -> None:
        self._trust("servers", self._endpoint(host, port), public_key)

    def save_local_invitation(self, code: str, expires_at: float) -> None:
        payload = json.dumps({"code": code, "expires_at": expires_at}).encode("utf-8")
        with self._lock():
            _atomic_write(self.directory / "local-invitation.bin", protect(payload))

    def local_invitation(self) -> str | None:
        with self._lock():
            path = self.directory / "local-invitation.bin"
            if not path.exists():
                return None
            try:
                data = json.loads(unprotect(path.read_bytes()))
                if not isinstance(data["code"], str) or not isinstance(data["expires_at"], (int, float)):
                    raise ValueError("invalid local invitation")
                return data["code"] if data["expires_at"] > time.time() else None
            except (ValueError, KeyError, TypeError) as exc:
                raise SecurityError("Damaged local pairing state") from exc

    def clear_local_invitation(self, token_digest: bytes) -> None:
        from .pairing import PairingCode
        from .security import digest
        with self._lock():
            path = self.directory / "local-invitation.bin"
            if not path.exists():
                return
            try:
                data = json.loads(unprotect(path.read_bytes()))
                stored_digest = digest(PairingCode.parse(data["code"]).token)
            except (ValueError, KeyError, TypeError) as exc:
                raise SecurityError("Damaged local pairing state") from exc
            if hmac.compare_digest(stored_digest, token_digest):
                path.unlink()
