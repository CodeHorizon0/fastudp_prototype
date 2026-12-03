from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from .constants import MAX_PACKET_SIZE
from .exceptions import PacketTooLarge

if TYPE_CHECKING:
    from ._native import Endpoint


class RustDatagramTransport(asyncio.DatagramTransport):
    def __init__(self, endpoint: Endpoint, protocol: asyncio.DatagramProtocol) -> None:
        super().__init__()
        self._endpoint = endpoint
        self._protocol = protocol
        self._loop = asyncio.get_running_loop()
        self._closing = False
        self._receiver = self._loop.create_task(self._receive(), name="fastudp-rust-recv")

    async def _receive(self) -> None:
        error: Exception | None = None
        try:
            while True:
                try:
                    event = await self._endpoint.recv()
                except OSError as exc:
                    if not self._closing:
                        self._protocol.error_received(exc)
                    continue
                if event is None:
                    break
                if not self._closing:
                    data, addr = event
                    try:
                        self._protocol.datagram_received(data, addr)
                    except Exception as exc:
                        self._loop.call_exception_handler({
                            "message": "FastUDP datagram callback failed",
                            "exception": exc,
                            "transport": self,
                        })
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            error = exc
        finally:
            self._closing = True
            self._endpoint.close()
            self._protocol.connection_lost(error)

    def sendto(self, data: bytes, addr: tuple[str, int] | None = None) -> None:
        if self._closing:
            raise ConnectionError("UDP transport is closed")
        if len(data) > MAX_PACKET_SIZE:
            raise PacketTooLarge(f"packet exceeds {MAX_PACKET_SIZE} bytes")
        if not data:
            return
        if addr is None:
            addr = self._endpoint.peer_addr()
        if addr is None:
            raise ValueError("destination address is required")
        self._endpoint.sendto(data, addr)

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "sockname":
            return self._endpoint.local_addr()
        if name == "peername":
            return self._endpoint.peer_addr()
        if name == "backend":
            return "udp-stream"
        return default

    def get_protocol(self) -> asyncio.DatagramProtocol:
        return self._protocol

    def set_protocol(self, protocol: asyncio.BaseProtocol) -> None:
        if not isinstance(protocol, asyncio.DatagramProtocol):
            raise TypeError("expected DatagramProtocol")
        self._protocol = protocol

    def is_closing(self) -> bool:
        return self._closing

    def close(self) -> None:
        self._closing = True
        self._endpoint.close()

    def abort(self) -> None:
        self.close()

    async def wait_closed(self) -> None:
        await self._endpoint.wait_closed()
        if asyncio.current_task() is not self._receiver:
            await self._receiver


async def create_rust_endpoint(
    protocol: asyncio.DatagramProtocol,
    *,
    local_addr: tuple[str, int],
    remote_addr: tuple[str, int] | None = None,
    max_peers: int = 65535,
    idle_timeout: float = 300.0,
) -> RustDatagramTransport:
    try:
        from . import _native
    except ImportError as exc:
        raise RuntimeError(
            "Rust transport is not installed. Run python -m pip install --editable . from the project directory."
        ) from exc
    if remote_addr is None:
        endpoint = await _native.bind(*local_addr, max_peers, idle_timeout)
    else:
        endpoint = await _native.connect(*remote_addr, *local_addr)
    transport = RustDatagramTransport(endpoint, protocol)
    try:
        protocol.connection_made(transport)
    except BaseException:
        transport.close()
        await transport.wait_closed()
        raise
    return transport
