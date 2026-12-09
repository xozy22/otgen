"""Helpers shared by protocol plugins."""

from __future__ import annotations

import asyncio
import struct
import time
from collections.abc import Awaitable, Callable
from typing import Any

from otgen.core.models import ErrorClass, FlowDeploy, OperationResult, OperationStep, TagSpec, TagType
from otgen.core.plugin import ClientSession, EndpointContext, ProtocolError, ServerRole, classify_error, open_tcp


def encode_tag(tag: TagSpec, value: Any) -> list[int]:
    """Encode a tag value into 16-bit registers (big endian word order)."""
    if tag.type == TagType.FLOAT32:
        hi, lo = struct.unpack(">HH", struct.pack(">f", float(value)))
        return [hi, lo]
    if tag.type == TagType.INT32:
        hi, lo = struct.unpack(">HH", struct.pack(">i", int(value)))
        return [hi, lo]
    if tag.type == TagType.INT16:
        return [struct.unpack(">H", struct.pack(">h", int(value)))[0]]
    if tag.type == TagType.BOOL:
        return [1 if value else 0]
    return [int(value) & 0xFFFF]


def decode_tag(tag: TagSpec, regs: list[int]) -> Any:
    if tag.type == TagType.FLOAT32:
        return struct.unpack(">f", struct.pack(">HH", regs[0], regs[1]))[0]
    if tag.type == TagType.INT32:
        return struct.unpack(">i", struct.pack(">HH", regs[0], regs[1]))[0]
    if tag.type == TagType.INT16:
        return struct.unpack(">h", struct.pack(">H", regs[0]))[0]
    if tag.type == TagType.BOOL:
        return bool(regs[0])
    return regs[0]


def tag_size(tag: TagSpec) -> int:
    return 2 if tag.type in (TagType.FLOAT32, TagType.INT32) else 1


async def timed(coro_factory: Callable[[], Awaitable[Any]], timeout: float) -> OperationResult:
    """Run an operation with a timeout and turn its outcome into an :class:`OperationResult`."""
    start = time.perf_counter()
    try:
        value = await asyncio.wait_for(coro_factory(), timeout)
        return OperationResult(ok=True, latency_ms=(time.perf_counter() - start) * 1000, value=value)
    except Exception as exc:
        return OperationResult(
            ok=False,
            latency_ms=(time.perf_counter() - start) * 1000,
            error=classify_error(exc),
            detail=f"{type(exc).__name__}: {exc}"[:300],
        )


async def close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 1)
    except Exception:  # noqa: S110 - closing a broken socket must never fail an operation
        pass


def peer_ip(writer: asyncio.StreamWriter) -> str:
    peer = writer.get_extra_info("peername")
    return str(peer[0]) if peer else "unknown"


# ------------------------------------------------------------------------------------------- shared roles
def udp_bind_host(ip: str | None) -> str:
    """Address a UDP server binds to: the endpoint address on loopback (tests), otherwise any address."""
    import ipaddress

    if ip and ipaddress.ip_address(ip).is_loopback:
        return ip
    return "0.0.0.0"  # receive broadcasts inside the endpoint's own namespace


class TcpServer(ServerRole):
    """A TCP server role: subclasses implement :meth:`serve` for one connection."""

    port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        server = getattr(self, "_server", None)
        if server:
            server.close()
            await server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self.serve(reader, writer, peer_ip(writer))
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ProtocolError, struct.error,
                IndexError, ValueError):
            pass
        finally:
            await close_writer(writer)

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, src: str) -> None:
        raise NotImplementedError


class UdpServer(ServerRole):
    """A UDP server role: subclasses implement :meth:`answer` (one datagram in, none, one or several out)."""

    port: int = 0

    async def start(self) -> None:
        server = self

        class Proto(asyncio.DatagramProtocol):
            def connection_made(self, transport: Any) -> None:
                self.transport = transport

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                try:
                    reply = server.answer(data, addr[0])
                except (ProtocolError, struct.error, IndexError, ValueError):
                    reply = None
                for datagram in ([reply] if isinstance(reply, bytes) else reply or []):
                    self.transport.sendto(datagram, addr)

        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            Proto, local_addr=(udp_bind_host(self.ctx.bind_ip), self.port), allow_broadcast=True)

    async def stop(self) -> None:
        transport = getattr(self, "_transport", None)
        if transport:
            transport.close()

    def answer(self, data: bytes, src: str) -> bytes | list[bytes] | None:
        raise NotImplementedError


class StreamClient(ClientSession):
    """A TCP client that keeps one connection, runs one operation at a time and reconnects after failures."""

    default_port: int = 0

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", self.default_port))
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self._lock = asyncio.Lock()

    @property
    def connected(self) -> bool:
        return self.writer is not None and not self.writer.is_closing()

    async def connect(self) -> None:
        self.reader, self.writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        await self.handshake()

    async def handshake(self) -> None:
        """Protocol set-up after the TCP connection (optional)."""

    async def ensure(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if not self.connected:
            await self.connect()
        assert self.reader and self.writer
        return self.reader, self.writer

    async def send(self, data: bytes) -> None:
        _, writer = await self.ensure()
        writer.write(data)
        await writer.drain()

    async def close(self) -> None:
        await close_writer(self.writer)
        self.reader = self.writer = None

    async def run(self, step: OperationStep) -> Any:
        raise NotImplementedError

    async def execute(self, step: OperationStep) -> OperationResult:
        async with self._lock:
            result = await timed(lambda: self.run(step), self.timeout)
            if not result.ok and result.error != ErrorClass.EXCEPTION_RESPONSE:
                await self.close()
            return result


class DatagramClient(ClientSession):
    """A UDP client: :meth:`request` sends one datagram and waits for the answer that ``match`` accepts."""

    default_port: int = 0

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", self.default_port))
        self._transport: asyncio.DatagramTransport | None = None
        self._waiters: list[tuple[Callable[[bytes], bool], asyncio.Future[bytes]]] = []
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        client = self

        class Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Any) -> None:
                client.received(data)
                for match, fut in list(client._waiters):
                    if not fut.done() and match(data):
                        fut.set_result(data)
                        break

        import ipaddress

        loop = asyncio.get_running_loop()
        bind = self.ctx.bind_ip
        local = bind if bind and ipaddress.ip_address(bind).is_loopback else "0.0.0.0"
        self._transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(local, 0))

    async def close(self) -> None:
        if self._transport:
            self._transport.close()
            self._transport = None

    def received(self, data: bytes) -> None:
        """Called for every datagram before the waiters (e.g. to acknowledge the peer's own requests)."""

    def expect(self, match: Callable[[bytes], bool]) -> asyncio.Future[bytes]:
        """Start waiting for a datagram before the request that causes it is sent (see :meth:`wait`)."""
        fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self._waiters.append((match, fut))
        return fut

    async def wait(self, fut: asyncio.Future[bytes]) -> bytes:
        try:
            return await asyncio.wait_for(fut, self.timeout)
        finally:
            self._waiters = [w for w in self._waiters if w[1] is not fut]

    async def sendto(self, data: bytes) -> None:
        if self._transport is None:
            await self.connect()
        assert self._transport
        self._transport.sendto(data, (self.flow.target_ip, self.port))

    async def request(self, data: bytes, match: Callable[[bytes], bool]) -> bytes:
        if self._transport is None:
            await self.connect()
        fut = self.expect(match)
        try:
            await self.sendto(data)
        except BaseException:
            self._waiters = [w for w in self._waiters if w[1] is not fut]
            raise
        return await self.wait(fut)

    async def run(self, step: OperationStep) -> Any:
        raise NotImplementedError

    async def execute(self, step: OperationStep) -> OperationResult:
        async with self._lock:
            return await timed(lambda: self.run(step), self.timeout)


def tag_words(ctx: EndpointContext, protocol: str, prefix: str) -> dict[int, TagSpec]:
    """Tags mapped to word addresses such as ``D:100`` (prefix ``D``) for word-memory protocols."""
    out: dict[int, TagSpec] = {}
    for addr, tag in ctx.tags.by_address(protocol).items():
        area, _, num = addr.partition(":")
        if area.upper() == prefix.upper() and num.isdigit():
            out[int(num)] = tag
    return out


class WordMemory:
    """16-bit word memory of a PLC area, backed by the device's tags where they are mapped."""

    def __init__(self, ctx: EndpointContext, tags: dict[int, TagSpec], size: int = 32768) -> None:
        self.ctx = ctx
        self.tags = tags
        self.words = [0] * size

    def _refresh(self) -> None:
        for start, tag in self.tags.items():
            value = self.ctx.tags.get(tag.name)
            if value is None:
                continue
            for i, word in enumerate(encode_tag(tag, value)):
                if start + i < len(self.words):
                    self.words[start + i] = word

    def read(self, start: int, count: int) -> list[int]:
        self._refresh()
        start = max(0, min(start, len(self.words)))
        return (self.words[start:start + count] + [0] * count)[:count]

    def write(self, start: int, values: list[int]) -> None:
        for i, v in enumerate(values):
            if 0 <= start + i < len(self.words):
                self.words[start + i] = v & 0xFFFF
        for tag_start, tag in self.tags.items():
            n = tag_size(tag)
            if start <= tag_start and tag_start + n <= start + len(values):
                self.ctx.tags.set(tag.name, decode_tag(tag, self.words[tag_start:tag_start + n]))
