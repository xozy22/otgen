"""Throughput, latency and path-MTU probes for tunnel quality tests (own TCP/UDP protocol)."""

from __future__ import annotations

import asyncio
import random
import struct
import time
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TrafficPattern
from otgen.core.plugin import (
    ClientSession,
    EndpointContext,
    OperationSpec,
    PresetSpec,
    ProtocolPlugin,
    ServerRole,
    open_tcp,
)
from otgen.plugins.common import close_writer


class ThroughputServer(ServerRole):
    """Echoes a header then sinks/sources bytes. Also answers UDP MTU probes."""

    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 5201))
        self._server: asyncio.base_events.Server | None = None
        self._udp: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)
        server = self

        class Proto(asyncio.DatagramProtocol):
            def connection_made(self, transport: Any) -> None:
                self.transport = transport

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                server.ctx.observe("mtu_probe", addr[0])
                self.transport.sendto(struct.pack(">I", len(data)), addr)

        self._udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            Proto, local_addr=(self.ctx.bind_ip or "0.0.0.0", self.port))

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self._udp:
            self._udp.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        from otgen.plugins.common import peer_ip

        src = peer_ip(writer)
        try:
            header = await reader.readexactly(9)
            direction, nbytes = header[0], struct.unpack(">Q", header[1:9])[0]
            self.ctx.observe("download" if direction else "upload", src)
            if direction == 1:  # download: server sends nbytes
                chunk = bytes(65536)
                sent = 0
                while sent < nbytes:
                    writer.write(chunk[: min(65536, nbytes - sent)])
                    await writer.drain()
                    sent += 65536
            else:  # upload: server reads nbytes then acks
                remaining = nbytes
                while remaining > 0:
                    data = await reader.read(min(65536, remaining))
                    if not data:
                        break
                    remaining -= len(data)
                writer.write(b"\x01")
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            await close_writer(writer)


class ThroughputClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 5201))
        self._rng = random.Random(flow.seed)

    async def _run(self, step: OperationStep) -> dict[str, Any]:
        if step.op == "path_mtu":
            return await self._path_mtu(step)
        nbytes = int(step.params.get("bytes", 1_000_000))
        direction = 1 if step.op == "download" else 0
        start = time.perf_counter()
        reader, writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        try:
            writer.write(bytes([direction]) + struct.pack(">Q", nbytes))
            await writer.drain()
            if direction == 1:
                remaining = nbytes
                while remaining > 0:
                    data = await asyncio.wait_for(reader.read(65536), self.timeout)
                    if not data:
                        break
                    remaining -= len(data)
            else:
                chunk = bytes(65536)
                sent = 0
                while sent < nbytes:
                    writer.write(chunk[: min(65536, nbytes - sent)])
                    await writer.drain()
                    sent += 65536
                await asyncio.wait_for(reader.readexactly(1), self.timeout)
            elapsed = time.perf_counter() - start
            return {"mbps": round(nbytes * 8 / elapsed / 1e6, 2), "bytes": nbytes}
        finally:
            await close_writer(writer)

    async def _path_mtu(self, step: OperationStep) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        lo, hi, best = 576, int(step.params.get("max", 1500)), 0
        while lo <= hi:
            size = (lo + hi) // 2
            fut: asyncio.Future[bytes] = loop.create_future()

            class Proto(asyncio.DatagramProtocol):
                def datagram_received(self, data: bytes, addr: Any, _f: Any = fut) -> None:
                    if not _f.done():
                        _f.set_result(data)

            transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(self.ctx.bind_ip or "0.0.0.0", 0))
            try:
                transport.sendto(bytes(size - 28), (self.flow.target_ip, self.port))  # minus IP+UDP headers
                await asyncio.wait_for(fut, 1.0)
                best = size
                lo = size + 1
            except (TimeoutError, OSError):
                hi = size - 1
            finally:
                transport.close()
        return {"path_mtu": best or None}

    async def execute(self, step: OperationStep) -> OperationResult:
        start = time.perf_counter()
        try:
            value = await asyncio.wait_for(self._run(step), self.timeout + 10)
            return OperationResult(ok=True, latency_ms=(time.perf_counter() - start) * 1000, value=value)
        except Exception as exc:
            from otgen.core.plugin import classify_error

            return OperationResult(ok=False, latency_ms=(time.perf_counter() - start) * 1000,
                                   error=classify_error(exc), detail=str(exc)[:200])


class ThroughputPlugin(ProtocolPlugin):
    name = "throughput"
    display_name = "Throughput / MTU"
    description = "Bandwidth, latency and path-MTU probes for tunnel quality tests."
    default_port = 5201
    observed_as = {"mtu_probe": "path_mtu"}
    operations = [
        OperationSpec("download", OperationCategory.DIAGNOSTIC, "Measure download throughput",
                      {"properties": {"bytes": {"type": "integer", "default": 1000000, "title": "Bytes"}}}),
        OperationSpec("upload", OperationCategory.DIAGNOSTIC, "Measure upload throughput",
                      {"properties": {"bytes": {"type": "integer", "default": 1000000, "title": "Bytes"}}}),
        OperationSpec("path_mtu", OperationCategory.DIAGNOSTIC, "Find the path MTU (binary search)",
                      {"properties": {"max": {"type": "integer", "default": 1500, "title": "Max MTU"}}}),
    ]
    presets = [
        PresetSpec("tunnel_quality", "Tunnel quality (30 s)", "Download, upload and path-MTU through a tunnel.",
                   TrafficPattern(interval_ms=30000, order="sequence", timeout_ms=20000, operations=[
                       OperationStep(op="download"), OperationStep(op="upload"), OperationStep(op="path_mtu")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return ThroughputServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return ThroughputClient(ctx, flow)
