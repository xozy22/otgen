"""Stateful TCP replay of recorded conversations (e.g. S7comm-plus engineering sessions, OPC DA, proprietary).

The server role holds the recorded server responses, the client role the recorded requests. Both sides use
real TCP sockets, so sequence numbers, handshakes and session tracking are genuine and the traffic passes
stateful firewalls and DPI engines exactly like the original.
"""

from __future__ import annotations

import asyncio
import base64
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
from otgen.plugins.common import close_writer, peer_ip, timed


def _decode(exchanges: list[dict[str, str]]) -> list[tuple[bytes, bytes]]:
    return [(base64.b64decode(e.get("c", "")), base64.b64decode(e.get("s", ""))) for e in exchanges]


async def _read_at_least(reader: asyncio.StreamReader, n: int, timeout: float) -> bytes:
    """Read until ``n`` bytes arrived (segment boundaries differ from the original capture)."""
    data = b""
    while len(data) < n:
        chunk = await asyncio.wait_for(reader.read(n - len(data)), timeout)
        if not chunk:
            raise ConnectionResetError("Peer closed the connection during replay")
        data += chunk
    return data


class ReplayServer(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 102))
        self.exchanges = _decode(params.get("exchanges", []))
        self.timeout = float(params.get("step_timeout_s", 10))
        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        self.ctx.observe("replay_session", src)
        try:
            for request, response in self.exchanges:
                if request:
                    await _read_at_least(reader, len(request), self.timeout)
                    self.ctx.observe("replay_step", src)
                if response:
                    writer.write(response)
                    await writer.drain()
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            await close_writer(writer)


class ReplayClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 102))
        self.exchanges = _decode(flow.target_params.get("exchanges", []))

    async def _replay(self) -> int:
        reader, writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        try:
            steps = 0
            for request, response in self.exchanges:
                if request:
                    writer.write(request)
                    await writer.drain()
                if response:
                    await _read_at_least(reader, len(response), self.timeout)
                steps += 1
            return steps
        finally:
            await close_writer(writer)

    async def execute(self, step: OperationStep) -> OperationResult:
        if not self.exchanges:
            return OperationResult(ok=False, detail="The target device has no recorded conversation (replay role).")
        budget = self.timeout * max(2, len(self.exchanges))
        return await timed(self._replay, budget)


class ReplayPlugin(ProtocolPlugin):
    name = "replay"
    display_name = "PCAP replay"
    description = "Replays a recorded TCP conversation over real sockets (stateful, passes firewalls)."
    default_port = None
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "title": "TCP port"},
        "step_timeout_s": {"type": "number", "default": 10, "title": "Timeout per step (s)"}}}
    operations = [
        OperationSpec("replay", OperationCategory.SESSION, "Replay the whole recorded conversation once"),
    ]
    presets = [
        PresetSpec("once_per_minute", "Replay every minute", "Re-plays the conversation once per minute.",
                   TrafficPattern(interval_ms=60000, timeout_ms=5000, operations=[OperationStep(op="replay")])),
        PresetSpec("continuous", "Continuous (every 5 s)", "Re-plays the conversation every 5 seconds.",
                   TrafficPattern(interval_ms=5000, timeout_ms=5000, operations=[OperationStep(op="replay")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return ReplayServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return ReplayClient(ctx, flow)
