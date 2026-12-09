"""Phoenix Contact PC WORX / ProConOS (TCP 1962): an ILC or PLCnext controller (server) and PC WORX (client).

The protocol is proprietary; otgen implements the publicly documented session set-up and identification exchange
(as used by PC WORX and network scanners): an init message carrying "IBETH01N0_M" that returns a session ID,
a session confirmation, and an information request that returns the PLC type, model and firmware.
Frames start with 0x01, the message type and a 2-byte length (big endian).
"""

from __future__ import annotations

import asyncio
import random
import struct
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationStep, TrafficPattern
from otgen.core.plugin import (
    ClientSession,
    EndpointContext,
    OperationSpec,
    PresetSpec,
    ProtocolError,
    ProtocolPlugin,
    ServerRole,
)
from otgen.plugins.common import StreamClient, TcpServer

INIT, SESSION, INFO = 0x01, 0x05, 0x06
INIT_REQ = bytes.fromhex("0101001a0000000078800003000c494245544830314e305f4d00")  # ... "IBETH01N0_M"


def session_req(sid: int) -> bytes:
    return bytes.fromhex("0105001600010000788000") + bytes([sid]) + bytes.fromhex("00000006000402950000")


def info_req(sid: int) -> bytes:
    return bytes([0x01, 0x06, 0x00, 0x0E, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, sid, 0x04, 0x00])


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    head = await reader.readexactly(4)
    if head[0] & 0x7F != 0x01:  # requests 0x01, answers 0x81
        raise ProtocolError("Not a PC WORX frame")
    length = struct.unpack(">H", head[2:4])[0]
    if length < 4 or length > 4096:
        raise ProtocolError("Invalid PC WORX length")
    return head + await reader.readexactly(length - 4)


def _put(buf: bytearray, offset: int, text: str, size: int) -> None:
    buf[offset:offset + size] = text.encode()[:size - 1].ljust(size, b"\x00")


class PcworxServer(TcpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 1962))
        self.plc_type = str(params.get("plc_type", "AXC F 2152"))
        self.model = str(params.get("model", "2404267"))
        self.firmware = str(params.get("firmware", "2023.0.2"))
        self._rng = random.Random(ctx.device_id)

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, src: str) -> None:
        sid = self._rng.randint(1, 250)
        while True:
            frame = await read_frame(reader)
            kind = frame[1]
            if kind == INIT:
                self.ctx.observe("connect_session", src)
                resp = bytearray(32)
                resp[0:4] = bytes([0x81, 0x01, 0x00, 32])
                resp[17] = sid
                writer.write(bytes(resp))
            elif kind == SESSION:
                writer.write(bytes([0x81, 0x05, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00]))
            elif kind == INFO:
                self.ctx.observe("identify", src)
                resp = bytearray(200)
                resp[0:4] = bytes([0x81, 0x06, 0x00, 200])
                _put(resp, 30, self.plc_type, 32)
                _put(resp, 66, self.firmware, 12)
                _put(resp, 79, "2023-06-12", 12)
                _put(resp, 91, "08:15:00", 12)
                _put(resp, 152, self.model, 32)
                writer.write(bytes(resp))
            else:
                self.ctx.observe(f"message_{kind:02x}", src)
                writer.write(bytes([0x81, kind, 0x00, 0x06, 0xFF, 0xFF]))
            await writer.drain()


class PcworxClient(StreamClient):
    default_port = 1962

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.sid = 0

    async def handshake(self) -> None:
        assert self.reader and self.writer
        self.writer.write(INIT_REQ)
        await self.writer.drain()
        resp = await read_frame(self.reader)
        if resp[1] != INIT or len(resp) < 18:
            raise ProtocolError("PC WORX session refused")
        self.sid = resp[17]
        self.writer.write(session_req(self.sid))
        await self.writer.drain()
        if (await read_frame(self.reader))[1] != SESSION:
            raise ProtocolError("PC WORX session not confirmed")

    async def run(self, step: OperationStep) -> Any:
        match step.op:
            case "connect_session":
                await self.close()
                await self.ensure()  # a fresh session: init + confirmation
                return self.sid
            case "identify":
                reader, _ = await self.ensure()
                await self.send(info_req(self.sid))
                resp = await read_frame(reader)
                if resp[1] != INFO or len(resp) < 62:
                    raise ProtocolError("No PC WORX information")
                return resp[30:62].split(b"\x00")[0].decode(errors="replace")
        raise ValueError(f"Unsupported PC WORX operation '{step.op}'")


class PcworxPlugin(ProtocolPlugin):
    name = "pcworx"
    display_name = "Phoenix Contact PC WORX"
    description = "Phoenix Contact ILC / PLCnext engineering protocol (TCP 1962): session and identification."
    default_port = 1962
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 1962, "title": "TCP port"},
        "plc_type": {"type": "string", "default": "AXC F 2152", "title": "PLC type"},
        "firmware": {"type": "string", "default": "2023.0.2", "title": "Firmware version"}}}
    operations = [
        OperationSpec("identify", OperationCategory.DISCOVERY, "Read PLC type, model and firmware"),
        OperationSpec("connect_session", OperationCategory.ENGINEERING, "Open an engineering session (PC WORX)"),
    ]
    presets = [
        PresetSpec("inventory", "Asset inventory (5 min)", "An inventory tool identifies the controller.",
                   TrafficPattern(interval_ms=300000, operations=[OperationStep(op="identify")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return PcworxServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return PcworxClient(ctx, flow)
