"""IEC 60870-5-104: controlled station (server) and controlling station (client)."""

from __future__ import annotations

import asyncio
import random
import struct
import time
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TagType, TrafficPattern
from otgen.core.plugin import (
    ClientSession,
    EndpointContext,
    ExceptionResponse,
    OperationSpec,
    PresetSpec,
    ProtocolError,
    ProtocolPlugin,
    ServerRole,
    open_tcp,
)
from otgen.plugins.common import close_writer, peer_ip, timed

STARTDT_ACT, STARTDT_CON, STOPDT_ACT, STOPDT_CON, TESTFR_ACT, TESTFR_CON = 0x07, 0x0B, 0x13, 0x23, 0x43, 0x83
TYPE_NAMES = {100: "general_interrogation", 45: "single_command", 50: "setpoint", 103: "clock_sync",
              105: "reset_process", 102: "read_command"}


def u_frame(code: int) -> bytes:
    return bytes([0x68, 4, code, 0, 0, 0])


def i_frame(ns: int, nr: int, asdu: bytes) -> bytes:
    return bytes([0x68, 4 + len(asdu)]) + struct.pack("<HH", (ns << 1) & 0xFFFF, (nr << 1) & 0xFFFF) + asdu


def s_frame(nr: int) -> bytes:
    return bytes([0x68, 4, 0x01, 0x00]) + struct.pack("<H", (nr << 1) & 0xFFFF)


def asdu(type_id: int, cot: int, ca: int, ioa: int, element: bytes, count: int = 1) -> bytes:
    return struct.pack("<BBBBH", type_id, count, cot, 0, ca) + ioa.to_bytes(3, "little") + element


def cp56(t: float | None = None) -> bytes:
    t = time.time() if t is None else t
    lt = time.gmtime(t)
    ms = int((t % 60) * 1000)
    return struct.pack("<HBBBBB", ms, lt.tm_min, lt.tm_hour, lt.tm_mday | ((lt.tm_wday + 1) << 5), lt.tm_mon,
                       lt.tm_year % 100)


async def read_apdu(reader: asyncio.StreamReader) -> bytes:
    head = await reader.readexactly(2)
    if head[0] != 0x68 or head[1] < 4:
        raise ProtocolError("Invalid APCI start or length")
    return await reader.readexactly(head[1])


class Iec104Server(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 2404))
        self.ca = int(params.get("common_address", 1))
        self._server: asyncio.base_events.Server | None = None
        self.points: dict[int, Any] = {}
        for addr, tag in ctx.tags.by_address("iec104").items():
            _, _, num = addr.partition(":")
            if num.isdigit():
                self.points[int(num)] = tag

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        ns = nr = 0
        started = False
        try:
            while True:
                apdu = await read_apdu(reader)
                cf = apdu[0]
                if cf & 0x03 == 0x03:  # U-format
                    if cf == STARTDT_ACT:
                        started = True
                        self.ctx.observe("startdt", src)
                        writer.write(u_frame(STARTDT_CON))
                    elif cf == STOPDT_ACT:
                        started = False
                        writer.write(u_frame(STOPDT_CON))
                    elif cf == TESTFR_ACT:
                        self.ctx.observe("test_frame", src)
                        writer.write(u_frame(TESTFR_CON))
                    await writer.drain()
                    continue
                if cf & 0x01:  # S-format
                    continue
                nr += 1
                body = apdu[4:]
                if not started or len(body) < 9:
                    continue
                type_id, cot = body[0], body[2]
                ioa = int.from_bytes(body[6:9], "little")
                self.ctx.observe(TYPE_NAMES.get(type_id, f"type_{type_id}"), src)
                frames = self._respond(type_id, cot, ioa, body)
                for frame_asdu in frames:
                    writer.write(i_frame(ns, nr, frame_asdu))
                    ns += 1
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ProtocolError, struct.error):
            pass
        finally:
            await close_writer(writer)

    def _respond(self, type_id: int, cot: int, ioa: int, body: bytes) -> list[bytes]:
        con = bytes([body[0], body[1], 7, 0]) + body[4:]  # activation confirmation (mirror)
        term = bytes([body[0], body[1], 10, 0]) + body[4:]
        if type_id == 100:
            frames = [con]
            for num, tag in sorted(self.points.items()):
                value = self.ctx.tags.get(tag.name)
                if tag.type == TagType.BOOL:
                    frames.append(asdu(1, 20, self.ca, num, bytes([1 if value else 0])))
                else:
                    frames.append(asdu(13, 20, self.ca, num, struct.pack("<fB", float(value), 0)))
            return [*frames, term]
        if type_id == 45:
            tag = self.points.get(ioa)
            if tag:
                self.ctx.tags.set(tag.name, bool(body[9] & 0x01))
            return [con, term]
        if type_id == 50:
            tag = self.points.get(ioa)
            if tag and len(body) >= 13:
                self.ctx.tags.set(tag.name, struct.unpack("<f", body[9:13])[0])
            return [con, term]
        if type_id in (103, 105, 102):
            return [con]
        neg = bytes([body[0], body[1], 0x40 | 44, 0]) + body[4:]  # unknown type identification, negative
        return [neg]


class Iec104Client(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 2404))
        self.ca = int(flow.target_params.get("common_address", 1))
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self.ns = self.nr = 0
        self._rng = random.Random(flow.seed)
        self._lock = asyncio.Lock()

    @property
    def connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def connect(self) -> None:
        self._reader, self._writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        self.ns = self.nr = 0
        self._writer.write(u_frame(STARTDT_ACT))
        await self._writer.drain()
        apdu = await asyncio.wait_for(read_apdu(self._reader), self.timeout)
        if apdu[0] != STARTDT_CON:
            raise ProtocolError("STARTDT not confirmed")

    async def close(self) -> None:
        await close_writer(self._writer)
        self._reader = self._writer = None

    async def _command(self, body: bytes, wait_term: bool) -> int:
        if not self.connected:
            await self.connect()
        assert self._reader and self._writer
        self._writer.write(i_frame(self.ns, self.nr, body))
        self.ns += 1
        await self._writer.drain()
        received = 0
        while True:
            apdu = await read_apdu(self._reader)
            if apdu[0] & 0x01:
                continue
            self.nr += 1
            received += 1
            resp = apdu[4:]
            cot = resp[2] & 0x3F
            if resp[2] & 0x40:
                raise ExceptionResponse(f"Negative confirmation (COT {cot})")
            if cot == 10 or (cot == 7 and not wait_term):
                break
        self._writer.write(s_frame(self.nr))
        await self._writer.drain()
        return received

    async def _run(self, step: OperationStep) -> Any:
        ioa = int(step.params.get("ioa", 0))
        match step.op:
            case "general_interrogation":
                return await self._command(asdu(100, 6, self.ca, 0, bytes([20])), wait_term=True)
            case "single_command":
                on = step.params.get("value", self._rng.random() > 0.5)
                return await self._command(asdu(45, 6, self.ca, ioa or 3001, bytes([1 if on else 0])), wait_term=True)
            case "setpoint":
                value = float(step.params.get("value", self._rng.uniform(0, 100)))
                return await self._command(asdu(50, 6, self.ca, ioa or 2001, struct.pack("<fB", value, 0)), True)
            case "clock_sync":
                return await self._command(asdu(103, 6, self.ca, 0, cp56()), wait_term=False)
            case "test_frame":
                if not self.connected:
                    await self.connect()
                assert self._reader and self._writer
                self._writer.write(u_frame(TESTFR_ACT))
                await self._writer.drain()
                while (await read_apdu(self._reader))[0] != TESTFR_CON:
                    pass
                return True
            case "reset_process":
                return await self._command(asdu(105, 6, self.ca, 0, bytes([1])), wait_term=False)
        raise ValueError(f"Unsupported IEC 104 operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        async with self._lock:
            result = await timed(lambda: self._run(step), self.timeout)
            if not result.ok and result.error and result.error.value != "exception_response":
                await self.close()
            return result


class Iec104Plugin(ProtocolPlugin):
    name = "iec104"
    display_name = "IEC 60870-5-104"
    description = "Telecontrol protocol for substations and energy (TCP 2404)."
    default_port = 2404
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 2404, "title": "TCP port"},
        "common_address": {"type": "integer", "default": 1, "title": "Common address (ASDU)"}}}
    operations = [
        OperationSpec("general_interrogation", OperationCategory.READ, "General interrogation (C_IC_NA_1)"),
        OperationSpec("test_frame", OperationCategory.DIAGNOSTIC, "TESTFR keep-alive"),
        OperationSpec("clock_sync", OperationCategory.DIAGNOSTIC, "Clock synchronisation (C_CS_NA_1)"),
        OperationSpec("single_command", OperationCategory.CONTROL, "Single command (C_SC_NA_1)",
                      {"properties": {"ioa": {"type": "integer", "default": 3001, "title": "IOA"}}}),
        OperationSpec("setpoint", OperationCategory.WRITE, "Set-point, short float (C_SE_NC_1)",
                      {"properties": {"ioa": {"type": "integer", "default": 2001, "title": "IOA"},
                                      "value": {"type": "number", "title": "Value (empty = random)"}}}),
        OperationSpec("reset_process", OperationCategory.CONTROL, "Reset process (C_RP_NA_1)", dangerous=True),
    ]
    presets = [
        PresetSpec("general_interrogation", "Interrogation (30 s) + keep-alive (10 s)", "Typical control centre.",
                   TrafficPattern(interval_ms=10000, order="random", operations=[
                       OperationStep(op="test_frame", weight=2), OperationStep(op="general_interrogation", weight=1)])),
        PresetSpec("commands", "Operator commands", "Occasional commands and set-points.",
                   TrafficPattern(type="poisson", rate_per_min=2, order="random", operations=[
                       OperationStep(op="single_command"), OperationStep(op="setpoint")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return Iec104Server(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return Iec104Client(ctx, flow)
