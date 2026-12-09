"""DNP3 over TCP: outstation and master (link/transport/application layers, CRC per block)."""

from __future__ import annotations

import asyncio
import random
import struct
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TrafficPattern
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


def _crc_table() -> list[int]:
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
        table.append(crc)
    return table


_TABLE = _crc_table()


def crc(data: bytes) -> bytes:
    c = 0
    for b in data:
        c = (c >> 8) ^ _TABLE[(c ^ b) & 0xFF]
    return struct.pack("<H", ~c & 0xFFFF)


def link_frame(ctrl: int, dest: int, src: int, user: bytes) -> bytes:
    header = struct.pack("<BBBBHH", 0x05, 0x64, 5 + len(user), ctrl, dest, src)
    out = header + crc(header)
    for i in range(0, len(user), 16):
        block = user[i:i + 16]
        out += block + crc(block)
    return out


async def read_frame(reader: asyncio.StreamReader) -> tuple[int, int, int, bytes]:
    header = await reader.readexactly(10)
    if header[:2] != b"\x05\x64" or crc(header[:8]) != header[8:10]:
        raise ProtocolError("Invalid DNP3 link header")
    length, ctrl, dest, src = header[2], header[3], *struct.unpack("<HH", header[4:8])
    remaining = length - 5
    user = b""
    while remaining > 0:
        n = min(16, remaining)
        block = await reader.readexactly(n + 2)
        if crc(block[:n]) != block[n:]:
            raise ProtocolError("DNP3 block CRC error")
        user += block[:n]
        remaining -= n
    return ctrl, dest, src, user


FUNC_NAMES = {0x01: "read", 0x02: "write", 0x03: "select", 0x04: "operate", 0x05: "direct_operate",
              0x0D: "cold_restart", 0x0E: "warm_restart", 0x14: "enable_unsolicited", 0x15: "disable_unsolicited",
              0x17: "delay_measure"}


class Dnp3Server(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 20000))
        self.address = int(params.get("address", 10))
        self._server: asyncio.base_events.Server | None = None
        self.points: dict[str, dict[int, Any]] = {"ai": {}, "bi": {}, "ao": {}, "bo": {}}
        for addr, tag in ctx.tags.by_address("dnp3").items():
            kind, _, idx = addr.partition(":")
            if kind in self.points and idx.isdigit():
                self.points[kind][int(idx)] = tag

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src_ip = peer_ip(writer)
        seq = 0
        try:
            while True:
                ctrl, dest, master, user = await read_frame(reader)
                if (ctrl & 0x0F) == 0x09:  # request link status
                    writer.write(link_frame(0x0B, master, self.address, b""))
                    await writer.drain()
                    continue
                if len(user) < 3 or dest not in (self.address, 0xFFFF, 0xFFFE, 0xFFFD):
                    continue
                app = user[1:]
                ac, fc = app[0], app[1]
                op = self._op_name(fc, app[2:])
                self.ctx.observe(op, src_ip)
                objects = self._respond(fc, app[2:])
                seq = ac & 0x0F
                response = bytes([0xC0 | seq, 0x81]) + struct.pack("<H", 0) + objects
                transport = bytes([0xC0 | (seq & 0x3F)])
                writer.write(link_frame(0x44, master, self.address, transport + response))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ProtocolError, IndexError, struct.error):
            pass
        finally:
            await close_writer(writer)

    def _op_name(self, fc: int, objs: bytes) -> str:
        if fc == 0x01 and objs[:1] == b"\x3c":
            return "integrity_poll" if b"\x3c\x01" in objs else "class_poll"
        if fc == 0x01:
            return "read_points"
        if fc in (0x03, 0x04, 0x05) and objs[:1] == b"\x29":
            return "analog_output"
        return FUNC_NAMES.get(fc, f"function_{fc}")

    def _respond(self, fc: int, objs: bytes) -> bytes:
        if fc == 0x01:
            if objs[:1] == b"\x3c" and b"\x3c\x01" not in objs:
                return b""  # event poll without events
            return self._static_data()
        if fc in (0x03, 0x04, 0x05) and objs[:1] == b"\x0c":
            if fc != 0x03:
                idx = struct.unpack("<H", objs[5:7])[0] if len(objs) >= 7 else 0
                tag = self.points["bo"].get(idx) or self.points["bi"].get(idx)
                if tag:
                    self.ctx.tags.set(tag.name, objs[7] in (0x03, 0x41))
            return objs  # echo with status 0 (success)
        if fc in (0x03, 0x04, 0x05) and objs[:1] == b"\x29":
            if fc != 0x03 and len(objs) >= 9:
                idx, value = struct.unpack("<Hh", objs[5:9])
                tag = self.points["ao"].get(idx)
                if tag:
                    self.ctx.tags.set(tag.name, value)
            return objs
        if fc in (0x0D, 0x0E):
            self.ctx.log("warning", "dnp3.restart", f"Outstation '{self.ctx.name}' received a restart command")
            return bytes([0x34, 0x02, 0x07, 0x01]) + struct.pack("<H", 100)
        return b""

    def _static_data(self) -> bytes:
        out = b""
        ai = self.points["ai"]
        if ai:
            start, stop = min(ai), max(ai)
            out += bytes([0x1E, 0x01, 0x00, start, stop])
            for i in range(start, stop + 1):
                tag = ai.get(i)
                value = int(self.ctx.tags.get(tag.name)) if tag else 0
                out += bytes([0x01]) + struct.pack("<i", value)
        bi = self.points["bi"]
        if bi:
            start, stop = min(bi), max(bi)
            out += bytes([0x01, 0x02, 0x00, start, stop])
            for i in range(start, stop + 1):
                tag = bi.get(i)
                out += bytes([0x81 if tag and self.ctx.tags.get(tag.name) else 0x01])
        return out


class Dnp3Client(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 20000))
        self.outstation = int(flow.target_params.get("address", 10))
        self.master = int(flow.target_params.get("master_address", 1))
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._seq = random.Random(flow.seed).randint(0, 15)
        self._rng = random.Random(flow.seed + 3)
        self._lock = asyncio.Lock()

    @property
    def connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def connect(self) -> None:
        self._reader, self._writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)

    async def close(self) -> None:
        await close_writer(self._writer)
        self._reader = self._writer = None

    async def _request(self, fc: int, objects: bytes) -> bytes:
        if not self.connected:
            await self.connect()
        assert self._reader and self._writer
        self._seq = (self._seq + 1) & 0x0F
        app = bytes([0xC0 | self._seq, fc]) + objects
        self._writer.write(link_frame(0xC4, self.outstation, self.master, bytes([0xC0 | self._seq]) + app))
        await self._writer.drain()
        while True:
            _ctrl, _dest, _src, user = await read_frame(self._reader)
            if len(user) >= 5 and user[2] in (0x81, 0x82):
                break
        iin = struct.unpack("<H", user[3:5])[0]
        if iin & 0x0700:  # IIN2: function not supported / object unknown / parameter error
            raise ExceptionResponse(f"Outstation reported IIN 0x{iin:04x}")
        return user[5:]

    async def _run(self, step: OperationStep) -> Any:
        idx = int(step.params.get("index", 0))
        match step.op:
            case "integrity_poll":
                return len(await self._request(0x01, b"\x3c\x02\x06\x3c\x03\x06\x3c\x04\x06\x3c\x01\x06"))
            case "class_poll":
                return len(await self._request(0x01, b"\x3c\x02\x06\x3c\x03\x06\x3c\x04\x06"))
            case "read_points":
                return len(await self._request(0x01, b"\x1e\x00\x06"))
            case "direct_operate" | "select_operate":
                code = 0x03 if self._rng.random() > 0.5 else 0x04  # latch on / latch off
                crob = b"\x0c\x01\x28\x01\x00" + struct.pack("<HBBIIB", idx, code, 1, 100, 100, 0)
                if step.op == "select_operate":
                    await self._request(0x03, crob)
                    return len(await self._request(0x04, crob))
                return len(await self._request(0x05, crob))
            case "analog_output":
                value = int(step.params.get("value", self._rng.randint(0, 100)))
                return len(await self._request(0x05, b"\x29\x02\x28\x01\x00" + struct.pack("<HhB", idx, value, 0)))
            case "cold_restart":
                return len(await self._request(0x0D, b""))
        raise ValueError(f"Unsupported DNP3 operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        async with self._lock:
            result = await timed(lambda: self._run(step), self.timeout)
            if not result.ok and result.error and result.error.value != "exception_response":
                await self.close()
            return result


class Dnp3Plugin(ProtocolPlugin):
    name = "dnp3"
    display_name = "DNP3"
    description = "DNP3 over TCP (port 20000) - master/outstation with integrity polls and controls."
    default_port = 20000
    observed_as = {"select": "select_operate", "operate": "select_operate"}
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 20000, "title": "TCP port"},
        "address": {"type": "integer", "default": 10, "title": "Outstation address"}}}
    operations = [
        OperationSpec("integrity_poll", OperationCategory.READ, "Integrity poll (class 0/1/2/3)"),
        OperationSpec("class_poll", OperationCategory.READ, "Event poll (class 1/2/3)"),
        OperationSpec("read_points", OperationCategory.READ, "Read analog inputs (group 30)"),
        OperationSpec("direct_operate", OperationCategory.CONTROL, "Direct operate (CROB)",
                      {"properties": {"index": {"type": "integer", "default": 0, "title": "Point index"}}}),
        OperationSpec("select_operate", OperationCategory.CONTROL, "Select before operate (CROB)",
                      {"properties": {"index": {"type": "integer", "default": 0, "title": "Point index"}}}),
        OperationSpec("analog_output", OperationCategory.WRITE, "Analog output (group 41)",
                      {"properties": {"index": {"type": "integer", "default": 0}, "value": {"type": "integer"}}}),
        OperationSpec("cold_restart", OperationCategory.CONTROL, "Cold restart of the outstation", dangerous=True),
    ]
    presets = [
        PresetSpec("integrity_poll", "Integrity poll (10 s) + event polls (2 s)", "Typical SCADA polling.",
                   TrafficPattern(interval_ms=2000, order="random", operations=[
                       OperationStep(op="class_poll", weight=4), OperationStep(op="integrity_poll", weight=1)])),
        PresetSpec("controls", "Operator controls", "Occasional control commands (about 1/min).",
                   TrafficPattern(type="poisson", rate_per_min=1, operations=[OperationStep(op="select_operate")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return Dnp3Server(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return Dnp3Client(ctx, flow)
