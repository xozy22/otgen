"""Modbus TCP server and client (own implementation for full control over observations and errors)."""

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
from otgen.plugins.common import close_writer, decode_tag, encode_tag, peer_ip, tag_size, timed

TABLE_SIZE = 10000
FC_NAMES = {
    1: "read_coils",
    2: "read_discrete_inputs",
    3: "read_holding_registers",
    4: "read_input_registers",
    5: "write_single_coil",
    6: "write_single_register",
    8: "diagnostics",
    15: "write_multiple_coils",
    16: "write_multiple_registers",
    43: "read_device_identification",
}
OP_TO_FC = {v: k for k, v in FC_NAMES.items()}
# FC 8 sub-functions that take a device off the bus (restart, listen-only): standard Modbus, flagged by OT IPS
DIAG_SUBFUNCTIONS = {"restart_communications": 0x0001, "force_listen_only": 0x0004}
DIAG_NAMES = {v: k for k, v in DIAG_SUBFUNCTIONS.items()}

_ADDR = {"type": "integer", "minimum": 0, "maximum": 65535, "default": 0, "title": "Start address"}
_COUNT = {"type": "integer", "minimum": 1, "maximum": 125, "default": 10, "title": "Quantity"}


class ModbusServer(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 502))
        self.unit_id = int(params.get("unit_id", 1))
        self.vendor = str(params.get("vendor_name", "otgen"))
        self.product = str(params.get("product_code", "OTGEN-MB"))
        self.revision = str(params.get("revision", "1.0"))
        self.tables: dict[str, list[int]] = {
            k: [0] * TABLE_SIZE for k in ("coil", "di", "hr", "ir")
        }
        self._server: asyncio.base_events.Server | None = None
        self._tag_map = ctx.tags.by_address("modbus")

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    def _sync_tags_to_tables(self) -> None:
        for address, tag in self._tag_map.items():
            table, _, idx = address.partition(":")
            if table not in self.tables or not idx.isdigit():
                continue
            regs = encode_tag(tag, self.ctx.tags.get(tag.name))
            start = int(idx)
            for i, r in enumerate(regs):
                if start + i < TABLE_SIZE:
                    self.tables[table][start + i] = r

    def _write_back(self, table: str, start: int, count: int) -> None:
        for address, tag in self._tag_map.items():
            t, _, idx = address.partition(":")
            if t != table or not idx.isdigit():
                continue
            pos = int(idx)
            if start <= pos < start + count:
                regs = self.tables[table][pos : pos + tag_size(tag)]
                self.ctx.tags.set(tag.name, decode_tag(tag, regs))

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        try:
            while True:
                header = await reader.readexactly(7)
                tid, pid, length, unit = struct.unpack(">HHHB", header)
                if pid != 0 or length < 2 or length > 254:
                    self.ctx.observe("malformed", src)
                    break
                pdu = await reader.readexactly(length - 1)
                response = self._process(unit, pdu, src)
                if response is not None:
                    writer.write(struct.pack(">HHHB", tid, 0, len(response) + 1, unit) + response)
                    await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            await close_writer(writer)

    def _process(self, unit: int, pdu: bytes, src: str) -> bytes | None:
        fc = pdu[0]
        op = FC_NAMES.get(fc, "unknown_function")
        if fc == 8 and len(pdu) >= 3:
            op = DIAG_NAMES.get(struct.unpack(">H", pdu[1:3])[0], op)
            if op != "diagnostics":
                # a real device restarts its communication or goes silent; the simulation keeps answering so that
                # the verdicts can tell "blocked by the firewall" from "reached the device"
                self.ctx.log("warning", f"modbus.{op}", f"'{self.ctx.name}' received {op.replace('_', ' ')} from {src}")
        self.ctx.observe(op, src)
        if self.unit_id not in (0, 255) and unit not in (self.unit_id, 0, 255):
            return bytes([fc | 0x80, 0x0B])  # gateway target device failed to respond
        try:
            return self._dispatch(fc, pdu)
        except (IndexError, struct.error, ValueError):
            return bytes([fc | 0x80, 0x03])

    def _dispatch(self, fc: int, pdu: bytes) -> bytes:
        self._sync_tags_to_tables()
        if fc in (1, 2):
            start, count = struct.unpack(">HH", pdu[1:5])
            if not 1 <= count <= 2000 or start + count > TABLE_SIZE:
                return bytes([fc | 0x80, 0x02])
            bits = self.tables["coil" if fc == 1 else "di"][start : start + count]
            data = bytearray((count + 7) // 8)
            for i, b in enumerate(bits):
                if b:
                    data[i // 8] |= 1 << (i % 8)
            return bytes([fc, len(data)]) + bytes(data)
        if fc in (3, 4):
            start, count = struct.unpack(">HH", pdu[1:5])
            if not 1 <= count <= 125 or start + count > TABLE_SIZE:
                return bytes([fc | 0x80, 0x02])
            regs = self.tables["hr" if fc == 3 else "ir"][start : start + count]
            return bytes([fc, count * 2]) + struct.pack(f">{count}H", *regs)
        if fc == 5:
            addr, value = struct.unpack(">HH", pdu[1:5])
            if value not in (0x0000, 0xFF00):
                return bytes([fc | 0x80, 0x03])
            self.tables["coil"][addr] = 1 if value == 0xFF00 else 0
            self._write_back("coil", addr, 1)
            return pdu[:5]
        if fc == 6:
            addr, value = struct.unpack(">HH", pdu[1:5])
            self.tables["hr"][addr] = value
            self._write_back("hr", addr, 1)
            return pdu[:5]
        if fc == 15:
            start, count, nbytes = struct.unpack(">HHB", pdu[1:6])
            data = pdu[6 : 6 + nbytes]
            for i in range(count):
                self.tables["coil"][start + i] = (data[i // 8] >> (i % 8)) & 1
            self._write_back("coil", start, count)
            return pdu[:5]
        if fc == 16:
            start, count, nbytes = struct.unpack(">HHB", pdu[1:6])
            regs = struct.unpack(f">{count}H", pdu[6 : 6 + count * 2])
            self.tables["hr"][start : start + count] = list(regs)
            self._write_back("hr", start, count)
            return pdu[:5]
        if fc == 8:
            return pdu  # echo (sub-function 0: return query data)
        if fc == 43 and len(pdu) >= 4 and pdu[1] == 0x0E:
            objects = [self.vendor, self.product, self.revision]
            body = bytearray([43, 0x0E, pdu[2], 0x01, 0x00, 0x00, len(objects)])
            for i, text in enumerate(objects):
                raw = text.encode()[:200]
                body += bytes([i, len(raw)]) + raw
            return bytes(body)
        return bytes([fc | 0x80, 0x01])


class ModbusClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 502))
        self.unit_id = int(flow.target_params.get("unit_id", 1))
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._tid = random.Random(flow.seed).randint(0, 0xFFFF)
        self._rng = random.Random(flow.seed + 1)
        self._lock = asyncio.Lock()

    @property
    def connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def connect(self) -> None:
        self._reader, self._writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)

    async def close(self) -> None:
        await close_writer(self._writer)
        self._reader = self._writer = None

    def _request_pdu(self, step: OperationStep) -> bytes:
        p = step.params
        op = step.op
        if op == "malformed_frame":
            return b""
        if op in DIAG_SUBFUNCTIONS:
            return struct.pack(">BHH", 8, DIAG_SUBFUNCTIONS[op], 0)
        fc = OP_TO_FC.get(op)
        if fc is None:
            raise ValueError(f"Unsupported Modbus operation '{op}'")
        address = int(p.get("address", 0))
        count = int(p.get("count", 10))
        if fc in (1, 2, 3, 4):
            return struct.pack(">BHH", fc, address, count)
        if fc == 5:
            value = p.get("value", self._rng.random() > 0.5)
            return struct.pack(">BHH", fc, address, 0xFF00 if value else 0)
        if fc == 6:
            value = int(p.get("value", self._rng.randint(0, 1000)))
            return struct.pack(">BHH", fc, address, value & 0xFFFF)
        if fc == 15:
            bits = [self._rng.random() > 0.5 for _ in range(count)]
            data = bytearray((count + 7) // 8)
            for i, b in enumerate(bits):
                if b:
                    data[i // 8] |= 1 << (i % 8)
            return struct.pack(">BHHB", fc, address, count, len(data)) + bytes(data)
        if fc == 16:
            values = p.get("values") or [self._rng.randint(0, 1000) for _ in range(min(count, 123))]
            return struct.pack(f">BHHB{len(values)}H", fc, address, len(values), len(values) * 2, *values)
        if fc == 8:
            return struct.pack(">BHH", fc, 0, 0xA537)
        if fc == 43:
            return bytes([43, 0x0E, 0x01, 0x00])
        raise ValueError(op)

    async def _transact(self, pdu: bytes, malformed: bool = False) -> bytes:
        if not self.connected:
            await self.connect()
        assert self._reader and self._writer
        self._tid = (self._tid + 1) & 0xFFFF
        if malformed:
            # complete frame whose MBAP length (300) exceeds the Modbus maximum of 254, so inline inspection
            # (e.g. IPS length checks) sees the whole oversized PDU instead of waiting for missing bytes
            frame = struct.pack(">HHHB", self._tid, 0, 300, self.unit_id) + b"\x03" + bytes(298)
        else:
            frame = struct.pack(">HHHB", self._tid, 0, len(pdu) + 1, self.unit_id) + pdu
        self._writer.write(frame)
        await self._writer.drain()
        while True:
            header = await self._reader.readexactly(7)
            tid, _pid, length, _unit = struct.unpack(">HHHB", header)
            body = await self._reader.readexactly(length - 1)
            if tid == self._tid:
                break
        if body[0] & 0x80:
            raise ExceptionResponse(f"Modbus exception code {body[1]} for function {body[0] & 0x7F}")
        if body[0] != pdu[0]:
            raise ProtocolError("Response function code mismatch")
        return body

    async def execute(self, step: OperationStep) -> OperationResult:
        async with self._lock:
            malformed = step.op == "malformed_frame"
            try:
                pdu = self._request_pdu(step)
            except ValueError as exc:
                return OperationResult(ok=False, error=None, detail=str(exc))
            result = await timed(lambda: self._transact(pdu, malformed), self.timeout)
            if not result.ok:
                await self.close()  # resynchronise after any error
            return result


class ModbusPlugin(ProtocolPlugin):
    name = "modbus"
    display_name = "Modbus TCP"
    description = "Modbus application protocol over TCP (MBAP), port 502."
    default_port = 502
    observed_as = {"malformed": "malformed_frame"}
    transport = "tcp"
    server_params_schema = {
        "type": "object",
        "properties": {
            "port": {"type": "integer", "default": 502, "title": "TCP port"},
            "unit_id": {"type": "integer", "default": 1, "title": "Unit ID (0/255 = any)"},
            "vendor_name": {"type": "string", "default": "otgen", "title": "Vendor name (device identification)"},
            "product_code": {"type": "string", "default": "OTGEN-MB", "title": "Product code"},
        },
    }
    operations = [
        OperationSpec("read_coils", OperationCategory.READ, "FC 1 - Read coils",
                      {"properties": {"address": _ADDR, "count": _COUNT}}),
        OperationSpec("read_discrete_inputs", OperationCategory.READ, "FC 2 - Read discrete inputs",
                      {"properties": {"address": _ADDR, "count": _COUNT}}),
        OperationSpec("read_holding_registers", OperationCategory.READ, "FC 3 - Read holding registers",
                      {"properties": {"address": _ADDR, "count": _COUNT}}),
        OperationSpec("read_input_registers", OperationCategory.READ, "FC 4 - Read input registers",
                      {"properties": {"address": _ADDR, "count": _COUNT}}),
        OperationSpec("write_single_coil", OperationCategory.WRITE, "FC 5 - Write single coil",
                      {"properties": {"address": _ADDR, "value": {"type": "boolean", "title": "Value"}}}),
        OperationSpec("write_single_register", OperationCategory.WRITE, "FC 6 - Write single register",
                      {"properties": {"address": _ADDR, "value": {"type": "integer", "title": "Value"}}}),
        OperationSpec("write_multiple_coils", OperationCategory.WRITE, "FC 15 - Write multiple coils",
                      {"properties": {"address": _ADDR, "count": _COUNT}}),
        OperationSpec("write_multiple_registers", OperationCategory.WRITE, "FC 16 - Write multiple registers",
                      {"properties": {"address": _ADDR, "count": _COUNT}}),
        OperationSpec("diagnostics", OperationCategory.DIAGNOSTIC, "FC 8 - Diagnostics (return query data)"),
        OperationSpec("restart_communications", OperationCategory.CONTROL,
                      "FC 8/01 - Restart communications option (device restarts its port)", dangerous=True),
        OperationSpec("force_listen_only", OperationCategory.CONTROL,
                      "FC 8/04 - Force listen only mode (device stops answering)", dangerous=True),
        OperationSpec("read_device_identification", OperationCategory.DISCOVERY,
                      "FC 43/14 - Read device identification"),
        OperationSpec("malformed_frame", OperationCategory.MALFORMED,
                      "Frame with an invalid MBAP length field", dangerous=True),
    ]
    presets = [
        PresetSpec("hmi_polling", "HMI polling (500 ms)", "Reads holding registers and coils twice per second.",
                   TrafficPattern(interval_ms=500, jitter_ms=25, operations=[
                       OperationStep(op="read_holding_registers", params={"address": 0, "count": 20}),
                       OperationStep(op="read_coils", params={"address": 0, "count": 16})])),
        PresetSpec("scada_scan", "SCADA scan (2 s)", "Reads input and holding registers every two seconds.",
                   TrafficPattern(interval_ms=2000, jitter_ms=100, operations=[
                       OperationStep(op="read_input_registers", params={"address": 0, "count": 50}),
                       OperationStep(op="read_holding_registers", params={"address": 0, "count": 50})])),
        PresetSpec("setpoint_changes", "Setpoint changes", "Occasional single register writes (about 2/min).",
                   TrafficPattern(type="poisson", rate_per_min=2, operations=[
                       OperationStep(op="write_single_register", params={"address": 10})])),
        PresetSpec("read_and_write", "Read and write mix", "Polling with periodic register writes.",
                   TrafficPattern(interval_ms=1000, order="random", operations=[
                       OperationStep(op="read_holding_registers", params={"address": 0, "count": 10}, weight=4),
                       OperationStep(op="write_single_register", params={"address": 10}, weight=1)])),
        PresetSpec("asset_discovery", "Asset discovery", "Device identification requests every 30 s.",
                   TrafficPattern(interval_ms=30000, operations=[
                       OperationStep(op="read_device_identification")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return ModbusServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return ModbusClient(ctx, flow)
