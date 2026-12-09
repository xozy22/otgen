"""HART-IP (TCP 5094): a HART field device or multiplexer (server) and an asset management / DCS station (client).

HART-IP header (8 bytes): version 1, message type (0 request, 1 response), message ID (0 session initiate,
1 session close, 2 keep alive, 3 pass-through), status, sequence number, byte count (including the header).
Pass-through messages carry a HART long-frame PDU: delimiter (0x82 request, 0x86 response), 5-byte unique address,
command, byte count, [response code, device status,] data, XOR checksum.
"""

from __future__ import annotations

import random
import struct
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationStep, TrafficPattern
from otgen.core.plugin import (
    ClientSession,
    EndpointContext,
    ExceptionResponse,
    OperationSpec,
    PresetSpec,
    ProtocolError,
    ProtocolPlugin,
    ServerRole,
)
from otgen.plugins.common import StreamClient, TcpServer

SESSION_INITIATE, SESSION_CLOSE, KEEP_ALIVE, PASS_THROUGH = 0, 1, 2, 3
COMMANDS: dict[int, str] = {
    0: "read_unique_id", 1: "read_primary_variable", 2: "read_current_percent", 3: "read_dynamic_variables",
    12: "read_message", 13: "read_tag", 17: "write_message", 18: "write_tag", 6: "write_polling_address",
    38: "reset_config_flag", 40: "fixed_current_mode", 42: "device_reset",
}
CODES = {name: code for code, name in COMMANDS.items()}
UNIT_BAR = 7


def hart_header(msg_type: int, msg_id: int, seq: int, body: bytes, status: int = 0) -> bytes:
    return struct.pack(">BBBBHH", 1, msg_type, msg_id, status, seq, 8 + len(body)) + body


def checksum(data: bytes) -> int:
    x = 0
    for b in data:
        x ^= b
    return x


def pdu(delimiter: int, address: bytes, command: int, data: bytes) -> bytes:
    frame = bytes([delimiter]) + address + bytes([command, len(data)]) + data
    return frame + bytes([checksum(frame)])


async def read_message(reader: Any) -> tuple[tuple[int, ...], bytes]:
    head = await reader.readexactly(8)
    fields = struct.unpack(">BBBBHH", head)
    if fields[0] != 1 or fields[5] < 8:
        raise ProtocolError("Not a HART-IP message")
    return fields, await reader.readexactly(fields[5] - 8)


def _ascii6(text: str, length: int) -> bytes:
    """HART packed ASCII: 4 characters in 3 bytes (6 bits each)."""
    chars = (text.upper() + " " * length)[:length * 4 // 3]
    bits = 0
    for c in chars:
        bits = (bits << 6) | (ord(c) & 0x3F)
    return bits.to_bytes(length, "big")


class HartIpServer(TcpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 5094))
        self.device_id = int(params.get("device_id", 0x123456)) & 0xFFFFFF
        self.manufacturer = int(params.get("manufacturer_id", 0x26)) & 0xFF  # 0x26 = Rosemount
        self.device_type = int(params.get("device_type", 0x2E)) & 0xFF
        self.tag = str(params.get("tag", ctx.name))[:8]
        self.message = "OTGEN FIELD DEVICE"
        self.fixed_current: float | None = None
        tags = ctx.tags.by_address("hartip")
        self.pv_tag = tags.get("pv")

    @property
    def address(self) -> bytes:
        return bytes([0x80 | (self.manufacturer & 0x3F), self.device_type]) + self.device_id.to_bytes(3, "big")

    def _pv(self) -> float:
        value = self.ctx.tags.get(self.pv_tag.name) if self.pv_tag else None
        return float(value) if value is not None else 3.5

    async def serve(self, reader: Any, writer: Any, src: str) -> None:
        while True:
            (_, _, msg_id, _, seq, _), body = await read_message(reader)
            if msg_id == SESSION_INITIATE:
                writer.write(hart_header(1, SESSION_INITIATE, seq, body[:5]))
            elif msg_id == KEEP_ALIVE:
                self.ctx.observe("keep_alive", src)
                writer.write(hart_header(1, KEEP_ALIVE, seq, b""))
            elif msg_id == SESSION_CLOSE:
                writer.write(hart_header(1, SESSION_CLOSE, seq, b""))
                await writer.drain()
                return
            elif msg_id == PASS_THROUGH:
                writer.write(hart_header(1, PASS_THROUGH, seq, self._command(body, src)))
            await writer.drain()

    def _command(self, frame: bytes, src: str) -> bytes:
        if len(frame) < 9 or frame[0] != 0x82 or checksum(frame[:-1]) != frame[-1]:
            raise ProtocolError("Invalid HART frame")
        command, count = frame[6], frame[7]
        data = frame[8:8 + count]
        name = COMMANDS.get(command)
        self.ctx.observe(name or f"command_{command}", src)
        code, out = 0, b""
        pv = self._pv()
        current = self.fixed_current if self.fixed_current is not None else 4 + 16 * min(max(pv / 10, 0), 1)
        match name:
            case "read_unique_id":
                out = bytes([254, self.manufacturer, self.device_type, 5, 7, 1, 1, 2, 0]) + \
                    self.device_id.to_bytes(3, "big") + bytes([5, 0, 0])
            case "read_primary_variable":
                out = bytes([UNIT_BAR]) + struct.pack(">f", pv)
            case "read_current_percent":
                out = struct.pack(">ff", current, (current - 4) / 16 * 100)
            case "read_dynamic_variables":
                out = struct.pack(">f", current) + bytes([UNIT_BAR]) + struct.pack(">f", pv) + bytes([32]) + \
                    struct.pack(">f", 21.5)
            case "read_message":
                out = _ascii6(self.message, 24)
            case "read_tag":
                out = _ascii6(self.tag, 6) + _ascii6("OTGEN", 12) + bytes([1, 1, 125])
            case "write_message":
                out = data
            case "write_tag" | "write_polling_address":
                out = data
            case "reset_config_flag":
                out = b""
            case "fixed_current_mode":
                value = struct.unpack(">f", data[:4])[0] if len(data) >= 4 else 0.0
                self.fixed_current = value or None
                out = data[:4]
            case "device_reset":
                out = b""
            case _:
                code = 64  # command not implemented
        return pdu(0x86, self.address, command, bytes([code, 0x00]) + out)


class HartIpClient(StreamClient):
    default_port = 5094

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self._rng = random.Random(flow.seed)
        self._seq = 0
        self._address: bytes | None = None

    async def _exchange(self, msg_id: int, body: bytes) -> bytes:
        reader, _ = await self.ensure()
        self._seq = (self._seq + 1) % 65536
        await self.send(hart_header(0, msg_id, self._seq, body))
        (_, msg_type, rid, status, seq, _), resp = await read_message(reader)
        if msg_type != 1 or rid != msg_id or seq != self._seq:
            raise ProtocolError("Unexpected HART-IP answer")
        if status:
            raise ExceptionResponse(f"HART-IP status {status}")
        return resp

    async def handshake(self) -> None:
        assert self.reader and self.writer
        self._seq = 0
        self.writer.write(hart_header(0, SESSION_INITIATE, 0, struct.pack(">BI", 1, 60000)))
        await self.writer.drain()
        (_, msg_type, msg_id, status, _, _), _ = await read_message(self.reader)
        if msg_type != 1 or msg_id != SESSION_INITIATE or status:
            raise ProtocolError("HART-IP session not accepted")

    async def command(self, name: str, data: bytes = b"") -> bytes:
        if self._address is None and name != "read_unique_id":
            await self.command("read_unique_id")
        address = self._address or bytes([0x80, 0, 0, 0, 0])
        resp = await self._exchange(PASS_THROUGH, pdu(0x82, address, CODES[name], data))
        if len(resp) < 10 or resp[0] != 0x86 or checksum(resp[:-1]) != resp[-1]:
            raise ProtocolError("Invalid HART response frame")
        count = resp[7]
        code, payload = resp[8], resp[10:8 + count]
        if code not in (0, 8):  # 8 = warning: update failure etc.
            raise ExceptionResponse(f"HART response code {code}")
        if name == "read_unique_id":
            self._address = bytes([0x80 | (payload[1] & 0x3F), payload[2]]) + payload[9:12]
        return payload

    async def run(self, step: OperationStep) -> Any:
        p = step.params
        match step.op:
            case "keep_alive":
                await self._exchange(KEEP_ALIVE, b"")
                return True
            case "read_primary_variable":
                data = await self.command("read_primary_variable")
                return round(struct.unpack(">f", data[1:5])[0], 3)
            case "write_message":
                return len(await self.command("write_message", _ascii6(str(p.get("text", "CHECKED BY OTGEN")), 24)))
            case "write_tag":
                return len(await self.command("write_tag", _ascii6(str(p.get("tag", "PT-101")), 6)
                                              + _ascii6("OTGEN", 12) + bytes([1, 1, 125])))
            case "write_polling_address":
                return len(await self.command("write_polling_address", bytes([int(p.get("address", 0)), 1])))
            case "fixed_current_mode":
                return len(await self.command("fixed_current_mode", struct.pack(">f", float(p.get("current_ma", 0)))))
            case "read_unique_id" | "read_current_percent" | "read_dynamic_variables" | "read_message" | \
                    "read_tag" | "reset_config_flag" | "device_reset":
                return len(await self.command(step.op))
        raise ValueError(f"Unsupported HART-IP operation '{step.op}'")


class HartIpPlugin(ProtocolPlugin):
    name = "hartip"
    display_name = "HART-IP"
    description = "HART field devices over IP (TCP 5094): process values, tags, configuration, loop current."
    default_port = 5094
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 5094, "title": "TCP port"},
        "device_id": {"type": "integer", "default": 1193046, "title": "Device ID"},
        "manufacturer_id": {"type": "integer", "default": 38, "title": "Manufacturer ID (38 = Rosemount)"},
        "tag": {"type": "string", "title": "HART tag (8 characters)"}}}
    operations = [
        OperationSpec("read_unique_id", OperationCategory.DISCOVERY, "Read unique identifier (command 0)"),
        OperationSpec("read_tag", OperationCategory.DISCOVERY, "Read tag, descriptor, date (command 13)"),
        OperationSpec("read_primary_variable", OperationCategory.READ, "Read primary variable (command 1)"),
        OperationSpec("read_current_percent", OperationCategory.READ, "Read loop current and % of range (command 2)"),
        OperationSpec("read_dynamic_variables", OperationCategory.READ, "Read dynamic variables (command 3)"),
        OperationSpec("read_message", OperationCategory.READ, "Read message (command 12)"),
        OperationSpec("keep_alive", OperationCategory.DIAGNOSTIC, "HART-IP keep alive"),
        OperationSpec("write_message", OperationCategory.WRITE, "Write message (command 17)"),
        OperationSpec("write_tag", OperationCategory.WRITE, "Write tag, descriptor, date (command 18)"),
        OperationSpec("write_polling_address", OperationCategory.ENGINEERING, "Write polling address (command 6)"),
        OperationSpec("reset_config_flag", OperationCategory.CONTROL, "Reset configuration changed flag (command 38)"),
        OperationSpec("fixed_current_mode", OperationCategory.CONTROL, "Enter/exit fixed current mode (command 40)",
                      {"properties": {"current_ma": {"type": "number", "default": 0, "title": "mA (0 = exit)"}}},
                      dangerous=True),
        OperationSpec("device_reset", OperationCategory.CONTROL, "Perform device reset (command 42)", dangerous=True),
    ]
    presets = [
        PresetSpec("asset_management", "Asset management scan (60 s)", "Identification and process values.",
                   TrafficPattern(interval_ms=60000, operations=[
                       OperationStep(op="read_unique_id"), OperationStep(op="read_tag"),
                       OperationStep(op="read_dynamic_variables")])),
        PresetSpec("process_values", "Process values (2 s)", "A DCS reads the primary variable.",
                   TrafficPattern(interval_ms=2000, operations=[OperationStep(op="read_primary_variable")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return HartIpServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return HartIpClient(ctx, flow)
