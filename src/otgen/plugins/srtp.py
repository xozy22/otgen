"""GE / Emerson Service Request Transport Protocol (SRTP, TCP 18245) for PACSystems and Series 90 PLCs.

Every message starts with a 56-byte header. After TCP connect the client sends an all-zero header and the PLC
answers with message type 0x01. A request has type 0x02, the sequence number at bytes 2 and 30, message type 0xC0
at byte 31, the mailbox 0x0E10 at 36 and the service request code at byte 42 with its parameters after it; longer
data follows the header (length at bytes 4-5). The PLC acknowledges with type 0x03 (0xD4 at byte 31) and a status at
byte 42.
"""

from __future__ import annotations

import random
import struct
import time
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
from otgen.plugins.common import StreamClient, TcpServer, WordMemory, tag_words

HEADER = 56
SEGMENT_R = 0x08  # %R registers, word access
SERVICES: dict[int, str] = {
    0x00: "short_status", 0x03: "program_names", 0x04: "read_memory", 0x06: "read_program",
    0x07: "write_memory", 0x21: "change_privilege", 0x23: "set_plc_state", 0x24: "set_time", 0x25: "get_time",
    0x38: "fault_table", 0x39: "clear_faults", 0x43: "controller_info",
}
CODES = {name: code for code, name in SERVICES.items()}


async def read_message(reader: Any) -> tuple[bytes, bytes]:
    head = await reader.readexactly(HEADER)
    length = struct.unpack("<H", head[4:6])[0]
    return head, (await reader.readexactly(length) if length else b"")


class SrtpServer(TcpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 18245))
        self.model = str(params.get("model", "IC695CPE330"))
        self.r = WordMemory(ctx, tag_words(ctx, "srtp", "R"))
        self.running = True

    async def serve(self, reader: Any, writer: Any, src: str) -> None:
        head, _ = await read_message(reader)
        if head[0] != 0x00:
            raise ProtocolError("SRTP session must start with an initialisation message")
        writer.write(bytes([0x01]) + bytes(HEADER - 1))
        await writer.drain()
        while True:
            head, text = await read_message(reader)
            if head[0] != 0x02:
                raise ProtocolError("Not an SRTP request")
            code = head[42]
            name = SERVICES.get(code)
            self.ctx.observe(name or f"service_{code:02x}", src)
            status, out = 0x00, b""
            match name:
                case "read_memory":
                    segment, offset, count = head[43], *struct.unpack("<HH", head[44:48])
                    if segment != SEGMENT_R:
                        status = 0x0F  # invalid segment selector
                    else:
                        out = b"".join(struct.pack("<H", w) for w in self.r.read(max(offset - 1, 0), min(count, 1000)))
                case "write_memory":
                    segment, offset, count = head[43], *struct.unpack("<HH", head[44:48])
                    if segment == SEGMENT_R:
                        self.r.write(max(offset - 1, 0), [struct.unpack("<H", text[2 * i:2 * i + 2])[0]
                                                          for i in range(min(count, len(text) // 2))])
                    else:
                        status = 0x0F
                case "short_status":
                    out = bytes([0x00 if self.running else 0x04, 0x00]) + bytes(4)
                case "controller_info":
                    out = self.model.encode().ljust(32, b"\x00")
                case "get_time":
                    t = time.localtime()
                    out = bytes([t.tm_sec, t.tm_min, t.tm_hour, t.tm_mday, t.tm_mon, t.tm_year % 100])
                case "set_plc_state":
                    self.running = head[43] == 0x01
                case "program_names":
                    out = b"MAIN_PRG".ljust(32, b"\x00")
                case "read_program":
                    out = bytes(64)
                case "fault_table":
                    out = struct.pack("<H", 0) + bytes(20)
                case "set_time" | "change_privilege" | "clear_faults":
                    pass
                case _:
                    status = 0x0E  # service request not supported
            resp = bytearray(HEADER)
            resp[0] = 0x03
            resp[2] = head[2]
            resp[4:6] = struct.pack("<H", len(out))
            resp[30], resp[31] = head[30], 0xD4
            resp[36:38] = head[36:38]
            resp[42] = status
            writer.write(bytes(resp) + out)
            await writer.drain()


class SrtpClient(StreamClient):
    default_port = 18245

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self._rng = random.Random(flow.seed)
        self._seq = 0

    async def handshake(self) -> None:
        assert self.reader and self.writer
        self.writer.write(bytes(HEADER))
        await self.writer.drain()
        head, _ = await read_message(self.reader)
        if head[0] != 0x01:
            raise ProtocolError("SRTP initialisation not acknowledged")

    async def service(self, name: str, params: bytes = b"", text: bytes = b"") -> bytes:
        reader, _ = await self.ensure()
        self._seq = (self._seq + 1) % 256 or 1
        msg = bytearray(HEADER)
        msg[0], msg[2] = 0x02, self._seq
        msg[4:6] = struct.pack("<H", len(text))
        msg[9], msg[17] = 0x01, 0x01
        msg[30], msg[31] = self._seq, 0xC0
        msg[36:38] = b"\x10\x0e"
        msg[40], msg[41] = 0x01, 0x01
        msg[42] = CODES[name]
        msg[43:43 + len(params)] = params[:HEADER - 43]
        await self.send(bytes(msg) + text)
        head, data = await read_message(reader)
        if head[0] != 0x03 or head[2] != self._seq:
            raise ProtocolError("Unexpected SRTP answer")
        if head[42]:
            raise ExceptionResponse(f"SRTP status {head[42]:02x}")
        return data

    async def run(self, step: OperationStep) -> Any:
        p = step.params
        match step.op:
            case "read_memory":
                count = int(p.get("count", 10))
                data = await self.service("read_memory", bytes([SEGMENT_R]) + struct.pack("<HH", int(p.get(
                    "address", 1)), count))
                return [struct.unpack("<H", data[i:i + 2])[0] for i in range(0, len(data) - 1, 2)]
            case "write_memory":
                value = int(p.get("value", self._rng.randint(0, 1000)))
                await self.service("write_memory", bytes([SEGMENT_R]) + struct.pack("<HH", int(p.get("address", 100)),
                                                                                    1), struct.pack("<H", value))
                return value
            case "set_plc_state":
                return len(await self.service("set_plc_state", bytes([0x01 if p.get("run", True) else 0x02])))
            case "set_time":
                t = time.localtime()
                return len(await self.service("set_time", bytes([t.tm_sec, t.tm_min, t.tm_hour, t.tm_mday, t.tm_mon,
                                                                  t.tm_year % 100])))
            case "change_privilege":
                return len(await self.service("change_privilege", bytes([0x02])))
            case "short_status" | "controller_info" | "get_time" | "program_names" | "read_program" | \
                    "fault_table" | "clear_faults":
                return len(await self.service(step.op))
        raise ValueError(f"Unsupported SRTP operation '{step.op}'")


class SrtpPlugin(ProtocolPlugin):
    name = "srtp"
    display_name = "GE SRTP"
    description = "GE / Emerson PACSystems PLC protocol (TCP 18245): %R memory, status, time, run/stop."
    default_port = 18245
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 18245, "title": "TCP port"},
        "model": {"type": "string", "default": "IC695CPE330", "title": "CPU model"}}}
    operations = [
        OperationSpec("controller_info", OperationCategory.DISCOVERY, "Return controller type and ID (43)"),
        OperationSpec("program_names", OperationCategory.ENGINEERING, "Return control program names (03)"),
        OperationSpec("read_memory", OperationCategory.READ, "Read %R registers (04)",
                      {"properties": {"address": {"type": "integer", "default": 1, "title": "%R address"},
                                      "count": {"type": "integer", "default": 10, "title": "Words"}}}),
        OperationSpec("write_memory", OperationCategory.WRITE, "Write a %R register (07)",
                      {"properties": {"address": {"type": "integer", "default": 100, "title": "%R address"},
                                      "value": {"type": "integer", "title": "Value (empty = random)"}}}),
        OperationSpec("short_status", OperationCategory.DIAGNOSTIC, "PLC short status (00)"),
        OperationSpec("get_time", OperationCategory.DIAGNOSTIC, "Return PLC time (25)"),
        OperationSpec("fault_table", OperationCategory.DIAGNOSTIC, "Return fault table (38)"),
        OperationSpec("set_time", OperationCategory.WRITE, "Set PLC time (24)"),
        OperationSpec("clear_faults", OperationCategory.CONTROL, "Clear fault table (39)"),
        OperationSpec("set_plc_state", OperationCategory.CONTROL, "Set PLC run/stop (23)", dangerous=True),
        OperationSpec("change_privilege", OperationCategory.ENGINEERING, "Change CPU privilege level (21)"),
        OperationSpec("read_program", OperationCategory.ENGINEERING, "Read program memory (06)"),
    ]
    presets = [
        PresetSpec("hmi_polling", "HMI polling (1 s)", "An HMI reads %R registers every second.",
                   TrafficPattern(interval_ms=1000, operations=[OperationStep(op="read_memory")])),
        PresetSpec("monitoring", "Status monitoring", "Status and fault table every 10 s.",
                   TrafficPattern(interval_ms=10000, operations=[OperationStep(op="short_status"),
                                                                 OperationStep(op="fault_table")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return SrtpServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return SrtpClient(ctx, flow)
