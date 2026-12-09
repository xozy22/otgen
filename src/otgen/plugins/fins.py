"""Omron FINS over UDP (port 9600): PLC (server) and engineering tool / HMI (client).

Frames: a 10-byte FINS header (ICF, RSV, GCT, DNA, DA1, DA2, SNA, SA1, SA2, SID), the command code (MRC, SRC) and
the parameters. Responses set the response bit in ICF, swap source and destination and add a 2-byte end code.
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
from otgen.plugins.common import DatagramClient, UdpServer, WordMemory, tag_words

AREA_DM = 0x82  # DM area, word access
COMMANDS: dict[tuple[int, int], str] = {
    (0x01, 0x01): "memory_read", (0x01, 0x02): "memory_write", (0x05, 0x01): "controller_data_read",
    (0x06, 0x01): "controller_status_read", (0x07, 0x01): "clock_read", (0x07, 0x02): "clock_write",
    (0x04, 0x01): "run", (0x04, 0x02): "stop", (0x23, 0x01): "forced_set_reset", (0x03, 0x06): "program_read",
    (0x22, 0x01): "file_name_read", (0x08, 0x01): "loopback_test",
}
CODES = {name: code for code, name in COMMANDS.items()}


def header(icf: int, dna: int, da1: int, sna: int, sa1: int, sid: int) -> bytes:
    return bytes([icf, 0x00, 0x02, dna, da1, 0x00, sna, sa1, 0x00, sid])


def bcd(n: int) -> int:
    return ((n // 10) << 4) | (n % 10)


class FinsServer(UdpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 9600))
        self.node = int(params.get("node", 1))
        self.model = str(params.get("model", "CJ2M-CPU31"))
        self.mode = 0x02  # RUN
        self.dm = WordMemory(ctx, tag_words(ctx, "fins", "D"))

    def answer(self, data: bytes, src: str) -> bytes | None:
        if len(data) < 12 or data[0] & 0x40:
            raise ProtocolError("not a FINS command")
        sid = data[9]
        mrc, src_code = data[10], data[11]
        params = data[12:]
        name = COMMANDS.get((mrc, src_code))
        self.ctx.observe(name or f"command_{mrc:02x}{src_code:02x}", src)
        end, body = 0x0000, b""
        match name:
            case "memory_read":
                area, addr, _, count = struct.unpack(">BHBH", params[:6])
                if area != AREA_DM:
                    end = 0x1101  # area classification missing
                else:
                    body = b"".join(struct.pack(">H", w) for w in self.dm.read(addr, min(count, 990)))
            case "memory_write":
                area, addr, _, count = struct.unpack(">BHBH", params[:6])
                words = [struct.unpack(">H", params[6 + 2 * i:8 + 2 * i])[0] for i in range(count)]
                if area == AREA_DM:
                    self.dm.write(addr, words)
                else:
                    end = 0x1101
            case "controller_data_read":
                body = self.model.encode().ljust(20, b" ") + b"02.01".ljust(20, b" ") + bytes(40)
            case "controller_status_read":
                body = bytes([0x01 if self.mode == 0x02 else 0x00, self.mode]) + bytes(8)
            case "clock_read":
                t = time.localtime()
                body = bytes(bcd(x) for x in (t.tm_year % 100, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec,
                                              (t.tm_wday + 1) % 7))
            case "run":
                self.mode = 0x02
            case "stop":
                self.mode = 0x00
            case "program_read":
                body = params[:4] + b"\x00\x40" + bytes(64)
            case "file_name_read":
                body = b"\x00\x01" + b"AUTOEXEC.OBJ".ljust(12, b"\x00") + bytes(8)
            case "loopback_test":
                body = params
            case "clock_write" | "forced_set_reset":
                pass
            case _:
                end = 0x0401  # undefined command
        # response: swap source and destination (DNA/DA1/DA2 <-> SNA/SA1/SA2)
        resp = bytes([0xC0, 0x00, 0x02, data[6], data[7], data[8], data[3], data[4], data[5], sid])
        return resp + bytes([mrc, src_code]) + struct.pack(">H", end) + body


class FinsClient(DatagramClient):
    default_port = 9600

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.node = int(flow.target_params.get("node", 1))
        self._rng = random.Random(flow.seed)
        self._sid = self._rng.randint(0, 255)

    async def command(self, name: str, params: bytes = b"") -> bytes:
        self._sid = (self._sid + 1) % 256
        sid = self._sid
        mrc, src = CODES[name]
        frame = header(0x80, 0x00, self.node, 0x00, 0xFE, sid) + bytes([mrc, src]) + params
        resp = await self.request(frame, lambda d: len(d) >= 14 and d[0] & 0x40 != 0 and d[9] == sid)
        end = struct.unpack(">H", resp[12:14])[0]
        if end & 0x3FFF:  # bits 14/15 only flag network relay / fatal errors
            raise ExceptionResponse(f"FINS end code {end:04x}")
        return resp[14:]

    async def run(self, step: OperationStep) -> Any:
        p = step.params
        match step.op:
            case "memory_read":
                count = int(p.get("count", 10))
                data = await self.command("memory_read", struct.pack(">BHBH", AREA_DM, int(p.get("address", 0)), 0,
                                                                     count))
                return [struct.unpack(">H", data[i:i + 2])[0] for i in range(0, len(data) - 1, 2)]
            case "memory_write":
                value = int(p.get("value", self._rng.randint(0, 1000)))
                await self.command("memory_write", struct.pack(">BHBHH", AREA_DM, int(p.get("address", 100)), 0, 1,
                                                               value))
                return value
            case "clock_write":
                t = time.localtime()
                await self.command("clock_write", bytes(bcd(x) for x in (t.tm_year % 100, t.tm_mon, t.tm_mday,
                                                                         t.tm_hour, t.tm_min, t.tm_sec)))
                return True
            case "run":
                return len(await self.command("run", b"\xff\xff\x02"))
            case "stop":
                return len(await self.command("stop", b"\xff\xff"))
            case "forced_set_reset":
                return len(await self.command("forced_set_reset", b"\x00\x01\x00\x01\x30\x00\x00\x00"))
            case "program_read":
                return len(await self.command("program_read", b"\xff\xff\x00\x00\x00\x00\x00\x40"))
            case "file_name_read":
                return len(await self.command("file_name_read", b"\x00\x00\x00\x00\x00\x00\x01"))
            case "loopback_test":
                return len(await self.command("loopback_test", b"otgen"))
            case "controller_data_read" | "controller_status_read" | "clock_read":
                return len(await self.command(step.op))
        raise ValueError(f"Unsupported FINS operation '{step.op}'")


class FinsPlugin(ProtocolPlugin):
    name = "fins"
    display_name = "Omron FINS"
    description = "Omron PLC protocol (FINS over UDP 9600): memory, status, clock, run/stop."
    default_port = 9600
    transport = "udp"
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 9600, "title": "UDP port"},
        "node": {"type": "integer", "default": 1, "title": "FINS node number"},
        "model": {"type": "string", "default": "CJ2M-CPU31", "title": "CPU model"}}}
    operations = [
        OperationSpec("controller_data_read", OperationCategory.DISCOVERY, "Controller data read (05 01)"),
        OperationSpec("memory_read", OperationCategory.READ, "Memory area read, DM words (01 01)",
                      {"properties": {"address": {"type": "integer", "default": 0, "title": "DM address"},
                                      "count": {"type": "integer", "default": 10, "title": "Words"}}}),
        OperationSpec("memory_write", OperationCategory.WRITE, "Memory area write, DM word (01 02)",
                      {"properties": {"address": {"type": "integer", "default": 100, "title": "DM address"},
                                      "value": {"type": "integer", "title": "Value (empty = random)"}}}),
        OperationSpec("controller_status_read", OperationCategory.DIAGNOSTIC, "Controller status read (06 01)"),
        OperationSpec("clock_read", OperationCategory.DIAGNOSTIC, "Clock read (07 01)"),
        OperationSpec("loopback_test", OperationCategory.DIAGNOSTIC, "Loop-back test (08 01)"),
        OperationSpec("clock_write", OperationCategory.WRITE, "Clock write (07 02)"),
        OperationSpec("run", OperationCategory.CONTROL, "Switch the CPU to RUN (04 01)", dangerous=True),
        OperationSpec("stop", OperationCategory.CONTROL, "Stop the CPU (04 02)", dangerous=True),
        OperationSpec("forced_set_reset", OperationCategory.CONTROL, "Force a bit on or off (23 01)", dangerous=True),
        OperationSpec("program_read", OperationCategory.ENGINEERING, "Read the user program (03 06)"),
        OperationSpec("file_name_read", OperationCategory.FILE_TRANSFER, "Read file names on the memory card (22 01)"),
    ]
    presets = [
        PresetSpec("hmi_polling", "HMI polling (1 s)", "An HMI reads DM words every second.",
                   TrafficPattern(interval_ms=1000, operations=[OperationStep(op="memory_read")])),
        PresetSpec("engineering", "Engineering session", "Status, program upload and occasional writes.",
                   TrafficPattern(type="poisson", rate_per_min=6, order="random", operations=[
                       OperationStep(op="controller_status_read", weight=3), OperationStep(op="program_read"),
                       OperationStep(op="memory_write")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return FinsServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return FinsClient(ctx, flow)
