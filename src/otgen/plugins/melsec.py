"""Mitsubishi MELSEC communication protocol (MC protocol / SLMP, 3E binary frame, TCP 5007).

Request: subheader 0x5000, network, PC, I/O (LE 0x03FF), station, data length (LE), monitoring timer, command,
subcommand, data. Response: subheader 0xD000, the same routing fields, data length, end code, data.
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
from otgen.plugins.common import StreamClient, TcpServer, WordMemory, tag_words

DEVICE_D = 0xA8  # data register D
DEVICE_M = 0x90  # internal relay M
COMMANDS: dict[int, str] = {
    0x0401: "batch_read", 0x1401: "batch_write", 0x0101: "read_cpu_model", 0x0619: "loopback_test",
    0x1001: "remote_run", 0x1002: "remote_stop", 0x1003: "remote_pause", 0x1006: "remote_reset",
    0x1810: "read_directory", 0x1630: "unlock_password",
}
CODES = {name: code for code, name in COMMANDS.items()}
ROUTING = bytes([0x00, 0xFF, 0xFF, 0x03, 0x00])  # network 0, PC 0xFF, I/O 0x03FF, station 0


async def read_frame(reader: Any, response: bool) -> tuple[bytes, bytes]:
    """(routing+length header, body) of one 3E frame."""
    head = await reader.readexactly(9)
    if head[:2] != (b"\xd0\x00" if response else b"\x50\x00"):
        raise ProtocolError("Not a MELSEC 3E binary frame")
    length = struct.unpack("<H", head[7:9])[0]
    return head, await reader.readexactly(length)


class MelsecServer(TcpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 5007))
        self.model = str(params.get("model", "R04CPU"))
        self.d = WordMemory(ctx, tag_words(ctx, "melsec", "D"))
        self.m = [0] * 8192
        self.running = True

    async def serve(self, reader: Any, writer: Any, src: str) -> None:
        while True:
            head, body = await read_frame(reader, response=False)
            command, sub = struct.unpack("<HH", body[2:6])
            data = body[6:]
            name = COMMANDS.get(command)
            self.ctx.observe(name or f"command_{command:04x}", src)
            end, out = 0x0000, b""
            match name:
                case "batch_read":
                    start = int.from_bytes(data[0:3], "little")
                    device, count = data[3], struct.unpack("<H", data[4:6])[0]
                    if device == DEVICE_D and sub == 0x0000:
                        out = b"".join(struct.pack("<H", w) for w in self.d.read(start, min(count, 960)))
                    elif device == DEVICE_M and sub == 0x0001:
                        bits = (self.m[start:start + count] + [0] * count)[:count]
                        out = bytes((bits[i] << 4) | (bits[i + 1] if i + 1 < count else 0) for i in range(0, count, 2))
                    else:
                        end = 0xC059  # wrong command/subcommand
                case "batch_write":
                    start = int.from_bytes(data[0:3], "little")
                    device, count = data[3], struct.unpack("<H", data[4:6])[0]
                    if device == DEVICE_D and sub == 0x0000:
                        self.d.write(start, [struct.unpack("<H", data[6 + 2 * i:8 + 2 * i])[0] for i in range(count)])
                    else:
                        end = 0xC059
                case "read_cpu_model":
                    out = self.model.encode().ljust(16, b" ") + struct.pack("<H", 0x4800)
                case "loopback_test":
                    out = data
                case "remote_run":
                    self.running = True
                case "remote_stop" | "remote_pause":
                    self.running = False
                case "remote_reset" | "unlock_password":
                    pass
                case "read_directory":
                    out = struct.pack("<H", 1) + b"MAIN.PRG".ljust(8, b" ") + bytes(16)
                case _:
                    end = 0xC059
            resp = b"\xd0\x00" + head[2:7] + struct.pack("<HH", len(out) + 2, end) + out
            writer.write(resp)
            await writer.drain()


class MelsecClient(StreamClient):
    default_port = 5007

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self._rng = random.Random(flow.seed)

    async def command(self, name: str, sub: int = 0, data: bytes = b"") -> bytes:
        reader, _ = await self.ensure()
        body = struct.pack("<HHH", 0x0010, CODES[name], sub) + data  # monitoring timer 4 s
        await self.send(b"\x50\x00" + ROUTING + struct.pack("<H", len(body)) + body)
        _, resp = await read_frame(reader, response=True)
        end = struct.unpack("<H", resp[:2])[0]
        if end:
            raise ExceptionResponse(f"MELSEC end code {end:04x}")
        return resp[2:]

    async def run(self, step: OperationStep) -> Any:
        p = step.params
        match step.op:
            case "batch_read":
                count = int(p.get("count", 10))
                data = await self.command("batch_read", 0x0000, int(p.get("address", 0)).to_bytes(3, "little")
                                          + bytes([DEVICE_D]) + struct.pack("<H", count))
                return [struct.unpack("<H", data[i:i + 2])[0] for i in range(0, len(data) - 1, 2)]
            case "batch_write":
                value = int(p.get("value", self._rng.randint(0, 1000)))
                await self.command("batch_write", 0x0000, int(p.get("address", 100)).to_bytes(3, "little")
                                   + bytes([DEVICE_D]) + struct.pack("<HH", 1, value))
                return value
            case "read_cpu_model":
                return (await self.command("read_cpu_model"))[:16].decode(errors="replace").strip()
            case "loopback_test":
                return len(await self.command("loopback_test", 0, struct.pack("<H", 5) + b"OTGEN"))
            case "remote_run":
                return len(await self.command("remote_run", 0, b"\x01\x00\x00\x00"))
            case "remote_stop" | "remote_pause":
                return len(await self.command(step.op, 0, b"\x01\x00"))
            case "remote_reset":
                return len(await self.command("remote_reset", 0, b"\x01\x00"))
            case "read_directory":
                return len(await self.command("read_directory", 0x0040, bytes(10)))
        raise ValueError(f"Unsupported MELSEC operation '{step.op}'")


class MelsecPlugin(ProtocolPlugin):
    name = "melsec"
    display_name = "Mitsubishi MELSEC (MC/SLMP)"
    description = "Mitsubishi PLC protocol, 3E binary frame (TCP 5007): device memory, CPU model, remote run/stop."
    default_port = 5007
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 5007, "title": "TCP port"},
        "model": {"type": "string", "default": "R04CPU", "title": "CPU model"}}}
    operations = [
        OperationSpec("read_cpu_model", OperationCategory.DISCOVERY, "Read CPU model name (0101)"),
        OperationSpec("batch_read", OperationCategory.READ, "Batch read D registers, words (0401)",
                      {"properties": {"address": {"type": "integer", "default": 0, "title": "D address"},
                                      "count": {"type": "integer", "default": 10, "title": "Words"}}}),
        OperationSpec("batch_write", OperationCategory.WRITE, "Batch write a D register (1401)",
                      {"properties": {"address": {"type": "integer", "default": 100, "title": "D address"},
                                      "value": {"type": "integer", "title": "Value (empty = random)"}}}),
        OperationSpec("loopback_test", OperationCategory.DIAGNOSTIC, "Loopback test (0619)"),
        OperationSpec("remote_run", OperationCategory.CONTROL, "Remote RUN (1001)", dangerous=True),
        OperationSpec("remote_stop", OperationCategory.CONTROL, "Remote STOP (1002)", dangerous=True),
        OperationSpec("remote_pause", OperationCategory.CONTROL, "Remote PAUSE (1003)", dangerous=True),
        OperationSpec("remote_reset", OperationCategory.CONTROL, "Remote RESET (1006)", dangerous=True),
        OperationSpec("read_directory", OperationCategory.FILE_TRANSFER, "Read directory/file information (1810)"),
    ]
    presets = [
        PresetSpec("hmi_polling", "HMI polling (1 s)", "An HMI reads D registers every second.",
                   TrafficPattern(interval_ms=1000, operations=[OperationStep(op="batch_read")])),
        PresetSpec("setpoints", "Set-point changes", "Occasional writes of a D register.",
                   TrafficPattern(type="poisson", rate_per_min=4, operations=[OperationStep(op="batch_write")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return MelsecServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return MelsecClient(ctx, flow)
