"""Tridium Niagara Fox (TCP 1911): a Niagara station / JACE (server) and a Workbench or supervisor (client).

Fox messages are text: a command line ``fox a <seq> -1 <channel> <command>``, a body in braces with
``key=type:value`` lines, and the terminator ``};;``. The station answers with ``fox r <seq> ...``. Every session
starts with ``fox hello``, which both sides use to announce themselves.
"""

from __future__ import annotations

import asyncio
import random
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

TERMINATOR = b"};;\n"
MESSAGES: dict[tuple[str, str], str] = {
    ("fox", "hello"): "hello", ("fox", "keepAlive"): "keep_alive", ("station", "query"): "read_points",
    ("station", "set"): "write_point", ("station", "invoke"): "invoke_action",
}


def message(kind: str, seq: int, channel: str, command: str, fields: dict[str, str]) -> bytes:
    body = "".join(f"{k}={v}\n" for k, v in fields.items())
    return f"fox {kind} {seq} -1 {channel} {command}\n{{\n{body}".encode() + TERMINATOR


async def read_message(reader: asyncio.StreamReader) -> tuple[list[str], dict[str, str]]:
    raw = await reader.readuntil(TERMINATOR)
    if len(raw) > 65536:
        raise ProtocolError("Fox message too long")
    lines = raw.decode(errors="replace").splitlines()
    head = lines[0].split()
    if len(head) < 6 or head[0] != "fox":
        raise ProtocolError("Not a Fox message")
    fields = {}
    for line in lines[2:-1]:
        key, sep, value = line.partition("=")
        if sep:
            fields[key] = value
    return head, fields


class FoxServer(TcpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 1911))
        self.station = str(params.get("station_name", ctx.name))
        self.version = str(params.get("version", "4.10.1.36"))
        self.points: dict[str, str] = {}

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, src: str) -> None:
        while True:
            head, fields = await read_message(reader)
            seq, channel, command = head[2], head[4], head[5]
            name = MESSAGES.get((channel, command))
            self.ctx.observe(name or f"{channel}_{command}", src)
            out: dict[str, str] = {}
            match name:
                case "hello":
                    out = {"fox.version": "s:1.0", "id": "i:1", "hostName": f"s:{self.station}",
                           "hostAddress": f"s:{self.ctx.ip}", "app.name": "s:Station",
                           "app.version": f"s:{self.version}", "vm.name": "s:Java HotSpot(TM) Embedded",
                           "os.name": "s:QNX", "station.name": f"s:{self.station}", "brandId": "s:Tridium"}
                case "read_points":
                    out = {"count": "i:3", "p0": "s:Temperature=f:21.4", "p1": "s:Humidity=f:44.0",
                           "p2": f"s:Setpoint=f:{self.points.get('Setpoint', '21.0')}"}
                case "write_point":
                    point = fields.get("ord", "s:Setpoint").rsplit("/", 1)[-1]
                    self.points[point] = fields.get("value", "f:0").partition(":")[2]
                    out = {"ok": "b:true"}
                case "invoke_action" | "keep_alive":
                    out = {"ok": "b:true"}
                case _:
                    out = {"error": "s:unknown command"}
            writer.write(message("r", int(seq) if seq.isdigit() else 0, channel, command, out))
            await writer.drain()


class FoxClient(StreamClient):
    default_port = 1911

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self._rng = random.Random(flow.seed)
        self._seq = 0

    async def exchange(self, channel: str, command: str, fields: dict[str, str]) -> dict[str, str]:
        reader, _ = await self.ensure()
        self._seq += 1
        await self.send(message("a", self._seq, channel, command, fields))
        head, out = await read_message(reader)
        if head[1] != "r" or head[2] != str(self._seq):
            raise ProtocolError("Unexpected Fox answer")
        if "error" in out:
            raise ExceptionResponse(f"Fox error: {out['error']}")
        return out

    async def run(self, step: OperationStep) -> Any:
        p = step.params
        match step.op:
            case "hello":
                out = await self.exchange("fox", "hello", {
                    "fox.version": "s:1.0", "id": "i:1", "hostName": "s:workbench",
                    "hostAddress": f"s:{self.ctx.ip}", "app.name": "s:Workbench", "app.version": "s:4.10.1.36",
                    "lang": "s:en", "brandId": "s:Tridium"})
                return out.get("station.name", "").partition(":")[2]
            case "keep_alive":
                await self.exchange("fox", "keepAlive", {})
                return True
            case "read_points":
                out = await self.exchange("station", "query", {"ord": f"s:station:|slot:/{p.get('folder', 'Points')}"})
                return int(out.get("count", "i:0").partition(":")[2] or 0)
            case "write_point":
                value = float(p.get("value", round(self._rng.uniform(19, 24), 1)))
                await self.exchange("station", "set", {"ord": f"s:station:|slot:/Points/{p.get('point', 'Setpoint')}",
                                                       "value": f"f:{value}"})
                return value
            case "invoke_action":
                await self.exchange("station", "invoke", {
                    "ord": f"s:station:|slot:/Points/{p.get('point', 'AHU1')}", "action": "s:override"})
                return True
        raise ValueError(f"Unsupported Fox operation '{step.op}'")


class FoxPlugin(ProtocolPlugin):
    name = "fox"
    display_name = "Niagara Fox"
    description = "Tridium Niagara building automation (Fox, TCP 1911): station hello, point read/write, actions."
    default_port = 1911
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 1911, "title": "TCP port"},
        "station_name": {"type": "string", "title": "Station name"}}}
    operations = [
        OperationSpec("hello", OperationCategory.DISCOVERY, "fox hello - station identification"),
        OperationSpec("read_points", OperationCategory.READ, "Query point values of a folder",
                      {"properties": {"folder": {"type": "string", "default": "Points", "title": "Folder"}}}),
        OperationSpec("write_point", OperationCategory.WRITE, "Set a point value",
                      {"properties": {"point": {"type": "string", "default": "Setpoint", "title": "Point"},
                                      "value": {"type": "number", "title": "Value (empty = random)"}}}),
        OperationSpec("invoke_action", OperationCategory.CONTROL, "Invoke an action (e.g. override an AHU)"),
        OperationSpec("keep_alive", OperationCategory.DIAGNOSTIC, "Fox keep-alive"),
    ]
    presets = [
        PresetSpec("supervisor", "Supervisor polling (10 s)", "A Niagara supervisor reads station points.",
                   TrafficPattern(interval_ms=10000, operations=[OperationStep(op="read_points"),
                                                                 OperationStep(op="keep_alive")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return FoxServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return FoxClient(ctx, flow)
