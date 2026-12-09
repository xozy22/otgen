"""MQTT 3.1.1 broker and client (incl. Sparkplug B style topic namespace)."""

from __future__ import annotations

import asyncio
import json
import random
import struct
import time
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


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n % 128
        n //= 128
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _str(s: str) -> bytes:
    raw = s.encode()
    return struct.pack(">H", len(raw)) + raw


def packet(ptype: int, flags: int, body: bytes) -> bytes:
    return bytes([(ptype << 4) | flags]) + _varint(len(body)) + body


async def read_packet(reader: asyncio.StreamReader) -> tuple[int, int, bytes]:
    first = (await reader.readexactly(1))[0]
    mult, length = 1, 0
    for _ in range(4):
        b = (await reader.readexactly(1))[0]
        length += (b & 0x7F) * mult
        mult *= 128
        if not b & 0x80:
            break
    else:
        raise ProtocolError("Malformed remaining length")
    return first >> 4, first & 0x0F, await reader.readexactly(length)


def topic_matches(filt: str, topic: str) -> bool:
    fp, tp = filt.split("/"), topic.split("/")
    for i, part in enumerate(fp):
        if part == "#":
            return True
        if i >= len(tp) or (part != "+" and part != tp[i]):
            return False
    return len(fp) == len(tp)


class MqttBroker(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 1883))
        self._server: asyncio.base_events.Server | None = None
        self._subs: dict[asyncio.StreamWriter, set[str]] = {}

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        try:
            ptype, _flags, body = await asyncio.wait_for(read_packet(reader), 10)
            if ptype != 1:
                self.ctx.observe("malformed", src)
                return
            self.ctx.observe("connect", src)
            writer.write(packet(2, 0, b"\x00\x00"))
            await writer.drain()
            self._subs[writer] = set()
            while True:
                ptype, flags, body = await read_packet(reader)
                if ptype == 3:
                    qos = (flags >> 1) & 0x03
                    tlen = struct.unpack(">H", body[:2])[0]
                    topic = body[2:2 + tlen].decode(errors="replace")
                    pos = 2 + tlen
                    pid = None
                    if qos:
                        pid = body[pos:pos + 2]
                        pos += 2
                    self.ctx.observe("publish", src)
                    if qos == 1 and pid:
                        writer.write(packet(4, 0, pid))
                    out = packet(3, 0, _str(topic) + body[pos:])
                    for other, filters in list(self._subs.items()):
                        if any(topic_matches(f, topic) for f in filters) and not other.is_closing():
                            other.write(out)
                elif ptype == 8:
                    self.ctx.observe("subscribe", src)
                    pid, pos, codes = body[:2], 2, bytearray()
                    while pos < len(body):
                        flen = struct.unpack(">H", body[pos:pos + 2])[0]
                        self._subs[writer].add(body[pos + 2:pos + 2 + flen].decode(errors="replace"))
                        pos += 2 + flen + 1
                        codes.append(0)
                    writer.write(packet(9, 0, pid + bytes(codes)))
                elif ptype == 12:
                    self.ctx.observe("ping", src)
                    writer.write(packet(13, 0, b""))
                elif ptype == 14:
                    break
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ProtocolError, TimeoutError, struct.error):
            pass
        finally:
            self._subs.pop(writer, None)
            await close_writer(writer)


class MqttClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 1883))
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._rng = random.Random(flow.seed)
        self._pid = self._rng.randint(1, 60000)
        self._acks: dict[int, asyncio.Future[bytes]] = {}
        self._received = 0
        self._reader_task: asyncio.Task[None] | None = None
        self._subscribed = False

    @property
    def connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def connect(self) -> None:
        self._reader, self._writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        client_id = f"otgen-{self.ctx.name}-{self._rng.randint(0, 9999)}"
        body = _str("MQTT") + bytes([4, 0x02]) + struct.pack(">H", 60) + _str(client_id)
        self._writer.write(packet(1, 0, body))
        await self._writer.drain()
        ptype, _, ack = await asyncio.wait_for(read_packet(self._reader), self.timeout)
        if ptype != 2 or ack[1] != 0:
            raise ExceptionResponse(f"CONNACK refused (code {ack[1] if len(ack) > 1 else '?'})")
        self._subscribed = False
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _read_loop(self) -> None:
        assert self._reader
        try:
            while True:
                ptype, _flags, body = await read_packet(self._reader)
                if ptype == 3:
                    self._received += 1
                elif ptype in (4, 9) and len(body) >= 2:
                    fut = self._acks.pop(struct.unpack(">H", body[:2])[0], None)
                    if fut and not fut.done():
                        fut.set_result(body)
                elif ptype == 13:
                    fut = self._acks.pop(-1, None)
                    if fut and not fut.done():
                        fut.set_result(b"")
        except (asyncio.IncompleteReadError, ConnectionError, ProtocolError):
            for fut in self._acks.values():
                if not fut.done():
                    fut.set_exception(ConnectionResetError("Broker closed the connection"))

    async def close(self) -> None:
        if self._reader_task:
            self._reader_task.cancel()
        if self._writer and not self._writer.is_closing():
            try:
                self._writer.write(packet(14, 0, b""))
            except Exception:  # noqa: S110
                pass
        await close_writer(self._writer)
        self._reader = self._writer = None

    async def _wait_ack(self, key: int, data: bytes) -> bytes:
        assert self._writer
        fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self._acks[key] = fut
        self._writer.write(data)
        await self._writer.drain()
        return await asyncio.wait_for(fut, self.timeout)

    def _payload(self, step: OperationStep) -> tuple[str, bytes]:
        base = str(step.params.get("topic", f"plant/{self.ctx.name}/data"))
        values = {name: self.ctx.tags.get(name) for name in list(self.ctx.tags.specs)[:10]} or \
            {"value": round(self._rng.uniform(0, 100), 2)}
        if step.op == "sparkplug_data":
            topic = f"spBv1.0/{step.params.get('group', 'otgen')}/DDATA/{self.ctx.name}/device1"
            body = {"timestamp": int(time.time() * 1000),
                    "metrics": [{"name": k, "value": v} for k, v in values.items()], "seq": self._pid % 256}
            return topic, json.dumps(body, default=str).encode()
        return base, json.dumps({"ts": time.time(), **values}, default=str).encode()

    async def _run(self, step: OperationStep) -> Any:
        if not self.connected:
            await self.connect()
        assert self._writer
        match step.op:
            case "publish" | "sparkplug_data":
                topic, payload = self._payload(step)
                self._writer.write(packet(3, 0, _str(topic) + payload))
                await self._writer.drain()
                return len(payload)
            case "publish_qos1":
                topic, payload = self._payload(step)
                self._pid = self._pid % 65535 + 1
                await self._wait_ack(self._pid, packet(3, 0x02, _str(topic) + struct.pack(">H", self._pid) + payload))
                return len(payload)
            case "subscribe":
                if not self._subscribed:
                    self._pid = self._pid % 65535 + 1
                    filt = str(step.params.get("topic", "#"))
                    await self._wait_ack(self._pid, packet(8, 0x02, struct.pack(">H", self._pid) + _str(filt) + b"\x00"))
                    self._subscribed = True
                count, self._received = self._received, 0
                return count
            case "ping":
                await self._wait_ack(-1, packet(12, 0, b""))
                return True
        raise ValueError(f"Unsupported MQTT operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        result = await timed(lambda: self._run(step), self.timeout)
        if not result.ok and result.error and result.error.value != "exception_response":
            await self.close()
        return result


class MqttPlugin(ProtocolPlugin):
    name = "mqtt"
    display_name = "MQTT"
    description = "MQTT 3.1.1 (TCP 1883) incl. Sparkplug B topic namespace (JSON payload)."
    default_port = 1883
    server_params_schema = {"type": "object", "properties": {"port": {"type": "integer", "default": 1883, "title": "TCP port"}}}
    operations = [
        OperationSpec("publish", OperationCategory.WRITE, "Publish (QoS 0)",
                      {"properties": {"topic": {"type": "string", "title": "Topic", "default": "plant/<device>/data"}}}),
        OperationSpec("publish_qos1", OperationCategory.WRITE, "Publish (QoS 1, acknowledged)"),
        OperationSpec("sparkplug_data", OperationCategory.WRITE, "Sparkplug-style DDATA message"),
        OperationSpec("subscribe", OperationCategory.SUBSCRIBE, "Keep a subscription and count messages",
                      {"properties": {"topic": {"type": "string", "default": "#", "title": "Topic filter"}}}),
        OperationSpec("ping", OperationCategory.DIAGNOSTIC, "PINGREQ keep-alive"),
    ]
    presets = [
        PresetSpec("telemetry", "Telemetry (1 s)", "Edge device publishing values every second.",
                   TrafficPattern(interval_ms=1000, operations=[OperationStep(op="publish")])),
        PresetSpec("sparkplug", "Sparkplug node (2 s)", "Sparkplug-style data every 2 s.",
                   TrafficPattern(interval_ms=2000, operations=[OperationStep(op="sparkplug_data")])),
        PresetSpec("consumer", "Consumer (subscribe)", "Subscribes to all topics.",
                   TrafficPattern(interval_ms=5000, operations=[OperationStep(op="subscribe"), OperationStep(op="ping")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return MqttBroker(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return MqttClient(ctx, flow)
