"""IEC 61850-8-1 GOOSE over raw Ethernet (ethertype 0x88B8).

GOOSE is one-way multicast: the client role publishes, the server role is a subscribing IED that reports
every received message. Verdicts for one-way protocols compare published vs. received messages.
Layer 2 only (crosses switches and transparent/virtual-wire firewalls, not routed interfaces).
"""

from __future__ import annotations

import asyncio
import random
import struct
import time
from typing import Any, ClassVar

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TrafficPattern
from otgen.core.plugin import ClientSession, EndpointContext, OperationSpec, PresetSpec, ProtocolPlugin, ServerRole
from otgen.plugins.common import timed
from otgen.plugins.l2 import RawL2, mac_bytes, mac_str

ETHERTYPE = 0x88B8


def _tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    return bytes([tag, 0x82]) + struct.pack(">H", len(value)) + value


def _uint(tag: int, n: int) -> bytes:
    return _tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big"))


def utc_time(t: float) -> bytes:
    secs = int(t)
    frac = int((t - secs) * 2**24)
    return struct.pack(">I", secs) + frac.to_bytes(3, "big") + b"\x0a"  # 10 bits accuracy flag


def build_pdu(gocb: str, dataset: str, goid: str, st: int, sq: int, ttl_ms: int, values: list[Any], conf_rev: int = 1) -> bytes:
    data = b""
    for v in values:
        if isinstance(v, bool):
            data += _tlv(0x83, b"\x01" if v else b"\x00")
        else:
            data += _tlv(0x87, b"\x08" + struct.pack(">f", float(v)))  # floating-point (single)
    body = (_tlv(0x80, gocb.encode()) + _uint(0x81, ttl_ms) + _tlv(0x82, dataset.encode()) + _tlv(0x83, goid.encode())
            + _tlv(0x84, utc_time(time.time())) + _uint(0x85, st) + _uint(0x86, sq) + _tlv(0x87, b"\x00")
            + _uint(0x88, conf_rev) + _tlv(0x89, b"\x00") + _uint(0x8A, len(values)) + _tlv(0xAB, data))
    return _tlv(0x61, body)


def parse_pdu(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 10:
        return None
    appid, _length = struct.unpack(">HH", payload[:4])
    pdu = payload[8:]
    if not pdu or pdu[0] != 0x61:
        return None
    pos = 2 if pdu[1] < 0x80 else 2 + (pdu[1] & 0x7F)
    fields: dict[str, Any] = {"appid": appid}
    while pos < len(pdu):
        tag, ln = pdu[pos], pdu[pos + 1]
        pos += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(pdu[pos:pos + n], "big")
            pos += n
        value = pdu[pos:pos + ln]
        pos += ln
        if tag == 0x80:
            fields["gocb"] = value.decode(errors="replace")
        elif tag == 0x85:
            fields["st"] = int.from_bytes(value, "big")
        elif tag == 0x86:
            fields["sq"] = int.from_bytes(value, "big")
    return fields


class GooseSubscriber(ServerRole):
    """An IED that subscribes to GOOSE and records every message (gaps in sqNum are logged)."""

    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.appid = params.get("appid")
        self.raw: RawL2 | None = None
        self._task: asyncio.Task[None] | None = None
        self._last: dict[str, tuple[int, int]] = {}

    async def start(self) -> None:
        self.raw = RawL2(self.ctx.interface, ETHERTYPE)
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
        if self.raw:
            self.raw.close()

    async def _loop(self) -> None:
        assert self.raw
        while True:
            _dst, src, payload = await self.raw.recv()
            fields = parse_pdu(payload)
            if fields is None:
                self.ctx.observe("malformed", mac_str(src))
                continue
            if self.appid is not None and fields["appid"] != int(self.appid):
                continue
            key = fields.get("gocb", "?")
            st, sq = fields.get("st", 0), fields.get("sq", 0)
            prev = self._last.get(key)
            if prev and st == prev[0] and sq > prev[1] + 1:
                self.ctx.log("warning", "goose.sequence_gap", f"GOOSE {key}: {sq - prev[1] - 1} message(s) lost")
            self._last[key] = (st, sq)
            # op names match the publisher's operations so the verdict engine can pair them per category
            self.ctx.observe("heartbeat" if prev is None or st == prev[0] else "state_change", mac_str(src))


class GoosePublisher(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        p = {**flow.target_params}
        self.appid = int(p.get("appid", 0x0001))
        self.dst = mac_bytes(str(p.get("multicast", "01:0c:cd:01:00:01")))
        self.gocb = f"{ctx.name}LD0/LLN0$GO$gcb01"
        self.goid = f"{ctx.name}_GOOSE1"
        self.st, self.sq = 1, 0
        self.state = False
        self.raw: RawL2 | None = None
        self._rng = random.Random(flow.seed)

    async def connect(self) -> None:
        self.raw = RawL2(self.ctx.interface, ETHERTYPE)

    async def close(self) -> None:
        if self.raw:
            self.raw.close()
            self.raw = None

    async def _send(self) -> None:
        assert self.raw
        values: list[Any] = [self.state, round(self._rng.uniform(49.9, 50.1), 3)]
        pdu = build_pdu(self.gocb, f"{self.ctx.name}LD0/LLN0$DataSet1", self.goid, self.st, self.sq, 2000, values)
        header = struct.pack(">HHHH", self.appid, len(pdu) + 8, 0, 0)
        await self.raw.send(self.dst, header + pdu)
        self.sq += 1

    async def _run(self, step: OperationStep) -> Any:
        if self.raw is None:
            await self.connect()
        if step.op == "state_change":
            self.state = not self.state
            self.st += 1
            self.sq = 0
            for delay in (0, 0.002, 0.004, 0.008, 0.016):  # fast retransmission burst after an event
                await asyncio.sleep(delay)
                await self._send()
            return self.st
        await self._send()
        return self.sq

    async def execute(self, step: OperationStep) -> OperationResult:
        return await timed(lambda: self._run(step), self.timeout)


class GoosePlugin(ProtocolPlugin):
    name = "goose"
    display_name = "IEC 61850 GOOSE"
    description = "Substation event messaging (layer 2 multicast, ethertype 0x88B8). Needs the Linux node."
    transport = "l2"
    requires_raw = True
    one_way: ClassVar[bool] = True
    observed_as: ClassVar[dict[str, str]] = {"publish": "heartbeat"}  # agents before 2026-12-07 sent "publish"
    server_params_schema = {"type": "object", "properties": {
        "appid": {"type": "integer", "default": 1, "title": "APPID"},
        "multicast": {"type": "string", "default": "01:0c:cd:01:00:01", "title": "Multicast address"}}}
    operations = [
        OperationSpec("heartbeat", OperationCategory.CYCLIC_IO, "GOOSE heartbeat (no state change)"),
        OperationSpec("state_change", OperationCategory.CONTROL, "State change with fast retransmission burst"),
    ]
    presets = [
        PresetSpec("protection_ied", "Protection IED (1 s heartbeat)", "Heartbeat every second, occasional trips.",
                   TrafficPattern(interval_ms=1000, order="random", operations=[
                       OperationStep(op="heartbeat", weight=20), OperationStep(op="state_change", weight=1)])),
        PresetSpec("fast_heartbeat", "Fast heartbeat (100 ms)", "Tight heartbeat for timing tests.",
                   TrafficPattern(interval_ms=100, operations=[OperationStep(op="heartbeat")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return GooseSubscriber(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return GoosePublisher(ctx, flow)
