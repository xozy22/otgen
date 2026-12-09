"""PROFINET DCP (Discovery and Configuration Protocol) over raw Ethernet, ethertype 0x8892.

Device role answers Identify (multicast) and Get/Set (unicast). Controller role sends Identify All,
Identify by name and Set NameOfStation (an engineering operation). Layer 2 only: it crosses switches and
transparent/virtual-wire firewalls, but not routed firewall interfaces or L3 tunnels.
"""

from __future__ import annotations

import asyncio
import random
import socket
import struct
import time
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TrafficPattern
from otgen.core.plugin import ClientSession, EndpointContext, OperationSpec, PresetSpec, ProtocolPlugin, ServerRole
from otgen.plugins.common import timed
from otgen.plugins.l2 import RawL2, mac_bytes, mac_str

ETHERTYPE = 0x8892
DCP_MULTICAST = mac_bytes("01:0e:cf:00:00:00")
FID_IDENT_REQ, FID_IDENT_RESP, FID_GETSET = 0xFEFE, 0xFEFF, 0xFEFD
SRV_GET, SRV_SET, SRV_IDENTIFY = 0x03, 0x04, 0x05


def block(option: int, sub: int, data: bytes) -> bytes:
    raw = struct.pack(">BBH", option, sub, len(data)) + data
    return raw + (b"\x00" if len(data) % 2 else b"")


def parse_blocks(data: bytes) -> list[tuple[int, int, bytes]]:
    out, pos = [], 0
    while pos + 4 <= len(data):
        opt, sub, ln = struct.unpack(">BBH", data[pos:pos + 4])
        out.append((opt, sub, data[pos + 4:pos + 4 + ln]))
        pos += 4 + ln + (ln % 2)
    return out


def dcp(frame_id: int, service: int, stype: int, xid: int, blocks: bytes, delay: int = 0) -> bytes:
    return struct.pack(">HBBIHH", frame_id, service, stype, xid, delay, len(blocks)) + blocks


def parse_dcp(body: bytes) -> tuple[int, int, int, int, list[tuple[int, int, bytes]]] | None:
    if len(body) < 12:
        return None
    frame_id, service, stype, xid, _delay, ln = struct.unpack(">HBBIHH", body[:12])
    return frame_id, service, stype, xid, parse_blocks(body[12:12 + ln])


class DcpDevice(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.station = str(params.get("station_name", ctx.name.lower()))
        self.vendor_id = int(params.get("vendor_id", 0x002A))  # Siemens
        self.device_id = int(params.get("device_id", 0x0313))
        self.type_of_station = str(params.get("type_of_station", "ET 200SP"))
        self.raw: RawL2 | None = None
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        self.raw = RawL2(self.ctx.interface, ETHERTYPE)
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
        if self.raw:
            self.raw.close()

    def _identity(self) -> bytes:
        ip = socket.inet_aton(self.ctx.ip)
        return (block(0x02, 0x02, b"\x00\x00" + self.station.encode())
                + block(0x02, 0x01, b"\x00\x00" + self.type_of_station.encode())
                + block(0x02, 0x03, b"\x00\x00" + struct.pack(">HH", self.vendor_id, self.device_id))
                + block(0x02, 0x04, b"\x00\x00\x00\x00")  # role: IO device
                + block(0x01, 0x02, b"\x00\x01" + ip + socket.inet_aton("255.255.255.0") + bytes(4)))

    async def _loop(self) -> None:
        assert self.raw
        while True:
            _dst, src, body = await self.raw.recv()
            parsed = parse_dcp(body)
            if parsed is None:
                continue
            frame_id, service, stype, xid, blocks = parsed
            if stype != 0x00:
                continue  # only requests
            src_mac = mac_str(src)
            if frame_id == FID_IDENT_REQ and service == SRV_IDENTIFY:
                wanted = next((b for b in blocks if b[0] == 0x02 and b[1] == 0x02), None)
                if wanted is not None and wanted[2].decode(errors="replace") != self.station:
                    continue
                self.ctx.observe("identify", src_mac)
                await asyncio.sleep(random.uniform(0, 0.05))  # response delay spreads answers
                await self.raw.send(src, dcp(FID_IDENT_RESP, SRV_IDENTIFY, 0x01, xid, self._identity()))
            elif frame_id == FID_GETSET and service == SRV_GET:
                self.ctx.observe("get", src_mac)
                await self.raw.send(src, dcp(FID_GETSET, SRV_GET, 0x01, xid, self._identity()))
            elif frame_id == FID_GETSET and service == SRV_SET:
                self.ctx.observe("set_name", src_mac)
                for opt, sub, data in blocks:
                    if opt == 0x02 and sub == 0x02 and len(data) > 2:
                        self.station = data[2:].decode(errors="replace")
                        self.ctx.log("warning", "profinet.name_changed",
                                     f"NameOfStation of '{self.ctx.name}' set to '{self.station}' by {src_mac}")
                result = block(0x05, 0x04, bytes([0x02, 0x02, 0x00]))  # control/response: OK
                await self.raw.send(src, dcp(FID_GETSET, SRV_SET, 0x01, xid, result))


class DcpController(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.raw: RawL2 | None = None
        self._xid = random.Random(flow.seed).randint(1, 2**31)
        self.target_mac: bytes | None = None

    async def connect(self) -> None:
        self.raw = RawL2(self.ctx.interface, ETHERTYPE)

    async def close(self) -> None:
        if self.raw:
            self.raw.close()
            self.raw = None

    async def _collect(self, xid: int, window: float, want_target: bool) -> list[tuple[bytes, list[Any]]]:
        assert self.raw
        found: list[tuple[bytes, list[Any]]] = []
        deadline = time.monotonic() + window
        while time.monotonic() < deadline:
            try:
                _dst, src, body = await asyncio.wait_for(self.raw.recv(), max(0.01, deadline - time.monotonic()))
            except TimeoutError:
                break
            parsed = parse_dcp(body)
            if not parsed or parsed[3] != xid or parsed[2] != 0x01:
                continue
            found.append((src, parsed[4]))
            ip = next((socket.inet_ntoa(d[2:6]) for o, s, d in parsed[4] if o == 0x01 and s == 0x02 and len(d) >= 6), None)
            if ip == self.flow.target_ip:
                self.target_mac = src
                if want_target:
                    break
        return found

    async def _identify(self, name: str | None) -> int:
        if self.raw is None:
            await self.connect()
        assert self.raw
        self._xid += 1
        filt = block(0x02, 0x02, name.encode()) if name else block(0xFF, 0xFF, b"")
        await self.raw.send(DCP_MULTICAST, dcp(FID_IDENT_REQ, SRV_IDENTIFY, 0x00, self._xid, filt, delay=1))
        found = await self._collect(self._xid, min(self.timeout, 1.5), want_target=False)
        if self.target_mac is None:
            raise TimeoutError("The target device did not answer the DCP Identify")
        return len(found)

    async def _run(self, step: OperationStep) -> Any:
        match step.op:
            case "identify_all":
                return await self._identify(None)
            case "identify_name":
                return await self._identify(str(step.params.get("station_name") or self.flow.target_params.get("station_name", "")))
            case "set_name":
                if self.target_mac is None:
                    await self._identify(None)
                assert self.raw and self.target_mac
                self._xid += 1
                name = str(step.params.get("station_name", "renamed-by-otgen"))
                await self.raw.send(self.target_mac, dcp(FID_GETSET, SRV_SET, 0x00, self._xid,
                                                         block(0x02, 0x02, b"\x00\x01" + name.encode())))
                found = await self._collect(self._xid, self.timeout, want_target=True)
                if not found:
                    raise TimeoutError("No DCP Set response")
                return name
        raise ValueError(f"Unsupported PROFINET DCP operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        return await timed(lambda: self._run(step), self.timeout + 2)


class ProfinetDcpPlugin(ProtocolPlugin):
    name = "profinet_dcp"
    display_name = "PROFINET DCP"
    description = "PROFINET discovery and configuration (layer 2, ethertype 0x8892). Needs the Linux node."
    transport = "l2"
    observed_as = {"identify": "identify_all", "get": "identify_name"}
    requires_raw = True
    server_params_schema = {"type": "object", "properties": {
        "station_name": {"type": "string", "title": "Name of station"},
        "type_of_station": {"type": "string", "default": "ET 200SP", "title": "Type of station"},
        "vendor_id": {"type": "integer", "default": 42, "title": "Vendor ID (42 = Siemens)"},
        "device_id": {"type": "integer", "default": 787, "title": "Device ID"}}}
    operations = [
        OperationSpec("identify_all", OperationCategory.DISCOVERY, "DCP Identify All (multicast)"),
        OperationSpec("identify_name", OperationCategory.DISCOVERY, "DCP Identify by name of station",
                      {"properties": {"station_name": {"type": "string", "title": "Name of station"}}}),
        OperationSpec("set_name", OperationCategory.ENGINEERING, "DCP Set NameOfStation (renames the device)",
                      {"properties": {"station_name": {"type": "string", "default": "renamed-by-otgen"}}},
                      dangerous=True),
    ]
    presets = [
        PresetSpec("controller_scan", "IO controller start-up scan (30 s)", "Identify All like a PLC searching its devices.",
                   TrafficPattern(interval_ms=30000, timeout_ms=2000, operations=[OperationStep(op="identify_all")])),
        PresetSpec("engineering_scan", "Engineering tool scan", "Accessible devices scan (Identify All every 10 s).",
                   TrafficPattern(interval_ms=10000, timeout_ms=2000, operations=[OperationStep(op="identify_all")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return DcpDevice(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return DcpController(ctx, flow)
