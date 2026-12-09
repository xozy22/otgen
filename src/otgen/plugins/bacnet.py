"""BACnet/IP device and client (Who-Is/I-Am, ReadProperty, WriteProperty, ReinitializeDevice)."""

from __future__ import annotations

import asyncio
import ipaddress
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
)
from otgen.plugins.common import timed

OBJ_TYPES = {"ai": 0, "ao": 1, "av": 2, "bi": 3, "bo": 4, "bv": 5, "device": 8}
PRESENT_VALUE, OBJECT_NAME = 85, 77


def objid(obj_type: int, instance: int) -> bytes:
    return struct.pack(">I", (obj_type << 22) | (instance & 0x3FFFFF))


def bvlc(npdu_apdu: bytes, broadcast: bool = False) -> bytes:
    return struct.pack(">BBH", 0x81, 0x0B if broadcast else 0x0A, len(npdu_apdu) + 4) + npdu_apdu


def npdu(apdu: bytes, expect_reply: bool) -> bytes:
    return bytes([0x01, 0x04 if expect_reply else 0x00]) + apdu


def encode_value(value: Any, binary: bool) -> bytes:
    if binary:
        return bytes([0x91, 1 if value else 0])  # enumerated (active/inactive)
    return b"\x44" + struct.pack(">f", float(value))  # REAL


def decode_value(data: bytes) -> Any:
    tag = data[0]
    if tag == 0x44:
        return struct.unpack(">f", data[1:5])[0]
    if tag == 0x91:
        return data[1]
    if tag & 0xF0 == 0x70:  # character string
        return data[3:2 + (tag & 0x07)].decode(errors="replace")
    return data[1:]


def bind_host(ip: str | None) -> str:
    if ip and ipaddress.ip_address(ip).is_loopback:
        return ip
    return "0.0.0.0"  # receive broadcasts inside the endpoint's own namespace


class BacnetServer(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 47808))
        self.instance = int(params.get("device_instance", 1001))
        self.vendor_id = int(params.get("vendor_id", 15))
        self._transport: asyncio.DatagramTransport | None = None
        self.objects: dict[tuple[int, int], Any] = {}
        for addr, tag in ctx.tags.by_address("bacnet").items():
            kind, _, inst = addr.partition(":")
            if kind in OBJ_TYPES and inst.isdigit():
                self.objects[(OBJ_TYPES[kind], int(inst))] = tag

    async def start(self) -> None:
        server = self

        class Proto(asyncio.DatagramProtocol):
            def connection_made(self, transport: Any) -> None:
                self.transport = transport

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                reply = server._handle(data, addr[0])
                if reply:
                    self.transport.sendto(reply, addr)

        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(bind_host(self.ctx.bind_ip), self.port),
                                                                 allow_broadcast=True)

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()

    def _iam(self) -> bytes:
        apdu = bytes([0x10, 0x00, 0xC4]) + objid(8, self.instance) + b"\x22\x05\xc4\x91\x03\x21" + bytes([self.vendor_id])
        return bvlc(npdu(apdu, False))

    def _handle(self, data: bytes, src: str) -> bytes | None:
        try:
            if data[0] != 0x81 or len(data) < 8:
                raise ProtocolError("not BVLC")
            apdu = data[6:] if data[5] & 0x20 == 0 else data[6 + 4:]  # skip simple DNET header if present
            pdu_type = apdu[0] >> 4
            if pdu_type == 1 and apdu[1] == 0x08:
                self.ctx.observe("who_is", src)
                return self._iam()
            if pdu_type != 0:
                return None
            invoke, service = apdu[2], apdu[3]
            body = apdu[4:]
            if service == 0x0C:
                # ReadProperty of the device object's name is how clients identify a device
                is_name = (len(body) >= 7 and body[5] == 0x19 and body[6] == OBJECT_NAME
                           and int.from_bytes(body[1:5], "big") >> 22 == 8)
                self.ctx.observe("read_device_name" if is_name else "read_property", src)
                return self._read(invoke, body)
            if service == 0x0F:
                self.ctx.observe("write_property", src)
                return self._write(invoke, body)
            if service == 0x14:
                self.ctx.observe("reinitialize_device", src)
                self.ctx.log("warning", "bacnet.reinitialize", f"ReinitializeDevice received by '{self.ctx.name}'")
                return bvlc(npdu(bytes([0x20, invoke, service]), False))
            self.ctx.observe("unknown_service", src)
            return bvlc(npdu(bytes([0x70, invoke, 0x08]), False))  # reject: unrecognized service
        except (IndexError, ProtocolError, struct.error):
            self.ctx.observe("malformed", src)
            return None

    def _target(self, body: bytes) -> tuple[int, int, int]:
        oid = struct.unpack(">I", body[1:5])[0]
        return oid >> 22, oid & 0x3FFFFF, body[6]

    def _error(self, invoke: int, service: int, cls: int, code: int) -> bytes:
        return bvlc(npdu(bytes([0x50, invoke, service, 0x91, cls, 0x91, code]), False))

    def _read(self, invoke: int, body: bytes) -> bytes:
        otype, inst, prop = self._target(body)
        if otype == 8 and inst == self.instance:
            name = self.ctx.name.encode()[:60]
            value = bytes([0x75, len(name) + 1, 0x00]) + name
        else:
            tag = self.objects.get((otype, inst))
            if tag is None:
                return self._error(invoke, 0x0C, 1, 31)  # object / unknown-object
            if prop != PRESENT_VALUE:
                return self._error(invoke, 0x0C, 2, 32)  # property / unknown-property
            value = encode_value(self.ctx.tags.get(tag.name), otype in (3, 4, 5))
        ack = bytes([0x30, invoke, 0x0C]) + body[:7] + b"\x3e" + value + b"\x3f"
        return bvlc(npdu(ack, False))

    def _write(self, invoke: int, body: bytes) -> bytes:
        otype, inst, _prop = self._target(body)
        tag = self.objects.get((otype, inst))
        if tag is None:
            return self._error(invoke, 0x0F, 1, 31)
        if otype in (0, 3):
            return self._error(invoke, 0x0F, 2, 40)  # write-access-denied on inputs
        self.ctx.tags.set(tag.name, decode_value(body[8:]))
        return bvlc(npdu(bytes([0x20, invoke, 0x0F]), False))


class BacnetClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 47808))
        self.instance = int(flow.target_params.get("device_instance", 1001))
        self._rng = random.Random(flow.seed)
        self._invoke = self._rng.randint(0, 255)
        self._transport: asyncio.DatagramTransport | None = None
        self._waiters: dict[int, asyncio.Future[bytes]] = {}
        self._iam: asyncio.Future[bytes] | None = None

    async def connect(self) -> None:
        client = self

        class Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Any) -> None:
                if len(data) < 9:
                    return
                apdu = data[6:]
                if apdu[0] == 0x10 and apdu[1] == 0x00 and client._iam and not client._iam.done():
                    client._iam.set_result(apdu)
                elif apdu[0] >> 4 in (2, 3, 5, 6, 7):
                    fut = client._waiters.pop(apdu[1], None)
                    if fut and not fut.done():
                        fut.set_result(apdu)

        loop = asyncio.get_running_loop()
        local = self.ctx.bind_ip if self.ctx.bind_ip and ipaddress.ip_address(self.ctx.bind_ip).is_loopback else "0.0.0.0"
        self._transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(local, 0))

    async def close(self) -> None:
        if self._transport:
            self._transport.close()
            self._transport = None

    async def _confirmed(self, service: int, body: bytes) -> bytes:
        if self._transport is None:
            await self.connect()
        assert self._transport
        self._invoke = (self._invoke + 1) % 256
        fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self._waiters[self._invoke] = fut
        apdu = bytes([0x00, 0x05, self._invoke, service]) + body
        self._transport.sendto(bvlc(npdu(apdu, True)), (self.flow.target_ip, self.port))
        try:
            resp = await asyncio.wait_for(fut, self.timeout)
        finally:
            self._waiters.pop(self._invoke, None)
        if resp[0] >> 4 in (5, 6, 7):
            raise ExceptionResponse(f"BACnet error/reject (PDU type {resp[0] >> 4})")
        return resp

    def _addr(self, step: OperationStep, default: str) -> tuple[int, int]:
        kind, _, inst = str(step.params.get("object", default)).partition(":")
        return OBJ_TYPES.get(kind, 0), int(inst or 1)

    async def _run(self, step: OperationStep) -> Any:
        match step.op:
            case "who_is":
                if self._transport is None:
                    await self.connect()
                assert self._transport
                self._iam = asyncio.get_running_loop().create_future()
                self._transport.sendto(bvlc(npdu(bytes([0x10, 0x08]), False)), (self.flow.target_ip, self.port))
                return len(await asyncio.wait_for(self._iam, self.timeout))
            case "read_property":
                otype, inst = self._addr(step, "ai:1")
                resp = await self._confirmed(0x0C, b"\x0c" + objid(otype, inst) + bytes([0x19, PRESENT_VALUE]))
                return decode_value(resp[11:])
            case "read_device_name":
                resp = await self._confirmed(0x0C, b"\x0c" + objid(8, self.instance) + bytes([0x19, OBJECT_NAME]))
                return decode_value(resp[11:])
            case "write_property":
                otype, inst = self._addr(step, "av:1")
                value = step.params.get("value", self._rng.uniform(10, 30))
                body = b"\x0c" + objid(otype, inst) + bytes([0x19, PRESENT_VALUE]) + b"\x3e" + \
                    encode_value(value, otype in (3, 4, 5)) + b"\x3f" + b"\x49\x08"
                await self._confirmed(0x0F, body)
                return value
            case "reinitialize_device":
                await self._confirmed(0x14, b"\x09\x00")
                return True
        raise ValueError(f"Unsupported BACnet operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        return await timed(lambda: self._run(step), self.timeout)


class BacnetPlugin(ProtocolPlugin):
    name = "bacnet"
    display_name = "BACnet/IP"
    description = "Building automation over UDP 47808."
    default_port = 47808
    transport = "udp"
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 47808, "title": "UDP port"},
        "device_instance": {"type": "integer", "default": 1001, "title": "Device instance"},
        "vendor_id": {"type": "integer", "default": 15, "title": "Vendor ID"}}}
    operations = [
        OperationSpec("who_is", OperationCategory.DISCOVERY, "Who-Is / I-Am"),
        OperationSpec("read_property", OperationCategory.READ, "ReadProperty (present value)",
                      {"properties": {"object": {"type": "string", "default": "ai:1", "title": "Object (e.g. ai:1, av:1)"}}}),
        OperationSpec("read_device_name", OperationCategory.DISCOVERY, "Read the device object name"),
        OperationSpec("write_property", OperationCategory.WRITE, "WriteProperty (present value)",
                      {"properties": {"object": {"type": "string", "default": "av:1", "title": "Object"},
                                      "value": {"type": "number", "title": "Value (empty = random)"}}}),
        OperationSpec("reinitialize_device", OperationCategory.CONTROL, "ReinitializeDevice (warm start)",
                      dangerous=True),
    ]
    presets = [
        PresetSpec("bms_polling", "BMS polling (5 s)", "Building management station reading values.",
                   TrafficPattern(interval_ms=5000, operations=[
                       OperationStep(op="read_property", params={"object": "ai:1"}),
                       OperationStep(op="read_property", params={"object": "ai:2"})])),
        PresetSpec("setpoint_changes", "Setpoint changes", "Occasional WriteProperty on av:1.",
                   TrafficPattern(type="poisson", rate_per_min=1, operations=[OperationStep(op="write_property")])),
        PresetSpec("discovery", "Device discovery (60 s)", "Who-Is every minute.",
                   TrafficPattern(interval_ms=60000, operations=[OperationStep(op="who_is")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return BacnetServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return BacnetClient(ctx, flow)
