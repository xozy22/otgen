"""SNMP v2c agent and manager (GET, GETNEXT walk, SET) with a small system MIB.

Models background network-management traffic that OT firewalls and IDS must handle. Only ordinary GET,
GETNEXT and SET against otgen's own simulated agents; the agent ignores requests with the wrong community.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import time
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TrafficPattern
from otgen.core.plugin import (
    ClientSession,
    EndpointContext,
    ExceptionResponse,
    OperationSpec,
    PresetSpec,
    ProtocolPlugin,
    ServerRole,
)
from otgen.plugins.common import timed


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def ber_int(n: int, tag: int = 0x02) -> bytes:
    raw = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return tlv(tag, raw)


def ber_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip(".").split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def decode(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, data[pos:pos + ln], pos + ln


def ber_children(data: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(data):
        tag, val, pos = decode(data, pos)
        out.append((tag, val))
    return out


def oid_str(raw: bytes) -> str:
    parts = [raw[0] // 40, raw[0] % 40]
    n = 0
    for b in raw[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def oid_key(oid: str) -> tuple[int, ...]:
    return tuple(int(x) for x in oid.split("."))


class SnmpAgent(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 161))
        self.community = str(params.get("community", "public"))
        self.write_community = str(params.get("write_community", "private"))
        self.started = time.monotonic()
        self.mib: dict[str, tuple[int, Any]] = {
            "1.3.6.1.2.1.1.1.0": (0x04, str(params.get("sys_descr", f"otgen simulated device {ctx.name}"))),
            "1.3.6.1.2.1.1.2.0": (0x06, "1.3.6.1.4.1.248.14.1.1"),
            "1.3.6.1.2.1.1.3.0": (0x43, None),
            "1.3.6.1.2.1.1.4.0": (0x04, "ot-admin@example.invalid"),
            "1.3.6.1.2.1.1.5.0": (0x04, ctx.name),
            "1.3.6.1.2.1.1.6.0": (0x04, str(params.get("location", "Production hall"))),
            "1.3.6.1.2.1.2.1.0": (0x02, 4),
        }
        self._transport: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        agent = self

        class Proto(asyncio.DatagramProtocol):
            def connection_made(self, transport: Any) -> None:
                self.transport = transport

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                reply = agent._handle(data, addr[0])
                if reply:
                    self.transport.sendto(reply, addr)

        host = self.ctx.bind_ip if self.ctx.bind_ip and ipaddress.ip_address(self.ctx.bind_ip).is_loopback else "0.0.0.0"
        self._transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Proto, local_addr=(host, self.port))

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()

    def _value(self, oid: str) -> bytes:
        tag, value = self.mib[oid]
        if tag == 0x43:
            return ber_int(int((time.monotonic() - self.started) * 100), 0x43)
        if tag == 0x02:
            return ber_int(int(value))
        if tag == 0x06:
            return ber_oid(value)
        return tlv(0x04, str(value).encode())

    def _handle(self, data: bytes, src: str) -> bytes | None:
        try:
            _, msg, _ = decode(data)
            parts = ber_children(msg)
            version, community, (pdu_tag, pdu) = int.from_bytes(parts[0][1], "big"), parts[1][1].decode(), parts[2]
            op = {0xA0: "get", 0xA1: "get_next", 0xA3: "set"}.get(pdu_tag, "unknown")
            self.ctx.observe(op, src)
            if community not in (self.community, self.write_community):
                return None  # wrong community: agents stay silent
            req = ber_children(pdu)
            request_id = req[0][1]
            varbinds = ber_children(req[3][1])
            keys = sorted(self.mib, key=oid_key)
            out = b""
            error = 0
            for _tag, vb in varbinds:
                oid = oid_str(ber_children(vb)[0][1])
                if pdu_tag == 0xA1:
                    nxt = next((k for k in keys if oid_key(k) > oid_key(oid)), None)
                    out += tlv(0x30, ber_oid(nxt) + self._value(nxt)) if nxt else tlv(0x30, ber_oid(oid) + b"\x82\x00")
                elif pdu_tag == 0xA3:
                    if community != self.write_community:
                        error = 16  # authorizationError
                    else:
                        self.mib["1.3.6.1.2.1.1.6.0"] = (0x04, "changed-by-otgen")
                    out += tlv(0x30, vb)
                else:
                    out += tlv(0x30, ber_oid(oid) + (self._value(oid) if oid in self.mib else b"\x80\x00"))
            resp_pdu = tlv(0xA2, tlv(0x02, request_id) + ber_int(error) + ber_int(0) + tlv(0x30, out))
            return tlv(0x30, ber_int(version) + tlv(0x04, community.encode()) + resp_pdu)
        except (IndexError, ValueError, UnicodeDecodeError):
            self.ctx.observe("malformed", src)
            return None


class SnmpManager(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 161))
        self.community = str(flow.target_params.get("community", "public"))
        self.write_community = str(flow.target_params.get("write_community", "private"))
        self._rng = random.Random(flow.seed)

    async def _request(self, pdu_tag: int, oids: list[str], community: str | None = None,
                       value: bytes = b"\x05\x00") -> list[tuple[str, bytes]]:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()

        class Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Any) -> None:
                if not fut.done():
                    fut.set_result(data)

        local = self.ctx.bind_ip if self.ctx.bind_ip and ipaddress.ip_address(self.ctx.bind_ip).is_loopback else "0.0.0.0"
        transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(local, 0))
        try:
            rid = self._rng.randint(1, 2**30)
            vbs = b"".join(tlv(0x30, ber_oid(o) + value) for o in oids)
            pdu = tlv(pdu_tag, ber_int(rid) + ber_int(0) + ber_int(0) + tlv(0x30, vbs))
            msg = tlv(0x30, ber_int(1) + tlv(0x04, (community or self.community).encode()) + pdu)
            transport.sendto(msg, (self.flow.target_ip, self.port))
            data = await asyncio.wait_for(fut, self.timeout)
        finally:
            transport.close()
        _, msg_body, _ = decode(data)
        resp = ber_children(ber_children(msg_body)[2][1])
        if int.from_bytes(resp[1][1], "big"):
            raise ExceptionResponse(f"SNMP error status {int.from_bytes(resp[1][1], 'big')}")
        return [(oid_str(ber_children(vb)[0][1]), ber_children(vb)[1][1]) for _, vb in ber_children(resp[3][1])]

    async def _run(self, step: OperationStep) -> Any:
        match step.op:
            case "get_system":
                return len(await self._request(0xA0, ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"]))
            case "walk":
                oid, count = "1.3.6.1.2.1.1", 0
                while count < 50:
                    res = await self._request(0xA1, [oid])
                    oid = res[0][0]
                    if not oid.startswith("1.3.6.1.2.1") or res[0][1] == b"":
                        break
                    count += 1
                    if oid == "1.3.6.1.2.1.2.1.0":
                        break
                return count
            case "set":
                await self._request(0xA3, ["1.3.6.1.2.1.1.6.0"], community=self.write_community,
                                    value=tlv(0x04, b"changed-by-otgen"))
                return True
        raise ValueError(f"Unsupported SNMP operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        return await timed(lambda: self._run(step), self.timeout * (50 if step.op == "walk" else 1))


class SnmpPlugin(ProtocolPlugin):
    name = "snmp"
    display_name = "SNMP v2c"
    description = "Network management over UDP 161 (background IT traffic)."
    default_port = 161
    observed_as = {"get": "get_system", "get_next": "walk"}
    transport = "udp"
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 161, "title": "UDP port"},
        "community": {"type": "string", "default": "public", "title": "Read community"},
        "write_community": {"type": "string", "default": "private", "title": "Write community"}}}
    operations = [
        OperationSpec("get_system", OperationCategory.READ, "GET sysDescr, sysUpTime, sysName"),
        OperationSpec("walk", OperationCategory.DISCOVERY, "Walk the system subtree (GETNEXT)"),
        OperationSpec("set", OperationCategory.WRITE, "SET sysLocation"),
    ]
    presets = [
        PresetSpec("nms_polling", "NMS polling (30 s)", "Network management system polling device status.",
                   TrafficPattern(interval_ms=30000, operations=[OperationStep(op="get_system")])),
        PresetSpec("inventory_walk", "Inventory walk (5 min)", "Periodic MIB walk for asset inventory.",
                   TrafficPattern(interval_ms=300000, operations=[OperationStep(op="walk")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return SnmpAgent(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return SnmpManager(ctx, flow)
