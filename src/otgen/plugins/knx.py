"""KNXnet/IP (UDP 3671): a KNX IP interface/router (server) and a visualisation or ETS station (client).

Header: 0x06 0x10, service type, total length. Discovery (SEARCH, DESCRIPTION) works without a connection; group
communication runs through a tunnelling connection (CONNECT -> channel ID, TUNNELLING_REQUEST carrying a cEMI
L_Data.req, acknowledged with TUNNELLING_ACK; the interface confirms with L_Data.con and, for a GroupValueRead,
answers with an L_Data.ind GroupValueResponse). Endpoints are given as "NAT" HPAIs (0.0.0.0:0): the interface
answers to the sender's address.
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
from otgen.plugins.common import DatagramClient, UdpServer

SEARCH_REQ, SEARCH_RES = 0x0201, 0x0202
DESCRIPTION_REQ, DESCRIPTION_RES = 0x0203, 0x0204
CONNECT_REQ, CONNECT_RES = 0x0205, 0x0206
CONNECTIONSTATE_REQ, CONNECTIONSTATE_RES = 0x0207, 0x0208
DISCONNECT_REQ, DISCONNECT_RES = 0x0209, 0x020A
TUNNEL_REQ, TUNNEL_ACK = 0x0420, 0x0421
L_DATA_REQ, L_DATA_CON, L_DATA_IND = 0x11, 0x2E, 0x29
APCI_READ, APCI_RESPONSE, APCI_WRITE = 0x000, 0x040, 0x080
NAT_HPAI = bytes([0x08, 0x01, 0, 0, 0, 0, 0, 0])


def frame(service: int, body: bytes) -> bytes:
    return struct.pack(">BBHH", 0x06, 0x10, service, 6 + len(body)) + body


def parse(data: bytes) -> tuple[int, bytes]:
    if len(data) < 6 or data[0] != 0x06 or data[1] != 0x10:
        raise ProtocolError("Not a KNXnet/IP frame")
    service, length = struct.unpack(">HH", data[2:6])
    return service, data[6:length]


def group_address(text: str) -> int:
    """'1/2/3' (three levels) or '1/234' (two levels) to the 16-bit group address."""
    parts = [int(x) for x in str(text).split("/")]
    if len(parts) == 3:
        return (parts[0] << 11) | (parts[1] << 8) | parts[2]
    if len(parts) == 2:
        return (parts[0] << 11) | parts[1]
    return parts[0] & 0xFFFF


def cemi(code: int, src: int, dst: int, apci: int, data: bytes = b"") -> bytes:
    """cEMI L_Data frame with a group destination; data <= 6 bits goes into the APCI byte."""
    if len(data) == 1 and data[0] < 0x40:
        tpdu = struct.pack(">H", apci | data[0])
    else:
        tpdu = struct.pack(">H", apci) + data
    return struct.pack(">BBBBHHB", code, 0, 0xBC, 0xE0, src, dst, len(tpdu) - 1) + tpdu


def parse_cemi(raw: bytes) -> tuple[int, int, int, bytes]:
    """(message code, destination, APCI, data) of a cEMI L_Data frame."""
    code, info = raw[0], raw[1]
    raw = raw[2 + info:]
    dst, length = struct.unpack(">HB", raw[4:7])
    tpdu = raw[7:8 + length]
    apci = ((tpdu[0] & 0x03) << 8 | tpdu[1]) & 0x3C0
    data = bytes([tpdu[1] & 0x3F]) if length == 1 else tpdu[2:]
    return code, dst, apci, data


class KnxServer(UdpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 3671))
        self.individual = int(params.get("individual_address", 0x1101))  # 1.1.1
        self.friendly = str(params.get("name", ctx.name))[:30]
        self.groups: dict[int, bytes] = {}
        self.channels: dict[int, int] = {}  # channel -> our sequence counter
        self._next_channel = 1

    def _dibs(self) -> bytes:
        device = struct.pack(">BBBBHH", 0x36, 0x01, 0x02, 0x00, self.individual, 0) + bytes.fromhex("00fa00000001") \
            + bytes([224, 0, 23, 12]) + bytes.fromhex("02000000ab01") + self.friendly.encode().ljust(30, b"\x00")
        families = bytes([0x08, 0x02, 0x02, 0x01, 0x03, 0x01, 0x04, 0x01])
        return device + families

    def answer(self, data: bytes, src: str) -> list[bytes] | None:
        service, body = parse(data)
        if service == SEARCH_REQ:
            self.ctx.observe("search", src)
            return [frame(SEARCH_RES, NAT_HPAI + self._dibs())]
        if service == DESCRIPTION_REQ:
            self.ctx.observe("describe", src)
            return [frame(DESCRIPTION_RES, self._dibs())]
        if service == CONNECT_REQ:
            channel = self._next_channel
            self._next_channel = self._next_channel % 255 + 1
            self.channels[channel] = 0
            return [frame(CONNECT_RES, bytes([channel, 0x00]) + NAT_HPAI
                          + struct.pack(">BBH", 4, 4, self.individual + channel))]
        if service == CONNECTIONSTATE_REQ:
            self.ctx.observe("connection_state", src)
            status = 0x00 if body[0] in self.channels else 0x21  # E_CONNECTION_ID
            return [frame(CONNECTIONSTATE_RES, bytes([body[0], status]))]
        if service == DISCONNECT_REQ:
            self.channels.pop(body[0], None)
            return [frame(DISCONNECT_RES, bytes([body[0], 0x00]))]
        if service == TUNNEL_REQ:
            channel, seq = body[1], body[2]
            if channel not in self.channels:
                return [frame(TUNNEL_ACK, bytes([4, channel, seq, 0x21]))]
            code, dst, apci, value = parse_cemi(body[4:])
            replies = [frame(TUNNEL_ACK, bytes([4, channel, seq, 0x00]))]
            if code != L_DATA_REQ:
                return replies
            src_addr = self.individual + channel

            def tunnel(raw: bytes) -> bytes:
                ours = self.channels[channel]
                self.channels[channel] = (ours + 1) % 256
                return frame(TUNNEL_REQ, bytes([4, channel, ours, 0]) + raw)

            if apci == APCI_READ:
                self.ctx.observe("group_read", src)
                replies.append(tunnel(cemi(L_DATA_CON, src_addr, dst, APCI_READ)))
                replies.append(tunnel(cemi(L_DATA_IND, self.individual, dst, APCI_RESPONSE,
                                           self.groups.get(dst, b"\x00"))))
            elif apci == APCI_WRITE:
                self.ctx.observe("group_write", src)
                self.groups[dst] = value
                replies.append(tunnel(cemi(L_DATA_CON, src_addr, dst, APCI_WRITE, value)))
            return replies
        return None  # acks of our tunnelling requests and anything else need no answer


class KnxClient(DatagramClient):
    default_port = 3671

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self._rng = random.Random(flow.seed)
        self.channel: int | None = None
        self.seq = 0

    @staticmethod
    def _is(service: int) -> Any:
        return lambda d: len(d) >= 6 and struct.unpack(">H", d[2:4])[0] == service

    async def _connect_tunnel(self) -> int:
        cri = bytes([0x04, 0x04, 0x02, 0x00])  # tunnel connection, link layer
        resp = await self.request(frame(CONNECT_REQ, NAT_HPAI + NAT_HPAI + cri), self._is(CONNECT_RES))
        _, body = parse(resp)
        if body[1] != 0x00:
            raise ExceptionResponse(f"KNXnet/IP connect refused (status {body[1]:#04x})")
        self.channel, self.seq = body[0], 0
        return body[0]

    async def close(self) -> None:
        if self.channel is not None and self._transport is not None:
            await self.sendto(frame(DISCONNECT_REQ, bytes([self.channel, 0]) + NAT_HPAI))
        self.channel = None
        await super().close()

    def received(self, data: bytes) -> None:
        """Acknowledge the interface's own tunnelling requests (L_Data.con / .ind)."""
        if self._transport and self._is(TUNNEL_REQ)(data) and len(data) >= 10:
            self._transport.sendto(frame(TUNNEL_ACK, bytes([4, data[7], data[8], 0])), (self.flow.target_ip, self.port))

    async def _tunnel(self, dst: int, apci: int, value: bytes = b"") -> bytes | None:
        channel = self.channel if self.channel is not None else await self._connect_tunnel()
        seq = self.seq
        self.seq = (self.seq + 1) % 256
        ack = self.expect(lambda d: self._is(TUNNEL_ACK)(d) and d[7] == channel and d[8] == seq)
        response = None
        if apci == APCI_READ:
            def is_response(d: bytes) -> bool:
                if not self._is(TUNNEL_REQ)(d):
                    return False
                code, gdst, gapci, _ = parse_cemi(d[10:])
                return code == L_DATA_IND and gdst == dst and gapci == APCI_RESPONSE
            response = self.expect(is_response)
        try:
            await self.sendto(frame(TUNNEL_REQ, bytes([4, channel, seq, 0]) + cemi(L_DATA_REQ, 0, dst, apci, value)))
            acked = await self.wait(ack)
            if acked[9] != 0x00:
                self.channel = None
                raise ExceptionResponse(f"KNXnet/IP tunnelling status {acked[9]:#04x}")
            if response is None:
                return None
            return parse_cemi((await self.wait(response))[10:])[3]
        finally:
            self._waiters = [w for w in self._waiters if w[1] is not ack and w[1] is not response]

    async def run(self, step: OperationStep) -> Any:
        p = step.params
        match step.op:
            case "search":
                resp = await self.request(frame(SEARCH_REQ, NAT_HPAI), self._is(SEARCH_RES))
                return resp[14 + 24:14 + 54].rstrip(b"\x00").decode(errors="replace")
            case "describe":
                return len(await self.request(frame(DESCRIPTION_REQ, NAT_HPAI), self._is(DESCRIPTION_RES)))
            case "connection_state":
                channel = self.channel if self.channel is not None else await self._connect_tunnel()
                resp = await self.request(frame(CONNECTIONSTATE_REQ, bytes([channel, 0]) + NAT_HPAI),
                                          self._is(CONNECTIONSTATE_RES))
                if resp[7] != 0x00:
                    self.channel = None
                    raise ExceptionResponse(f"KNXnet/IP connection state {resp[7]:#04x}")
                return True
            case "group_read":
                value = await self._tunnel(group_address(p.get("group", "1/1/1")), APCI_READ)
                return value.hex() if value is not None else None
            case "group_write":
                value = int(p.get("value", self._rng.randint(0, 1)))
                await self._tunnel(group_address(p.get("group", "1/1/1")), APCI_WRITE, bytes([value & 0x3F]))
                return value
        raise ValueError(f"Unsupported KNXnet/IP operation '{step.op}'")


class KnxPlugin(ProtocolPlugin):
    name = "knx"
    display_name = "KNXnet/IP"
    description = "Building automation: KNX IP interface/router (UDP 3671) - discovery, group read and write."
    default_port = 3671
    transport = "udp"
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 3671, "title": "UDP port"},
        "individual_address": {"type": "integer", "default": 4353, "title": "Individual address (4353 = 1.1.1)"},
        "name": {"type": "string", "title": "Friendly name"}}}
    operations = [
        OperationSpec("search", OperationCategory.DISCOVERY, "SEARCH_REQUEST - find KNX IP devices"),
        OperationSpec("describe", OperationCategory.DISCOVERY, "DESCRIPTION_REQUEST - device information"),
        OperationSpec("group_read", OperationCategory.READ, "GroupValueRead through a tunnel",
                      {"properties": {"group": {"type": "string", "default": "1/1/1", "title": "Group address"}}}),
        OperationSpec("group_write", OperationCategory.WRITE, "GroupValueWrite through a tunnel (e.g. light on/off)",
                      {"properties": {"group": {"type": "string", "default": "1/1/1", "title": "Group address"},
                                      "value": {"type": "integer", "title": "Value 0-63 (empty = random 0/1)"}}}),
        OperationSpec("connection_state", OperationCategory.DIAGNOSTIC, "CONNECTIONSTATE_REQUEST (heartbeat)"),
    ]
    presets = [
        PresetSpec("visualisation", "Visualisation (5 s)", "A building visualisation reads group values.",
                   TrafficPattern(interval_ms=5000, operations=[OperationStep(op="group_read"),
                                                                OperationStep(op="connection_state")])),
        PresetSpec("switching", "Switching lights", "Occasional group writes (on/off).",
                   TrafficPattern(type="poisson", rate_per_min=6, operations=[OperationStep(op="group_write")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return KnxServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return KnxClient(ctx, flow)
