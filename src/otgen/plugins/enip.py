"""EtherNet/IP (CIP) adapter and scanner: ListIdentity, sessions, tag read/write, Forward_Open and implicit I/O."""

from __future__ import annotations

import asyncio
import random
import socket
import struct
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TagType, TrafficPattern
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

CMD_LIST_SERVICES, CMD_LIST_IDENTITY, CMD_REGISTER, CMD_UNREGISTER, CMD_RR, CMD_UNIT = 0x04, 0x63, 0x65, 0x66, 0x6F, 0x70
TYPE_CODES = {TagType.BOOL: (0xC1, "<B"), TagType.INT16: (0xC3, "<h"), TagType.UINT16: (0xC7, "<H"),
              TagType.INT32: (0xC4, "<i"), TagType.FLOAT32: (0xCA, "<f")}
CODE_TO_FMT = {code: fmt for code, fmt in TYPE_CODES.values()}


def encap(cmd: int, session: int, data: bytes, context: bytes = b"\x00" * 8, status: int = 0) -> bytes:
    return struct.pack("<HHII8sI", cmd, len(data), session, status, context, 0) + data


async def read_encap(reader: asyncio.StreamReader) -> tuple[int, int, int, bytes, bytes]:
    head = await reader.readexactly(24)
    cmd, length, session, status, context, _ = struct.unpack("<HHII8sI", head)
    if length > 65511:
        raise ProtocolError("Invalid encapsulation length")
    return cmd, session, status, context, await reader.readexactly(length)


def symbolic_path(name: str) -> bytes:
    raw = name.encode()
    seg = bytes([0x91, len(raw)]) + raw + (b"\x00" if len(raw) % 2 else b"")
    return bytes([len(seg) // 2]) + seg


def cpf_unconnected(cip: bytes) -> bytes:
    return struct.pack("<IHH", 0, 10, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0xB2, len(cip)) + cip


def parse_cpf(data: bytes) -> list[tuple[int, bytes]]:
    count = struct.unpack("<H", data[6:8])[0]
    pos, items = 8, []
    for _ in range(count):
        t, ln = struct.unpack("<HH", data[pos:pos + 4])
        items.append((t, data[pos + 4:pos + 4 + ln]))
        pos += 4 + ln
    return items


def identity_item(params: dict[str, Any], ip: str, port: int) -> bytes:
    name = str(params.get("product_name", "otgen CIP adapter")).encode()[:32]
    try:
        addr = socket.inet_aton(ip)
    except OSError:
        addr = b"\x00" * 4
    body = struct.pack("<H", 1) + struct.pack(">HH4s8s", 2, port, addr, b"\x00" * 8)
    body += struct.pack("<HHHBBHI", int(params.get("vendor_id", 1)), int(params.get("device_type", 14)),
                        int(params.get("product_code", 166)), 33, 11, 0x0030, int(params.get("serial", 0x12345678)))
    body += bytes([len(name)]) + name + b"\x03"
    return struct.pack("<HHH", 1, 0x0C, len(body)) + body


class EnipServer(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 44818))
        self.io_port = int(params.get("io_port", 2222))
        self._server: asyncio.base_events.Server | None = None
        self._udp: asyncio.DatagramTransport | None = None
        self._udp_ident: asyncio.DatagramTransport | None = None
        self._sessions = random.Random(1).randint(1, 2**31)
        self._tags = {addr: t for addr, t in ctx.tags.by_address("enip").items()}
        self._conn_ids = 0x10000

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)
        server = self

        class IoProto(asyncio.DatagramProtocol):
            def connection_made(self, transport: Any) -> None:
                self.transport = transport

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                server._io_packet(self.transport, data, addr)

        self._udp, _ = await loop.create_datagram_endpoint(IoProto, local_addr=(self.ctx.bind_ip or "0.0.0.0", self.io_port))
        self._udp_ident, _ = await loop.create_datagram_endpoint(IoProto, local_addr=(self.ctx.bind_ip or "0.0.0.0", self.port))

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        for t in (self._udp, self._udp_ident):
            if t:
                t.close()

    def _io_packet(self, transport: Any, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) >= 24 and struct.unpack("<H", data[:2])[0] == CMD_LIST_IDENTITY:
            self.ctx.observe("list_identity", addr[0])
            context = data[12:20]
            transport.sendto(encap(CMD_LIST_IDENTITY, 0, identity_item(self.params, self.ctx.ip, self.port), context), addr)
            return
        try:
            items = dict(_cpf_raw(data))
        except (struct.error, ValueError):
            self.ctx.observe("malformed", addr[0])
            return
        self.ctx.observe("io_cyclic", addr[0])
        seq_item = items.get(0x8002, b"\x00" * 8)
        conn_id, seq = struct.unpack("<II", seq_item[:8])
        payload = struct.pack("<H", seq & 0xFFFF) + bytes(8)
        reply = struct.pack("<H", 2) + struct.pack("<HHII", 0x8002, 8, conn_id + 1, seq) + struct.pack("<HH", 0xB1, len(payload)) + payload
        transport.sendto(reply, addr)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        session = 0
        try:
            while True:
                cmd, sess, _status, context, data = await read_encap(reader)
                if cmd == CMD_LIST_IDENTITY:
                    self.ctx.observe("list_identity", src)
                    writer.write(encap(cmd, 0, identity_item(self.params, self.ctx.ip, self.port), context))
                elif cmd == CMD_LIST_SERVICES:
                    self.ctx.observe("list_services", src)
                    name = b"Communications\x00\x00"
                    item = struct.pack("<HHHH", 0x100, 20, 1, 0x0120) + name
                    writer.write(encap(cmd, 0, struct.pack("<H", 1) + item, context))
                elif cmd == CMD_REGISTER:
                    self.ctx.observe("register_session", src)
                    self._sessions += 1
                    session = self._sessions
                    writer.write(encap(cmd, session, data[:4], context))
                elif cmd == CMD_UNREGISTER:
                    break
                elif cmd == CMD_RR:
                    if sess != session or not session:
                        writer.write(encap(cmd, sess, b"", context, status=0x64))
                    else:
                        cip = next((v for t, v in parse_cpf(data) if t == 0xB2), b"")
                        writer.write(encap(cmd, session, cpf_unconnected(self._cip(cip, src)), context))
                else:
                    self.ctx.observe("unknown_command", src)
                    writer.write(encap(cmd, sess, b"", context, status=0x01))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ProtocolError, struct.error):
            pass
        finally:
            await close_writer(writer)

    def _cip(self, cip: bytes, src: str) -> bytes:
        if len(cip) < 2:
            return bytes([0x80, 0, 0x08, 0])
        service, words = cip[0], cip[1]
        path, data = cip[2:2 + words * 2], cip[2 + words * 2:]
        if service == 0x4C:
            self.ctx.observe("read_tag", src)
            tag = self._tag_from_path(path)
            if tag is None:
                return bytes([0xCC, 0, 0x05, 0])
            code, fmt = TYPE_CODES[tag.type]
            value = self.ctx.tags.get(tag.name)
            return bytes([0xCC, 0, 0, 0]) + struct.pack("<H", code) + struct.pack(fmt, int(value) if fmt != "<f" else float(value))
        if service == 0x4D:
            self.ctx.observe("write_tag", src)
            tag = self._tag_from_path(path)
            if tag is None:
                return bytes([0xCD, 0, 0x05, 0])
            code = struct.unpack("<H", data[:2])[0]
            fmt = CODE_TO_FMT.get(code)
            if fmt:
                self.ctx.tags.set(tag.name, struct.unpack(fmt, data[4:4 + struct.calcsize(fmt)])[0])
            return bytes([0xCD, 0, 0, 0])
        if service == 0x01:
            self.ctx.observe("get_identity", src)
            ident = identity_item(self.params, self.ctx.ip, self.port)[22:]
            return bytes([0x81, 0, 0, 0]) + ident
        if service == 0x54:
            self.ctx.observe("forward_open", src)
            self._conn_ids += 2
            body = struct.pack("<IIHHIIIBB", self._conn_ids, self._conn_ids + 1, 1, 1, 0x12345678, 10000, 10000, 0, 0)
            return bytes([0xD4, 0, 0, 0]) + body
        if service == 0x4E:
            self.ctx.observe("forward_close", src)
            return bytes([0xCE, 0, 0, 0]) + bytes(10)
        self.ctx.observe("unknown_service", src)
        return bytes([service | 0x80, 0, 0x08, 0])

    def _tag_from_path(self, path: bytes) -> Any:
        if len(path) >= 2 and path[0] == 0x91:
            return self._tags.get(path[2:2 + path[1]].decode(errors="replace"))
        return None


def _cpf_raw(data: bytes) -> list[tuple[int, bytes]]:
    count = struct.unpack("<H", data[:2])[0]
    pos, items = 2, []
    for _ in range(count):
        t, ln = struct.unpack("<HH", data[pos:pos + 4])
        items.append((t, data[pos + 4:pos + 4 + ln]))
        pos += 4 + ln
    if not items:
        raise ValueError("empty CPF")
    return items


class EnipClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 44818))
        self.io_port = int(flow.target_params.get("io_port", 2222))
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._session = 0
        self._rng = random.Random(flow.seed)
        self._seq = 0
        self._conn_id = self._rng.randint(1, 2**31)
        self._tags = {k: t for t in flow.target_tags for p, k in t.addresses.items() if p == "enip"}
        self._udp: Any = None

    @property
    def connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def connect(self) -> None:
        self._reader, self._writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        self._writer.write(encap(CMD_REGISTER, 0, struct.pack("<HH", 1, 0)))
        await self._writer.drain()
        cmd, session, status, _, _ = await read_encap(self._reader)
        if status:
            raise ExceptionResponse(f"RegisterSession failed (status 0x{status:x})")
        self._session = session

    async def close(self) -> None:
        if self._writer and not self._writer.is_closing():
            try:
                self._writer.write(encap(CMD_UNREGISTER, self._session, b""))
            except Exception:  # noqa: S110
                pass
        await close_writer(self._writer)
        self._reader = self._writer = None
        if self._udp:
            self._udp.close()
            self._udp = None

    async def _rr(self, cip: bytes) -> bytes:
        if not self.connected:
            await self.connect()
        assert self._reader and self._writer
        self._writer.write(encap(CMD_RR, self._session, cpf_unconnected(cip)))
        await self._writer.drain()
        _, _, status, _, data = await read_encap(self._reader)
        if status:
            raise ExceptionResponse(f"Encapsulation status 0x{status:x}")
        resp = next((v for t, v in parse_cpf(data) if t == 0xB2), b"")
        if len(resp) < 4:
            raise ProtocolError("Short CIP response")
        if resp[2]:
            raise ExceptionResponse(f"CIP general status 0x{resp[2]:02x}")
        return resp[4 + resp[3] * 2:]

    def _tag_name(self, step: OperationStep) -> str:
        return str(step.params.get("tag") or next(iter(self._tags), "Temperature"))

    async def _udp_request(self, payload: bytes, port: int) -> bytes:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()

        class Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Any) -> None:
                if not fut.done():
                    fut.set_result(data)

        transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(self.ctx.bind_ip or "0.0.0.0", 0))
        try:
            transport.sendto(payload, (self.flow.target_ip, port))
            return await asyncio.wait_for(fut, self.timeout)
        finally:
            transport.close()

    async def _run(self, step: OperationStep) -> Any:
        match step.op:
            case "list_identity":
                data = await self._udp_request(encap(CMD_LIST_IDENTITY, 0, b""), self.port)
                return len(data)
            case "register_session":
                await self.close()
                await self.connect()
                return self._session
            case "read_tag":
                body = await self._rr(bytes([0x4C]) + symbolic_path(self._tag_name(step)) + struct.pack("<H", 1))
                fmt = CODE_TO_FMT.get(struct.unpack("<H", body[:2])[0])
                return struct.unpack(fmt, body[2:2 + struct.calcsize(fmt)])[0] if fmt else None
            case "write_tag":
                name = self._tag_name(step)
                tag = self._tags.get(name)
                code, fmt = TYPE_CODES[tag.type if tag else TagType.INT32]
                value = step.params.get("value", self._rng.uniform(0, 100) if fmt == "<f" else self._rng.randint(0, 100))
                packed = struct.pack(fmt, float(value) if fmt == "<f" else int(value))
                await self._rr(bytes([0x4D]) + symbolic_path(name) + struct.pack("<HH", code, 1) + packed)
                return value
            case "get_identity":
                return len(await self._rr(bytes([0x01, 0x02, 0x20, 0x01, 0x24, 0x01])))
            case "forward_open":
                params = struct.pack("<BBIIHHIBBBBIHIHB", 0x0A, 0x0E, 0, self._conn_id, 1, 1, 0x12345678, 0, 0, 0, 0,
                                     10000, 0x4802, 10000, 0x4802, 0x01) + bytes([0x03, 0x20, 0x04, 0x24, 0x01, 0x2C, 0x64])
                return len(await self._rr(bytes([0x54, 0x02, 0x20, 0x06, 0x24, 0x01]) + params))
            case "io_cyclic":
                self._seq += 1
                payload = struct.pack("<H", 2) + struct.pack("<HHII", 0x8002, 8, self._conn_id, self._seq)
                data = struct.pack("<H", self._seq & 0xFFFF) + bytes(16)
                payload += struct.pack("<HH", 0xB1, len(data)) + data
                return len(await self._udp_request(payload, self.io_port))
        raise ValueError(f"Unsupported EtherNet/IP operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        result = await timed(lambda: self._run(step), self.timeout)
        if not result.ok and result.error and result.error.value in ("timeout", "reset", "protocol_error"):
            await self.close()
        return result


class EnipPlugin(ProtocolPlugin):
    name = "enip"
    display_name = "EtherNet/IP"
    description = "EtherNet/IP with CIP explicit messaging (TCP 44818) and implicit I/O (UDP 2222)."
    default_port = 44818
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 44818, "title": "TCP/UDP port"},
        "io_port": {"type": "integer", "default": 2222, "title": "Implicit I/O UDP port"},
        "product_name": {"type": "string", "default": "otgen CIP adapter", "title": "Product name"},
        "vendor_id": {"type": "integer", "default": 1, "title": "Vendor ID (1 = Rockwell)"}}}
    operations = [
        OperationSpec("list_identity", OperationCategory.DISCOVERY, "ListIdentity (UDP)"),
        OperationSpec("register_session", OperationCategory.SESSION, "Register a new session"),
        OperationSpec("read_tag", OperationCategory.READ, "CIP Read Tag",
                      {"properties": {"tag": {"type": "string", "title": "Tag name", "default": "Temperature"}}}),
        OperationSpec("write_tag", OperationCategory.WRITE, "CIP Write Tag",
                      {"properties": {"tag": {"type": "string", "title": "Tag name", "default": "Setpoint"},
                                      "value": {"type": "number", "title": "Value (empty = random)"}}}),
        OperationSpec("get_identity", OperationCategory.DISCOVERY, "Get_Attribute_All on the Identity object"),
        OperationSpec("forward_open", OperationCategory.SESSION, "Forward_Open (establish an I/O connection)"),
        OperationSpec("io_cyclic", OperationCategory.CYCLIC_IO, "Implicit I/O packet (UDP 2222)"),
    ]
    presets = [
        PresetSpec("scanner_io", "Scanner I/O (20 ms RPI)", "Cyclic implicit I/O like a PLC scanning an adapter.",
                   TrafficPattern(interval_ms=20, operations=[OperationStep(op="io_cyclic")], timeout_ms=200)),
        PresetSpec("hmi_polling", "HMI tag polling (500 ms)", "Explicit tag reads.",
                   TrafficPattern(interval_ms=500, operations=[OperationStep(op="read_tag", params={"tag": "Temperature"}),
                                                               OperationStep(op="read_tag", params={"tag": "Pressure"})])),
        PresetSpec("asset_discovery", "Asset discovery", "ListIdentity every 30 s.",
                   TrafficPattern(interval_ms=30000, operations=[OperationStep(op="list_identity")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return EnipServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return EnipClient(ctx, flow)
