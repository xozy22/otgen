"""Siemens S7comm (classic, PUT/GET style) server and client over ISO-on-TCP (TPKT/COTP, port 102)."""

from __future__ import annotations

import asyncio
import random
import re
import struct
import time
from dataclasses import dataclass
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

AREA_CODES = {"DB": 0x84, "M": 0x83, "I": 0x81, "E": 0x81, "Q": 0x82, "A": 0x82}
SIZES = {"X": 0, "B": 1, "W": 2, "D": 4}
_DB_RE = re.compile(r"^DB(\d+)\.DB([XBWD])(\d+)(?:\.(\d))?$", re.I)
_MEM_RE = re.compile(r"^([MIQEA])([XBWD]?)(\d+)(?:\.(\d))?$", re.I)


@dataclass
class S7Address:
    area: int
    db: int
    byte: int
    bit: int
    size: int  # bytes; 0 = single bit

    @property
    def is_bit(self) -> bool:
        return self.size == 0


def parse_address(text: str) -> S7Address:
    t = text.strip().replace(" ", "")
    m = _DB_RE.match(t)
    if m:
        kind = m.group(2).upper()
        return S7Address(0x84, int(m.group(1)), int(m.group(3)), int(m.group(4) or 0), SIZES[kind])
    m = _MEM_RE.match(t)
    if m:
        kind = (m.group(2) or ("X" if m.group(4) is not None else "B")).upper()
        return S7Address(AREA_CODES[m.group(1).upper()], 0, int(m.group(3)), int(m.group(4) or 0), SIZES[kind])
    raise ValueError(f"Invalid S7 address '{text}' (examples: DB1.DBW0, DB1.DBX2.0, MW100, I0.0)")


def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload


COTP_DT = b"\x02\xf0\x80"


def s7_header(rosctr: int, pdu_ref: int, param: bytes, data: bytes, error: int | None = None) -> bytes:
    if rosctr in (2, 3):
        return struct.pack(">BBHHHHH", 0x32, rosctr, 0, pdu_ref, len(param), len(data), error or 0) + param + data
    return struct.pack(">BBHHHH", 0x32, rosctr, 0, pdu_ref, len(param), len(data)) + param + data


async def read_tpkt(reader: asyncio.StreamReader) -> bytes:
    head = await reader.readexactly(4)
    if head[0] != 3:
        raise ProtocolError("Not a TPKT frame")
    length = struct.unpack(">H", head[2:4])[0]
    if length < 7 or length > 65535:
        raise ProtocolError("Invalid TPKT length")
    return await reader.readexactly(length - 4)


def _item_spec(addr: S7Address, count_bytes: int | None = None) -> bytes:
    transport = 0x01 if addr.is_bit else 0x02
    length = 1 if addr.is_bit else (count_bytes or addr.size)
    start = addr.byte * 8 + addr.bit
    return struct.pack(">BBBBHHB", 0x12, 0x0A, 0x10, transport, length, addr.db, addr.area) + start.to_bytes(3, "big")


def encode_value(addr: S7Address, value: Any, tag_type: TagType | None = None) -> bytes:
    if addr.is_bit:
        return b"\x01" if value else b"\x00"
    if addr.size == 4:
        if tag_type == TagType.FLOAT32 or isinstance(value, float):
            return struct.pack(">f", float(value))
        return struct.pack(">i", int(value))
    if addr.size == 2:
        return struct.pack(">H", int(value) & 0xFFFF) if (tag_type != TagType.INT16) else struct.pack(">h", int(value))
    return bytes([int(value) & 0xFF])


def decode_value(addr: S7Address, data: bytes, tag_type: TagType | None = None) -> Any:
    if addr.is_bit:
        return bool(data[0] & 1) if data else False
    if addr.size == 4:
        return struct.unpack(">f" if tag_type == TagType.FLOAT32 else ">i", data[:4])[0]
    if addr.size == 2:
        return struct.unpack(">h" if tag_type == TagType.INT16 else ">H", data[:2])[0]
    return data[0]


# ----------------------------------------------------------------------------------------------- server


class S7Server(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 102))
        self.rack = int(params.get("rack", 0))
        self.slot = int(params.get("slot", 1))
        self.order_code = str(params.get("order_code", "6ES7 516-3AN02-0AB0"))
        self.module_name = str(params.get("module_name", ctx.name))
        self.pdu_size = 960
        self.running = True
        self.dbs: dict[int, bytearray] = {}
        self.areas: dict[int, bytearray] = {0x83: bytearray(8192), 0x81: bytearray(1024), 0x82: bytearray(1024)}
        self._server: asyncio.base_events.Server | None = None
        self._tags = [(parse_address(a), t) for a, t in ctx.tags.by_address("s7").items() if _valid(a)]

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    def _mem(self, area: int, db: int, end: int) -> bytearray:
        if area == 0x84:
            mem = self.dbs.setdefault(db, bytearray(max(1024, end)))
        else:
            mem = self.areas.setdefault(area, bytearray(max(1024, end)))
        if len(mem) < end:
            mem.extend(bytes(end - len(mem)))
        return mem

    def _sync_tags(self) -> None:
        for addr, tag in self._tags:
            data = encode_value(addr, self.ctx.tags.get(tag.name), tag.type)
            mem = self._mem(addr.area, addr.db, addr.byte + len(data))
            if addr.is_bit:
                mem[addr.byte] = (mem[addr.byte] & ~(1 << addr.bit)) | ((1 << addr.bit) if data[0] else 0)
            else:
                mem[addr.byte:addr.byte + len(data)] = data

    def _write_back(self, area: int, db: int, start: int, length: int) -> None:
        for addr, tag in self._tags:
            if addr.area == area and addr.db == db and start <= addr.byte < start + max(length, 1):
                mem = self._mem(area, db, addr.byte + max(addr.size, 1))
                if addr.is_bit:
                    self.ctx.tags.set(tag.name, bool(mem[addr.byte] >> addr.bit & 1))
                else:
                    self.ctx.tags.set(tag.name, decode_value(addr, bytes(mem[addr.byte:addr.byte + addr.size]),
                                                             tag.type))

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        try:
            frame = await read_tpkt(reader)
            if len(frame) < 2 or frame[1] != 0xE0:
                self.ctx.observe("malformed", src)
                return
            src_ref = frame[4:6]
            params = frame[7:]
            cc = bytearray([0x00, 0xD0, 0x00, 0x01]) + src_ref + b"\x00" + params
            cc[0] = len(cc) - 1
            writer.write(tpkt(bytes(cc)))
            await writer.drain()
            self.ctx.observe("connect", src)
            while True:
                frame = await read_tpkt(reader)
                if frame[:3] != COTP_DT or len(frame) < 13 or frame[3] != 0x32:
                    self.ctx.observe("malformed", src)
                    continue
                response = self._process(frame[3:], src)
                if response:
                    writer.write(tpkt(COTP_DT + response))
                    await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ProtocolError):
            pass
        finally:
            await close_writer(writer)

    def _process(self, pdu: bytes, src: str) -> bytes | None:
        rosctr = pdu[1]
        pdu_ref = struct.unpack(">H", pdu[4:6])[0]
        plen, dlen = struct.unpack(">HH", pdu[6:10])
        param = pdu[10:10 + plen]
        data = pdu[10 + plen:10 + plen + dlen]
        if rosctr == 1 and param:
            fn = param[0]
            if fn == 0xF0:
                self.ctx.observe("setup_communication", src)
                self.pdu_size = min(struct.unpack(">H", param[6:8])[0], 960)
                return s7_header(3, pdu_ref, struct.pack(">BBHHH", 0xF0, 0, 1, 1, self.pdu_size), b"")
            if fn == 0x04:
                self.ctx.observe("read_var", src)
                return self._read(pdu_ref, param)
            if fn == 0x05:
                self.ctx.observe("write_var", src)
                return self._write(pdu_ref, param, data)
            if fn == 0x29:
                self.ctx.observe("cpu_stop", src)
                self.running = False
                self.ctx.log("warning", "s7.cpu_stopped", f"CPU of '{self.ctx.name}' set to STOP by {src}")
                return s7_header(3, pdu_ref, b"\x29", b"")
            if fn == 0x28:
                self.ctx.observe("cpu_start", src)
                self.running = True
                return s7_header(3, pdu_ref, b"\x28", b"")
            self.ctx.observe("unknown_function", src)
            return s7_header(2, pdu_ref, b"", b"", error=0x8104)
        if rosctr == 7 and len(param) >= 8:
            group, sub, seq = param[5] & 0x0F, param[6], param[7]
            if group == 4 and sub == 0x01:
                self.ctx.observe("read_szl", src)
                return self._szl(pdu_ref, seq, data)
            if group == 3 and sub == 0x01:
                self.ctx.observe("list_blocks", src)
                body = b"".join(struct.pack(">BBH", 0x30, t, n) for t, n in
                                ((0x38, 4), (0x41, len(self.dbs) or 1), (0x43, 12), (0x45, 3)))
                return self._userdata_resp(pdu_ref, 0x83, sub, seq, body)
            if group == 7 and sub == 0x01:
                self.ctx.observe("read_clock", src)
                return self._userdata_resp(pdu_ref, 0x87, sub, seq, _bcd_time())
            self.ctx.observe("unknown_userdata", src)
            return self._userdata_resp(pdu_ref, 0x80 | group, sub, seq, b"", error=0xD401)
        self.ctx.observe("unknown_function", src)
        return None

    def _userdata_resp(self, pdu_ref: int, group: int, sub: int, seq: int, body: bytes, error: int = 0) -> bytes:
        param = bytes([0x00, 0x01, 0x12, 0x08, 0x12, group, sub, seq, 0x00, 0x00]) + struct.pack(">H", error)
        data = (bytes([0xFF, 0x09]) + struct.pack(">H", len(body)) + body) if not error else b"\x0a\x00\x00\x00"
        return s7_header(7, pdu_ref, param, data)

    def _szl(self, pdu_ref: int, seq: int, data: bytes) -> bytes:
        szl_id, index = (struct.unpack(">HH", data[4:8]) if len(data) >= 8 else (0x0011, 0))
        if szl_id in (0x0011, 0x0111):
            rec = struct.pack(">H", 1) + self.order_code.encode()[:20].ljust(20) + b"\x00\x00\x00\x01\x00\x00"
            records = [rec]
        elif szl_id == 0x001C:
            rec = struct.pack(">H", 1) + self.module_name.encode()[:32].ljust(32, b"\x00")
            records = [rec]
        else:
            records = [struct.pack(">H", index) + b"\x00" * 26]
        rec_len = len(records[0])
        body = struct.pack(">HHHH", szl_id, index, rec_len, len(records)) + b"".join(records)
        return self._userdata_resp(pdu_ref, 0x84, 0x01, seq, body)

    def _items(self, param: bytes) -> list[tuple[S7Address, int, int]]:
        count = param[1]
        items = []
        pos = 2
        for _ in range(count):
            spec = param[pos:pos + 12]
            pos += 12
            _, _, _, transport, length, db, area = struct.unpack(">BBBBHHB", spec[:9])
            start = int.from_bytes(spec[9:12], "big")
            items.append((S7Address(area, db, start // 8, start % 8, 0 if transport == 1 else 1), transport, length))
        return items

    def _read(self, pdu_ref: int, param: bytes) -> bytes:
        self._sync_tags()
        items = self._items(param)
        out = bytearray()
        for i, (addr, transport, length) in enumerate(items):
            if transport == 1:
                mem = self._mem(addr.area, addr.db, addr.byte + 1)
                chunk = bytes([mem[addr.byte] >> addr.bit & 1])
                out += bytes([0xFF, 0x03]) + struct.pack(">H", 1) + chunk
            else:
                mem = self._mem(addr.area, addr.db, addr.byte + length)
                chunk = bytes(mem[addr.byte:addr.byte + length])
                out += bytes([0xFF, 0x04]) + struct.pack(">H", length * 8) + chunk
            if len(chunk) % 2 and i < len(items) - 1:
                out += b"\x00"
        return s7_header(3, pdu_ref, bytes([0x04, len(items)]), bytes(out))

    def _write(self, pdu_ref: int, param: bytes, data: bytes) -> bytes:
        items = self._items(param)
        pos = 0
        codes = bytearray()
        for i, (addr, transport, _length) in enumerate(items):
            _rc, tsize, blen = struct.unpack(">BBH", data[pos:pos + 4])
            pos += 4
            nbytes = 1 if tsize == 0x03 else (blen + 7) // 8 if tsize == 0x04 else blen
            chunk = data[pos:pos + nbytes]
            pos += nbytes + (1 if nbytes % 2 and i < len(items) - 1 else 0)
            mem = self._mem(addr.area, addr.db, addr.byte + max(nbytes, 1))
            if transport == 1:
                mem[addr.byte] = (mem[addr.byte] & ~(1 << addr.bit)) | ((chunk[0] & 1) << addr.bit)
            else:
                mem[addr.byte:addr.byte + nbytes] = chunk
            self._write_back(addr.area, addr.db, addr.byte, nbytes)
            codes.append(0xFF)
        return s7_header(3, pdu_ref, bytes([0x05, len(items)]), bytes(codes))


def _valid(addr: str) -> bool:
    try:
        parse_address(addr)
        return True
    except ValueError:
        return False


def _bcd(n: int) -> int:
    return ((n // 10) << 4) | (n % 10)


def _bcd_time() -> bytes:
    t = time.gmtime()
    return bytes([0x00, 0x19, _bcd(t.tm_year % 100), _bcd(t.tm_mon), _bcd(t.tm_mday), _bcd(t.tm_hour),
                  _bcd(t.tm_min), _bcd(t.tm_sec), 0x00, (t.tm_wday + 2) % 7 or 7])


# ----------------------------------------------------------------------------------------------- client


class S7Client(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = flow.target_port or int(flow.target_params.get("port", 102))
        self.rack = int(flow.target_params.get("rack", 0))
        self.slot = int(flow.target_params.get("slot", 1))
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._ref = random.Random(flow.seed).randint(1, 0x7FFF)
        self._rng = random.Random(flow.seed + 7)
        self._tag_types = {k.upper(): t.type for t in flow.target_tags for p, k in t.addresses.items() if p == "s7"}
        self._lock = asyncio.Lock()

    @property
    def connected(self) -> bool:
        return self._writer is not None and not self._writer.is_closing()

    async def connect(self) -> None:
        self._reader, self._writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        dst_tsap = bytes([0x01, (self.rack << 5) | self.slot])
        params = b"\xc1\x02\x01\x00" + b"\xc2\x02" + dst_tsap + b"\xc0\x01\x0a"
        cr = bytes([6 + len(params), 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00]) + params
        self._writer.write(tpkt(cr))
        await self._writer.drain()
        resp = await asyncio.wait_for(read_tpkt(self._reader), self.timeout)
        if len(resp) < 2 or resp[1] != 0xD0:
            raise ProtocolError("COTP connection refused by the PLC (check rack/slot)")
        setup = s7_header(1, self._next_ref(), struct.pack(">BBHHH", 0xF0, 0, 1, 1, 480), b"")
        await self._exchange(setup)

    async def close(self) -> None:
        await close_writer(self._writer)
        self._reader = self._writer = None

    def _next_ref(self) -> int:
        self._ref = (self._ref % 0xFFFF) + 1
        return self._ref

    async def _exchange(self, pdu: bytes) -> tuple[int, bytes, bytes]:
        assert self._reader and self._writer
        self._writer.write(tpkt(COTP_DT + pdu))
        await self._writer.drain()
        frame = await read_tpkt(self._reader)
        if frame[:3] != COTP_DT or len(frame) < 13 or frame[3] != 0x32:
            raise ProtocolError("Unexpected response frame")
        s7 = frame[3:]
        rosctr = s7[1]
        plen, dlen = struct.unpack(">HH", s7[6:10])
        hdr = 12 if rosctr in (2, 3) else 10
        if rosctr in (2, 3):
            err = struct.unpack(">H", s7[10:12])[0]
            if err:
                raise ExceptionResponse(f"S7 error 0x{err:04x}")
        return rosctr, s7[hdr:hdr + plen], s7[hdr + plen:hdr + plen + dlen]

    def _type(self, item: str) -> TagType | None:
        return self._tag_types.get(item.upper().replace(" ", ""))

    async def _read(self, items: list[str]) -> list[Any]:
        addrs = [parse_address(i) for i in items]
        param = bytes([0x04, len(addrs)]) + b"".join(_item_spec(a) for a in addrs)
        _, _, data = await self._exchange(s7_header(1, self._next_ref(), param, b""))
        values = []
        pos = 0
        for i, a in enumerate(addrs):
            rc, tsize, blen = struct.unpack(">BBH", data[pos:pos + 4])
            if rc != 0xFF:
                raise ExceptionResponse(f"Item {items[i]} return code 0x{rc:02x}")
            nbytes = 1 if tsize == 0x03 else (blen + 7) // 8
            values.append(decode_value(a, data[pos + 4:pos + 4 + nbytes], self._type(items[i])))
            pos += 4 + nbytes + (1 if nbytes % 2 and i < len(addrs) - 1 else 0)
        return values

    async def _write(self, item: str, value: Any) -> None:
        addr = parse_address(item)
        raw = encode_value(addr, value, self._type(item))
        param = bytes([0x05, 1]) + _item_spec(addr, len(raw))
        tsize, blen = (0x03, 1) if addr.is_bit else (0x04, len(raw) * 8)
        data = bytes([0x00, tsize]) + struct.pack(">H", blen) + raw
        _, _, resp = await self._exchange(s7_header(1, self._next_ref(), param, data))
        if not resp or resp[0] != 0xFF:
            raise ExceptionResponse(f"Write to {item} rejected (0x{resp[0] if resp else 0:02x})")

    async def _userdata(self, group: int, sub: int, data: bytes) -> bytes:
        param = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x40 | group, sub, 0x00])
        _, rparam, rdata = await self._exchange(s7_header(7, self._next_ref(), param, data))
        if len(rparam) >= 12 and struct.unpack(">H", rparam[10:12])[0]:
            raise ExceptionResponse(f"Userdata error 0x{struct.unpack('>H', rparam[10:12])[0]:04x}")
        return rdata

    async def _run(self, step: OperationStep) -> Any:
        if not self.connected:
            await self.connect()
        p = step.params
        match step.op:
            case "read_var":
                return await self._read(list(p.get("items") or ["DB1.DBD0", "DB1.DBD4", "DB1.DBW12"]))
            case "write_var":
                item = str(p.get("item", "DB1.DBW12"))
                value = p.get("value")
                if value is None:
                    value = round(self._rng.uniform(0, 100), 2) if self._type(item) == TagType.FLOAT32 \
                        else self._rng.randint(0, 100)
                await self._write(item, value)
                return value
            case "read_szl":
                szl = int(str(p.get("szl_id", "0x0011")), 0)
                return len(await self._userdata(4, 0x01, bytes([0xFF, 0x09, 0x00, 0x04]) + struct.pack(">HH", szl, 0)))
            case "list_blocks":
                return len(await self._userdata(3, 0x01, b"\x0a\x00\x00\x00"))
            case "read_clock":
                return len(await self._userdata(7, 0x01, b"\x0a\x00\x00\x00"))
            case "cpu_stop":
                await self._exchange(s7_header(1, self._next_ref(), b"\x29\x00\x00\x00\x00\x00\x09P_PROGRAM", b""))
                return "STOP"
            case "cpu_start":
                await self._exchange(s7_header(1, self._next_ref(),
                                               b"\x28\x00\x00\x00\x00\x00\x00\xfd\x00\x00\x09P_PROGRAM", b""))
                return "RUN"
            case "connect_only":
                await self.close()
                await self.connect()
                return None
        raise ValueError(f"Unsupported S7 operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        async with self._lock:
            result = await timed(lambda: self._run(step), self.timeout)
            if not result.ok and result.error and result.error.value != "exception_response":
                await self.close()
            return result


_ITEMS = {"type": "array", "items": {"type": "string"}, "title": "Addresses", "default": ["DB1.DBD0", "DB1.DBW12"]}


class S7Plugin(ProtocolPlugin):
    name = "s7"
    display_name = "S7comm"
    description = "Siemens S7 communication (classic S7comm, PUT/GET) over ISO-on-TCP, port 102."
    default_port = 102
    observed_as = {"setup_communication": "connect_only"}
    server_params_schema = {"type": "object", "properties": {
        "rack": {"type": "integer", "default": 0, "title": "Rack"},
        "slot": {"type": "integer", "default": 1, "title": "Slot"},
        "order_code": {"type": "string", "default": "6ES7 516-3AN02-0AB0", "title": "Order code (SZL)"},
        "port": {"type": "integer", "default": 102, "title": "TCP port"}}}
    operations = [
        OperationSpec("read_var", OperationCategory.READ, "Read variables (DB, M, I, Q)", {"properties": {"items": _ITEMS}}),
        OperationSpec("write_var", OperationCategory.WRITE, "Write a variable", {"properties": {
            "item": {"type": "string", "default": "DB1.DBW12", "title": "Address"},
            "value": {"type": "number", "title": "Value (empty = random)"}}}),
        OperationSpec("read_szl", OperationCategory.DISCOVERY, "Read system status list (module identification)",
                      {"properties": {"szl_id": {"type": "string", "default": "0x0011", "title": "SZL ID"}}}),
        OperationSpec("list_blocks", OperationCategory.ENGINEERING, "List program blocks"),
        OperationSpec("read_clock", OperationCategory.DIAGNOSTIC, "Read the CPU clock"),
        OperationSpec("connect_only", OperationCategory.SESSION, "Open a new connection (COTP + setup)"),
        OperationSpec("cpu_stop", OperationCategory.CONTROL, "Set the CPU to STOP", dangerous=True),
        OperationSpec("cpu_start", OperationCategory.CONTROL, "Set the CPU to RUN (warm restart)", dangerous=True),
    ]
    presets = [
        PresetSpec("hmi_polling", "HMI polling (500 ms)", "Reads process values twice per second.",
                   TrafficPattern(interval_ms=500, jitter_ms=25, operations=[
                       OperationStep(op="read_var", params={"items": ["DB1.DBD0", "DB1.DBD4", "DB1.DBD8",
                                                                      "DB1.DBX14.0", "DB1.DBW16"]})])),
        PresetSpec("setpoint_changes", "Setpoint changes", "Occasional writes of the setpoint (about 2/min).",
                   TrafficPattern(type="poisson", rate_per_min=2, operations=[
                       OperationStep(op="write_var", params={"item": "DB1.DBW12"})])),
        PresetSpec("engineering_session", "Engineering session", "Diagnostics, block listing and a few writes.",
                   TrafficPattern(type="poisson", rate_per_min=6, order="random", operations=[
                       OperationStep(op="read_szl", weight=2), OperationStep(op="list_blocks", weight=2),
                       OperationStep(op="read_clock", weight=1),
                       OperationStep(op="write_var", params={"item": "DB1.DBW12"}, weight=1)])),
        PresetSpec("asset_inventory", "Asset inventory", "Module identification every 60 s.",
                   TrafficPattern(interval_ms=60000, operations=[OperationStep(op="read_szl")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return S7Server(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return S7Client(ctx, flow)
