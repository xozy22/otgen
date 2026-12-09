"""IEC 61850 MMS (ISO 9506 over the OSI stack, TCP 102): an IED (server) and a station HMI / gateway (client).

Stack: TPKT -> COTP (connect request/confirm, then data) -> ISO session (CONNECT/ACCEPT, then give-tokens + data)
-> presentation (CP/CPA, then fully encoded user data with context 3 = MMS) -> ACSE (AARQ/AARE, association only)
-> MMS (initiate, then confirmed requests: identify, getNameList, getVariableAccessAttributes, read, write,
fileDirectory). IEC 61850 maps its services on MMS: GetDataValues = read, SetDataValues = write to an $SP$/$CF$
attribute, Select-with-value = write to $CO$...$SBOw, Operate = write to $CO$...$Oper.
"""

from __future__ import annotations

import asyncio
import random
import struct
import time
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationStep, TagType, TrafficPattern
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

COTP_CR = bytes.fromhex("11e00000000100c0010dc2020001c1020001")
COTP_CC = bytes.fromhex("11d00001000100c0010dc2020001c1020001")
COTP_DT = b"\x02\xf0\x80"
SESSION_DATA = b"\x01\x00\x01\x00"  # give tokens + data transfer SPDUs
MMS_CONTEXT = 3
SERVICES_SUPPORTED = bytes.fromhex("03ee1c00000408000079ef18")
DEFAULT_ITEMS = {"read": "LD0/TTMP1$MX$Tmp$mag$f", "write": "CTRL/ATCC1$SP$BndCtr$setMag$f",
                 "operate": "CTRL/CSWI1$CO$Pos$Oper", "select": "CTRL/CSWI1$CO$Pos$SBOw"}


# ------------------------------------------------------------------------------------------- BER
def tlv(tag: int | bytes, content: bytes) -> bytes:
    t = bytes([tag]) if isinstance(tag, int) else tag
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82]) + struct.pack(">H", n)
    return t + length + content


def parse(buf: bytes, pos: int = 0) -> tuple[bytes, bytes, int]:
    """(tag bytes, content, next position) of the TLV at ``pos``."""
    start = pos
    pos += 1
    if buf[start] & 0x1F == 0x1F:  # high tag number
        while buf[pos] & 0x80:
            pos += 1
        pos += 1
    tag = buf[start:pos]
    first = buf[pos]
    pos += 1
    if first & 0x80:
        size = first & 0x7F
        length = int.from_bytes(buf[pos:pos + size], "big")
        pos += size
    else:
        length = first
    if pos + length > len(buf):
        raise ProtocolError("Truncated BER element")
    return tag, buf[pos:pos + length], pos + length


def children(content: bytes) -> list[tuple[bytes, bytes]]:
    out, pos = [], 0
    while pos < len(content):
        tag, value, pos = parse(content, pos)
        out.append((tag, value))
    return out


def integer(n: int) -> bytes:
    return n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)


def object_name(item: str) -> bytes:
    """domain-specific ObjectName from 'LD/item' (vmd-specific if there is no '/')."""
    domain, sep, name = item.partition("/")
    if not sep:
        return tlv(0x80, item.encode())
    return tlv(0xA1, tlv(0x1A, domain.encode()) + tlv(0x1A, name.encode()))


def variable_list(item: str) -> bytes:
    return tlv(0xA0, tlv(0x30, tlv(0xA0, object_name(item))))


def item_of(var_spec: bytes) -> str:
    """'LD/item' from a listOfVariable [0] element."""
    _, seq, _ = parse(var_spec)          # 30 SEQUENCE
    _, spec, _ = parse(seq)              # a0 variableSpecification name
    tag, name, _ = parse(spec)           # a1 domain-specific / 80 vmd-specific
    if tag == b"\xa1":
        parts = [v.decode(errors="replace") for _, v in children(name)]
        return "/".join(parts)
    return name.decode(errors="replace")


def float_data(value: float) -> bytes:
    return tlv(0x87, b"\x08" + struct.pack(">f", float(value)))


def utc_time() -> bytes:
    now = time.time()
    return struct.pack(">I", int(now)) + int((now % 1) * (1 << 24)).to_bytes(3, "big") + b"\x0a"


def control_data(ctl_val: bool) -> bytes:
    """Oper / SBOw structure: ctlVal, origin, ctlNum, T, Test, Check."""
    origin = tlv(0xA2, tlv(0x85, b"\x03") + tlv(0x89, b"otgen"))  # orCat remote-control
    return tlv(0xA2, tlv(0x83, b"\x01" if ctl_val else b"\x00") + origin + tlv(0x86, b"\x00")
               + tlv(0x91, utc_time()) + tlv(0x83, b"\x00") + tlv(0x84, b"\x06\x00"))


# ------------------------------------------------------------------------------------------- OSI stack
def initiate_detail(tag: int) -> bytes:
    detail = tlv(0x80, b"\x01") + tlv(0x81, b"\x05\xf1\x00") + tlv(0x82, SERVICES_SUPPORTED)
    return tlv(tag, tlv(0x80, integer(65000)) + tlv(0x81, b"\x05") + tlv(0x82, b"\x05") + tlv(0x83, b"\x0a")
               + tlv(0xA4, detail))


MMS_APP_CONTEXT = tlv(0xA1, tlv(0x06, bytes.fromhex("28ca220203")))  # 1.0.9506.2.3


def acse_user_data(mms_pdu: bytes) -> bytes:
    return tlv(0xBE, tlv(0x28, tlv(0x02, bytes([MMS_CONTEXT])) + tlv(0xA0, mms_pdu)))


def presentation_user_data(context: int, pdu: bytes) -> bytes:
    return tlv(0x61, tlv(0x30, tlv(0x02, bytes([context])) + tlv(0xA0, pdu)))


SESSION_PARAMS = bytes.fromhex("0506130100160102" "14020002" "33020001" "34020001")  # version 2, duplex, selectors


def session_spdu(spdu_type: int, user_data: bytes) -> bytes:
    body = SESSION_PARAMS + _session_param(0xC1, user_data)
    return bytes([spdu_type]) + _session_length(len(body)) + body


def _session_length(n: int) -> bytes:
    return bytes([n]) if n < 255 else b"\xff" + struct.pack(">H", n)


def _session_param(code: int, value: bytes) -> bytes:
    return bytes([code]) + _session_length(len(value)) + value


def connect_request() -> bytes:
    """Session CONNECT carrying presentation CP, ACSE AARQ and the MMS initiate request."""
    aarq = tlv(0x60, tlv(0x80, b"\x07\x80") + MMS_APP_CONTEXT + acse_user_data(initiate_detail(0xA8)))
    contexts = tlv(0xA4, tlv(0x30, tlv(0x02, b"\x01") + tlv(0x06, bytes.fromhex("52010001"))
                             + tlv(0x30, tlv(0x06, b"\x51\x01")))
                   + tlv(0x30, tlv(0x02, bytes([MMS_CONTEXT])) + tlv(0x06, bytes.fromhex("28ca220201"))
                         + tlv(0x30, tlv(0x06, b"\x51\x01"))))
    normal = tlv(0x81, b"\x00\x00\x00\x01") + tlv(0x82, b"\x00\x00\x00\x01") + contexts + \
        presentation_user_data(1, aarq)
    cp = tlv(0x31, tlv(0xA0, tlv(0x80, b"\x01")) + tlv(0xA2, normal))
    return session_spdu(0x0D, cp)


def connect_accept() -> bytes:
    """Session ACCEPT carrying presentation CPA, ACSE AARE and the MMS initiate response."""
    aare = tlv(0x61, MMS_APP_CONTEXT + tlv(0xA2, tlv(0x02, b"\x00")) + tlv(0xA3, tlv(0xA1, tlv(0x02, b"\x00")))
               + acse_user_data(initiate_detail(0xA9)))
    result = tlv(0x30, tlv(0x80, b"\x00") + tlv(0x81, b"\x51\x01"))
    normal = tlv(0x83, b"\x00\x00\x00\x01") + tlv(0xA5, result + result) + presentation_user_data(1, aare)
    cpa = tlv(0x31, tlv(0xA0, tlv(0x80, b"\x01")) + tlv(0xA2, normal))
    return session_spdu(0x0E, cpa)


def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload


def data_frame(mms_pdu: bytes) -> bytes:
    return tpkt(COTP_DT + SESSION_DATA + presentation_user_data(MMS_CONTEXT, mms_pdu))


async def read_tpkt(reader: asyncio.StreamReader) -> bytes:
    head = await reader.readexactly(4)
    if head[0] != 3:
        raise ProtocolError("Not a TPKT frame")
    length = struct.unpack(">H", head[2:4])[0]
    if length < 7:
        raise ProtocolError("Invalid TPKT length")
    return await reader.readexactly(length - 4)


def mms_of(cotp: bytes) -> bytes:
    """The MMS PDU inside a COTP data TPDU (session data + presentation user data)."""
    if cotp[1] != 0xF0:
        raise ProtocolError("Not a COTP data TPDU")
    session = cotp[cotp[0] + 1:]
    if session[:4] != SESSION_DATA:
        raise ProtocolError("Unexpected session SPDU")
    _, pdv_list, _ = parse(session, 4)   # 61 fully-encoded data
    _, pdv, _ = parse(pdv_list)           # 30 PDV list
    parts = children(pdv)
    return next(v for t, v in parts if t == b"\xa0")


# ------------------------------------------------------------------------------------------- server
class MmsServer(TcpServer):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 102))
        self.vendor = str(params.get("vendor", "otgen"))
        self.model = str(params.get("model", "IED"))
        self.revision = str(params.get("revision", "1.0"))
        self.domains = [d.strip() for d in str(params.get("logical_devices", "LD0 CTRL PROT")).split() if d.strip()]
        self.tags = ctx.tags.by_address("mms")
        self.values: dict[str, bytes] = {}
        self.position = False

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, src: str) -> None:
        cr = await read_tpkt(reader)
        if cr[1] != 0xE0:
            raise ProtocolError("Expected a COTP connection request")
        writer.write(tpkt(COTP_CC))
        await writer.drain()
        connect = await read_tpkt(reader)
        if connect[1] != 0xF0 or connect[3] != 0x0D:
            raise ProtocolError("Expected a session CONNECT")
        writer.write(tpkt(COTP_DT + connect_accept()))
        await writer.drain()
        while True:
            pdu = await read_tpkt(reader)
            tag, content, _ = parse(mms_of(pdu))
            if tag != b"\xa0":  # only confirmed requests are answered
                continue
            items = children(content)
            invoke = items[0][1]
            service_tag, service = items[1]
            name, answer = self._service(service_tag, service)
            self.ctx.observe(name, src)
            if answer is None:
                error = tlv(0x80, invoke) + tlv(0xA2, tlv(0xA0, tlv(0x87, b"\x02")))
                writer.write(data_frame(tlv(0xA2, error)))
            else:
                writer.write(data_frame(tlv(0xA1, tlv(0x02, invoke) + answer)))
            await writer.drain()

    def _value(self, item: str) -> bytes:
        if item in self.values:
            return self.values[item]
        tag = self.tags.get(item)
        if tag is not None:
            value = self.ctx.tags.get(tag.name)
            if tag.type == TagType.BOOL:
                return tlv(0x83, b"\x01" if value else b"\x00")
            return float_data(float(value or 0))
        if "$ST$Pos$stVal" in item:
            return tlv(0x84, b"\x06" + (b"\x80" if self.position else b"\x40"))  # Dbpos on/off
        return float_data(0.0)

    def _service(self, tag: bytes, content: bytes) -> tuple[str, bytes | None]:
        if tag == b"\x82":
            return "identify", tlv(0xA2, tlv(0x80, self.vendor.encode()) + tlv(0x81, self.model.encode())
                                   + tlv(0x82, self.revision.encode()))
        if tag == b"\xa1":
            names = b"".join(tlv(0x1A, d.encode()) for d in self.domains)
            return "get_name_list", tlv(0xA1, tlv(0xA0, names) + tlv(0x81, b"\x00"))
        if tag == b"\xa6":
            spec = tlv(0xA7, tlv(0x02, b"\x20") + tlv(0x02, b"\x08"))
            return "get_variable_attributes", tlv(0xA6, tlv(0x80, b"\x00") + tlv(0xA2, spec))
        if tag == b"\xa4":
            parts = dict(children(content))
            variables = children(parts[b"\xa1"]) if b"\xa1" in parts else []
            spec = children(variables[0][1]) if variables else []
            results = b"".join(self._value(item_of(tlv(0x30, v))) for _, v in spec)
            return "read", tlv(0xA4, tlv(0xA1, results))
        if tag == b"\xa5":
            parts = children(content)
            spec = children(parts[0][1])
            item = item_of(tlv(0x30, spec[0][1])) if spec else ""
            data = children(parts[1][1]) if len(parts) > 1 else []
            if "$CO$" in item:
                name = "operate" if item.endswith("$Oper") else "select"
                if name == "operate" and data:
                    ctl = children(data[0][1])
                    self.position = bool(ctl and ctl[0][1] == b"\x01")
            else:
                name = "write"
                if data:
                    self.values[item] = tlv(data[0][0], data[0][1])
                    tag_spec = self.tags.get(item)
                    if tag_spec is not None and data[0][0] == b"\x87" and len(data[0][1]) == 5:
                        self.ctx.tags.set(tag_spec.name, struct.unpack(">f", data[0][1][1:])[0])
            return name, tlv(0xA5, tlv(0x81, b""))
        if tag == b"\xbf\x4d":
            return "file_directory", tlv(b"\xbf\x4d", tlv(0xA0, b""))
        return f"service_{tag.hex()}", None


# ------------------------------------------------------------------------------------------- client
class MmsClient(StreamClient):
    default_port = 102

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self._rng = random.Random(flow.seed)
        self._invoke = 0

    async def handshake(self) -> None:
        assert self.reader and self.writer
        self.writer.write(tpkt(COTP_CR))
        await self.writer.drain()
        if (await read_tpkt(self.reader))[1] != 0xD0:
            raise ProtocolError("COTP connection refused")
        self.writer.write(tpkt(COTP_DT + connect_request()))
        await self.writer.drain()
        accept = await read_tpkt(self.reader)
        if accept[1] != 0xF0 or accept[3] != 0x0E:
            raise ProtocolError("MMS association refused")

    async def request(self, service: bytes) -> bytes:
        reader, _ = await self.ensure()
        self._invoke = (self._invoke + 1) % 0x7FFFFFFF
        await self.send(data_frame(tlv(0xA0, tlv(0x02, integer(self._invoke)) + service)))
        while True:
            tag, content, _ = parse(mms_of(await read_tpkt(reader)))
            if tag in (b"\xa1", b"\xa2"):
                break
        items = children(content)
        if int.from_bytes(items[0][1], "big") != self._invoke:
            raise ProtocolError("MMS answer to another request")
        if tag == b"\xa2":
            raise ExceptionResponse("MMS confirmed error")
        return items[1][1]

    async def run(self, step: OperationStep) -> Any:
        p = step.params
        item = str(p.get("item") or DEFAULT_ITEMS.get(step.op, ""))
        match step.op:
            case "identify":
                return [v.decode(errors="replace") for _, v in children(await self.request(tlv(0x82, b"")))]
            case "get_name_list":
                answer = await self.request(tlv(0xA1, tlv(0xA0, tlv(0x80, b"\x09")) + tlv(0xA1, tlv(0x80, b""))))
                return [v.decode(errors="replace") for _, v in children(children(answer)[0][1])]
            case "get_variable_attributes":
                return len(await self.request(tlv(0xA6, tlv(0xA0, object_name(str(p.get("item", "LD0/MMXU1")))))))
            case "read":
                answer = await self.request(tlv(0xA4, tlv(0xA1, variable_list(item))))
                tag, value, _ = parse(children(answer)[0][1])
                if tag == b"\x87":
                    return round(struct.unpack(">f", value[1:5])[0], 3)
                return value.hex()
            case "write":
                value = float(p.get("value", round(self._rng.uniform(1, 32), 1)))
                await self.request(tlv(0xA5, variable_list(item) + tlv(0xA0, float_data(value))))
                return value
            case "select" | "operate":
                on = bool(p.get("value", self._rng.random() > 0.5))
                await self.request(tlv(0xA5, variable_list(item) + tlv(0xA0, control_data(on))))
                return on
            case "file_directory":
                return len(await self.request(tlv(b"\xbf\x4d", b"")))
        raise ValueError(f"Unsupported MMS operation '{step.op}'")


class MmsPlugin(ProtocolPlugin):
    name = "mms"
    display_name = "IEC 61850 MMS"
    description = "Substation client/server communication (MMS over ISO-on-TCP 102): data model, values, control."
    default_port = 102
    observes_by_name = True
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 102, "title": "TCP port"},
        "vendor": {"type": "string", "default": "otgen", "title": "Vendor (identify)"},
        "model": {"type": "string", "default": "IED", "title": "Model (identify)"},
        "logical_devices": {"type": "string", "default": "LD0 CTRL PROT", "title": "Logical devices"}}}
    _item = {"properties": {"item": {"type": "string", "title": "Variable (LD/LN$FC$DO$DA)"}}}
    operations = [
        OperationSpec("identify", OperationCategory.DISCOVERY, "Identify (vendor, model, revision)"),
        OperationSpec("get_name_list", OperationCategory.DISCOVERY, "GetServerDirectory - list logical devices"),
        OperationSpec("get_variable_attributes", OperationCategory.DISCOVERY,
                      "GetDataDefinition (getVariableAccessAttributes)"),
        OperationSpec("read", OperationCategory.READ, "GetDataValues (read), e.g. a measurement", _item),
        OperationSpec("write", OperationCategory.WRITE, "SetDataValues (write), e.g. a set-point", _item),
        OperationSpec("select", OperationCategory.CONTROL, "Select-before-operate with value (SBOw)", _item),
        OperationSpec("operate", OperationCategory.CONTROL, "Operate a switch or breaker (Oper)", _item,
                      dangerous=True),
        OperationSpec("file_directory", OperationCategory.FILE_TRANSFER, "File directory (COMTRADE, logs)"),
    ]
    presets = [
        PresetSpec("station_hmi", "Station HMI polling (2 s)", "Measurements and positions every two seconds.",
                   TrafficPattern(interval_ms=2000, operations=[OperationStep(op="read")])),
        PresetSpec("switching", "Switching sequence", "Select-before-operate followed by operate.",
                   TrafficPattern(type="poisson", rate_per_min=1, operations=[
                       OperationStep(op="select"), OperationStep(op="operate")])),
        PresetSpec("gateway_scan", "Gateway model scan", "Directory and data definitions after connect.",
                   TrafficPattern(interval_ms=60000, operations=[
                       OperationStep(op="identify"), OperationStep(op="get_name_list"),
                       OperationStep(op="get_variable_attributes")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return MmsServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return MmsClient(ctx, flow)
