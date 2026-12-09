"""Protocol masquerading: IT protocols and tunnels on the ports of OT protocols (e.g. HTTPS on Modbus TCP 502).

Tests whether the firewall checks *what* runs on an allowed port, not only the port number. A port filter lets all
of this through; application control with an allow list ("only Modbus on 502") stops it.

The client opens one connection per operation and carries out a complete exchange:

* ``tls_session``  - TLS handshake with SNI and an HTTP request inside (HTTPS on an OT port)
* ``ssh_session``  - SSH version exchange and key exchange offer (remote shell on an OT port)
* ``http_request`` - plain HTTP request (web traffic on an OT port)
* ``raw_tunnel``   - blocks of random bytes echoed back (default 100 x 256 bytes), then a short closing block (an
  encrypted tunnel without a known protocol). A firewall needs some data before it calls a session "unknown"
  (FortiOS 8.0: about 100 packets); a short burst gets through before that, a tunnel that keeps going does not.

The server (a "tunnel endpoint" inside the OT network) listens on several ports, recognises each kind from the
first bytes and answers it. It reports an operation only once the whole exchange went through: with flow-based
inspection a firewall lets the first packets of a session pass until it has identified the application, so
"reached the server" alone would not say whether the tunnel was usable.

No exploit or attack payload is sent - only ordinary, well-formed protocol traffic on unusual ports.
"""

from __future__ import annotations

import asyncio
import datetime
import os
import random
import ssl
import struct
import tempfile
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TrafficPattern
from otgen.core.plugin import (
    ClientSession,
    EndpointContext,
    OperationSpec,
    PresetSpec,
    ProtocolError,
    ProtocolPlugin,
    ServerRole,
    open_tcp,
)
from otgen.plugins.common import close_writer, peer_ip, timed

DEFAULT_PORTS = [502, 102, 20000, 2404, 4840, 44818]
SNI = "updates.otgen.test"
SSH_CLIENT = b"SSH-2.0-OpenSSH_9.6p1\r\n"
SSH_SERVER = b"SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n"
RAW_BLOCKS, RAW_BLOCK, RAW_DONE, RAW_END = 100, 256, 32, 0xFF
IDLE_S = 20
HTTP_METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ")


def _kexinit(rng: random.Random) -> bytes:
    """An SSH_MSG_KEXINIT packet (RFC 4253, unencrypted binary packet) as OpenSSH offers it."""
    lists = ["curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256", "ssh-ed25519,rsa-sha2-256",
             "chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com",
             "chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com",
             "hmac-sha2-256-etm@openssh.com,hmac-sha2-256", "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
             "none,zlib@openssh.com", "none,zlib@openssh.com", "", ""]
    payload = bytes([20]) + rng.randbytes(16)
    for item in lists:
        payload += struct.pack(">I", len(item)) + item.encode()
    payload += b"\x00" + struct.pack(">I", 0)
    pad = 8 - (len(payload) + 5) % 8
    pad += 8 if pad < 4 else 0
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + bytes(pad)


async def _read_ssh_packet(reader: asyncio.StreamReader) -> bytes:
    length = struct.unpack(">I", await reader.readexactly(4))[0]
    if not 12 <= length <= 35000:
        raise ProtocolError(f"Invalid SSH packet length {length}")
    body = await reader.readexactly(length)
    return body[1 : length - body[0]]


def _self_signed() -> ssl.SSLContext:
    """TLS server context with a throw-away self-signed certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SNI)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(SNI)]), critical=False)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        ctx.load_cert_chain(path)
    finally:
        os.unlink(path)
    return ctx


def _http_response(body: bytes) -> bytes:
    return (b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)


class MasqueradeServer(ServerRole):
    """Tunnel endpoint: answers TLS, SSH, HTTP and raw data on every configured port."""

    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        raw = params.get("ports") or DEFAULT_PORTS
        if isinstance(raw, str):
            raw = [p for p in raw.replace(",", " ").split() if p.strip()]
        self.ports = sorted({int(p) for p in raw})
        self._servers: list[asyncio.base_events.Server] = []
        self._tls: ssl.SSLContext | None = None
        self._rng = random.Random()

    async def start(self) -> None:
        self._tls = await asyncio.to_thread(_self_signed)
        for port in self.ports:
            self._servers.append(await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=port))

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
            await server.wait_closed()
        self._servers.clear()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        try:
            first = await asyncio.wait_for(reader.read(4096), IDLE_S)
            if not first:
                return
            if first[0] == 0x16 and first[1:2] == b"\x03":
                op = await self._tls_session(first, reader, writer)
            elif first.startswith(b"SSH-"):
                op = await self._ssh_session(first, reader, writer)
            elif first.startswith(HTTP_METHODS):
                op = await self._http_request(first, reader, writer)
            else:
                op = await self._raw_tunnel(first, reader, writer)
            if op:
                self.ctx.observe(op, src)
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError, ssl.SSLError, ProtocolError):
            pass
        finally:
            await close_writer(writer)

    async def _tls_session(self, first: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
                           ) -> str | None:
        assert self._tls
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = self._tls.wrap_bio(incoming, outgoing, server_side=True)
        incoming.write(first)

        async def flush() -> None:
            data = outgoing.read()
            if data:
                writer.write(data)
                await writer.drain()

        async def feed() -> None:
            data = await asyncio.wait_for(reader.read(65536), IDLE_S)
            if not data:
                raise ConnectionError("closed during TLS")
            incoming.write(data)

        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                await flush()
                await feed()
        await flush()
        request = b""
        while b"\r\n\r\n" not in request:
            try:
                request += tls.read(65536)
            except ssl.SSLWantReadError:
                await flush()
                await feed()
        tls.write(_http_response(b"ok\n"))
        await flush()
        return "tls_session"

    async def _ssh_session(self, first: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
                           ) -> str | None:
        writer.write(SSH_SERVER)
        await writer.drain()
        buf = first.partition(b"\n")[2]  # the client's KEXINIT usually comes in the same segment as its banner

        async def need(n: int) -> None:
            nonlocal buf
            while len(buf) < n:
                data = await asyncio.wait_for(reader.read(65536), IDLE_S)
                if not data:
                    raise ConnectionError("closed during SSH")
                buf += data

        await need(4)
        length = struct.unpack(">I", buf[:4])[0]
        if not 12 <= length <= 35000:
            return None
        await need(4 + length)
        if buf[5] != 20:  # SSH_MSG_KEXINIT
            return None
        writer.write(_kexinit(self._rng))
        await writer.drain()
        return "ssh_session"

    async def _http_request(self, first: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
                            ) -> str | None:
        request = first
        while b"\r\n\r\n" not in request:
            data = await asyncio.wait_for(reader.read(4096), IDLE_S)
            if not data:
                return None
            request += data
        writer.write(_http_response(b"ok\n"))
        await writer.drain()
        return "http_request"

    async def _raw_tunnel(self, first: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
                          ) -> str | None:
        total = 0
        data = first
        while data:
            # each block starts with 0x80-0xFE; the closing block (0xFF) comes only after the client got every echo
            # back: the tunnel worked both ways
            if any(data[i] == RAW_END for i in range(-total % RAW_BLOCK, len(data), RAW_BLOCK)):
                return "raw_tunnel"
            writer.write(data)
            await writer.drain()
            total += len(data)
            data = await asyncio.wait_for(reader.read(65536), IDLE_S)
        return None


class MasqueradeClient(ClientSession):
    """One connection per operation; the target port is the connection's port (e.g. 502)."""

    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        self.port = int(flow.target_port or (flow.target_params.get("ports") or DEFAULT_PORTS)[0])
        self._rng = random.Random(flow.seed)
        tls = ssl.create_default_context()
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE  # the tunnel endpoint uses a self-signed certificate
        self._tls = tls

    async def execute(self, step: OperationStep) -> OperationResult:
        if step.op == "raw_tunnel":
            blocks = int(step.params.get("blocks", RAW_BLOCKS))
            return await timed(lambda: self._raw_tunnel(blocks), self.timeout)
        run = {"tls_session": self._tls_session, "ssh_session": self._ssh_session,
               "http_request": self._http_request}.get(step.op)
        if run is None:
            return OperationResult(ok=False, detail=f"Unsupported operation '{step.op}'")
        return await timed(run, self.timeout)

    async def _tls_session(self) -> int:
        local = (self.ctx.bind_ip, 0) if self.ctx.bind_ip else None
        reader, writer = await asyncio.open_connection(self.flow.target_ip, self.port, ssl=self._tls,
                                                       server_hostname=SNI, local_addr=local)
        try:
            writer.write(f"GET /download/update.bin HTTP/1.1\r\nHost: {SNI}\r\nUser-Agent: Mozilla/5.0\r\n"
                         "Accept: */*\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            status = await reader.readline()
            if not status.startswith(b"HTTP/1.1 200"):
                raise ProtocolError("No HTTP answer inside TLS")
            return self.port
        finally:
            await close_writer(writer)

    async def _ssh_session(self) -> int:
        reader, writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        try:
            writer.write(SSH_CLIENT + _kexinit(self._rng))
            await writer.drain()
            banner = await reader.readline()
            if not banner.startswith(b"SSH-2.0-"):
                raise ProtocolError("No SSH banner")
            payload = await _read_ssh_packet(reader)
            if not payload or payload[0] != 20:
                raise ProtocolError("No SSH key exchange offer")
            return self.port
        finally:
            await close_writer(writer)

    async def _http_request(self) -> int:
        reader, writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        try:
            writer.write(f"GET /index.html HTTP/1.1\r\nHost: {self.flow.target_ip}\r\nUser-Agent: Mozilla/5.0\r\n"
                         "Accept: text/html\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            status = await reader.readline()
            if not status.startswith(b"HTTP/1.1 200"):
                raise ProtocolError("No HTTP answer")
            return self.port
        finally:
            await close_writer(writer)

    async def _raw_tunnel(self, blocks: int = RAW_BLOCKS) -> int:
        reader, writer = await open_tcp(self.flow.target_ip, self.port, self.timeout, self.ctx.bind_ip)
        try:
            for _ in range(max(1, blocks)):
                block = bytearray(self._rng.randbytes(RAW_BLOCK))
                block[0] = self._rng.randrange(0x80, RAW_END)  # never looks like TLS, SSH or HTTP
                writer.write(bytes(block))
                await writer.drain()
                if await reader.readexactly(RAW_BLOCK) != block:
                    raise ProtocolError("Tunnel data corrupted")
            writer.write(bytes([RAW_END]) + self._rng.randbytes(RAW_DONE - 1))
            await writer.drain()
            return self.port
        finally:
            await close_writer(writer)


class MasqueradePlugin(ProtocolPlugin):
    name = "masquerade"
    display_name = "Protocol masquerading"
    description = ("IT protocols and tunnels on the ports of OT protocols (HTTPS, SSH, HTTP or raw data on e.g. "
                   "Modbus TCP 502) - tests whether the firewall checks the protocol, not just the port.")
    default_port = None
    transport = "tcp"
    observes_by_name = True
    server_params_schema = {
        "type": "object",
        "properties": {
            "ports": {"type": "string", "default": " ".join(str(p) for p in DEFAULT_PORTS),
                      "title": "TCP ports the tunnel endpoint listens on"},
        },
    }
    operations = [
        OperationSpec("tls_session", OperationCategory.SESSION, "HTTPS (TLS) session on the OT port"),
        OperationSpec("ssh_session", OperationCategory.SESSION, "SSH session start on the OT port"),
        OperationSpec("http_request", OperationCategory.SESSION, "Plain HTTP request on the OT port"),
        OperationSpec("raw_tunnel", OperationCategory.SESSION, "Unknown protocol (random data) on the OT port",
                      {"properties": {"blocks": {"type": "integer", "minimum": 1, "maximum": 1000,
                                                 "default": RAW_BLOCKS,
                                                 "title": "Round trips of 256 bytes before the tunnel closes"}}}),
    ]
    presets = [
        PresetSpec("all_kinds", "HTTPS, SSH, HTTP and a raw tunnel",
                   "Each kind once every few seconds on the connection's port.",
                   TrafficPattern(interval_ms=2500, timeout_ms=3000, operations=[
                       OperationStep(op="tls_session"), OperationStep(op="ssh_session"),
                       OperationStep(op="http_request"), OperationStep(op="raw_tunnel")])),
        PresetSpec("https_tunnel", "HTTPS tunnel", "A TLS session every 3 seconds.",
                   TrafficPattern(interval_ms=3000, timeout_ms=3000, operations=[OperationStep(op="tls_session")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return MasqueradeServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return MasqueradeClient(ctx, flow)
