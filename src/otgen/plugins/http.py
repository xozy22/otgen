"""HTTP server and client (web HMIs, device web servers, REST APIs)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx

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
from otgen.plugins.common import close_writer, peer_ip, timed

PAGE = """<!DOCTYPE html><html><head><title>{name}</title></head><body><h1>{name}</h1>
<p>Simulated device web interface (otgen).</p></body></html>"""


class HttpServer(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 80))
        self.server_header = str(params.get("server_header", "otgen-httpd"))
        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.ctx.bind_ip, port=self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = peer_ip(writer)
        try:
            while True:
                line = await asyncio.wait_for(reader.readline(), 30)
                if not line:
                    break
                method, path, *_ = line.decode(errors="replace").split(" ") + ["", ""]
                headers: dict[str, str] = {}
                while (h := await reader.readline()) not in (b"\r\n", b"\n", b""):
                    k, _, v = h.decode(errors="replace").partition(":")
                    headers[k.strip().lower()] = v.strip()
                length = int(headers.get("content-length", "0") or 0)
                if length:
                    await reader.readexactly(min(length, 1_000_000))
                op = "post" if method == "POST" else ("put" if method == "PUT" else "get")
                self.ctx.observe(op, src)
                if path.startswith("/api/values"):
                    body = json.dumps(self.ctx.tags.values, default=str).encode()
                    ctype = "application/json"
                else:
                    body = PAGE.format(name=self.ctx.name).encode()
                    ctype = "text/html"
                status = "200 OK" if method in ("GET", "POST", "PUT", "HEAD") else "405 Method Not Allowed"
                writer.write(f"HTTP/1.1 {status}\r\nServer: {self.server_header}\r\nContent-Type: {ctype}\r\n"
                             f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode() + body)
                await writer.drain()
                if headers.get("connection", "").lower() == "close":
                    break
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            await close_writer(writer)


class HttpClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        port = flow.target_port or int(flow.target_params.get("port", 80))
        scheme = "https" if port in (443, 8443) else "http"
        self.base = f"{scheme}://{flow.target_ip}:{port}"
        self._client: httpx.AsyncClient | None = None

    async def connect(self) -> None:
        transport = httpx.AsyncHTTPTransport(local_address=self.ctx.bind_ip, verify=False, retries=0)
        self._client = httpx.AsyncClient(base_url=self.base, transport=transport, timeout=self.timeout)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None

    async def execute(self, step: OperationStep) -> OperationResult:
        if self._client is None:
            await self.connect()
        assert self._client
        path = str(step.params.get("path", "/api/values" if step.op == "get_values" else "/"))
        method = {"get": "GET", "get_values": "GET", "post": "POST"}.get(step.op, "GET")

        async def call() -> int:
            assert self._client
            resp = await self._client.request(method, path, json=step.params.get("body") if method == "POST" else None)
            if resp.status_code >= 400:
                raise ExceptionResponse(f"HTTP {resp.status_code}")
            return resp.status_code

        return await timed(call, self.timeout)


class HttpPlugin(ProtocolPlugin):
    name = "http"
    display_name = "HTTP"
    description = "Web HMIs, device web servers and REST APIs."
    default_port = 80
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 80, "title": "TCP port"},
        "server_header": {"type": "string", "default": "otgen-httpd", "title": "Server header"}}}
    operations = [
        OperationSpec("get", OperationCategory.READ, "GET a page",
                      {"properties": {"path": {"type": "string", "default": "/", "title": "Path"}}}),
        OperationSpec("get_values", OperationCategory.READ, "GET current process values as JSON"),
        OperationSpec("post", OperationCategory.WRITE, "POST data",
                      {"properties": {"path": {"type": "string", "default": "/api/values", "title": "Path"}}}),
    ]
    presets = [
        PresetSpec("web_hmi", "Web HMI refresh (2 s)", "Browser-based HMI polling values.",
                   TrafficPattern(interval_ms=2000, operations=[OperationStep(op="get_values")])),
        PresetSpec("rest_polling", "REST polling (10 s)", "Integration polling a REST API.",
                   TrafficPattern(interval_ms=10000, operations=[OperationStep(op="get_values")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return HttpServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return HttpClient(ctx, flow)
