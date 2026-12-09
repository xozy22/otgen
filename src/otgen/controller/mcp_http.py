"""The MCP server hosted by the controller at ``/mcp`` (Streamable HTTP).

Switched on and off and secured in the web UI (Settings - AI assistant), stored in the settings:

* ``mcp_enabled`` - off by default; while off, ``/mcp`` answers 404 and the local stdio server refuses too.
* ``mcp_auth`` - ``password`` (an otgen user's name and password, HTTP Basic), ``token`` (an otgen API token,
  ``Authorization: Bearer``) or ``none`` (anyone who can reach the controller).
* ``mcp_anonymous_role`` - what a caller may do without sign-in (``viewer``, ``operator`` or ``engineer``).

The tools are the same as in ``otgen.cli.mcp_server``; they call the controller's own REST API in-process. The
caller's identity travels with each call as an internal header signed with a key that never leaves this process, so
the REST API applies the usual role checks and the audit log names the user.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from otgen.controller.auth import ROLES, Principal, _aware
from otgen.controller.db import ApiToken, User, utcnow
from otgen.controller.services import token_hash, verify_password
from otgen.core.logging import get_logger

if TYPE_CHECKING:
    from fastapi import FastAPI
    from mcp.server.mcpserver import Context

    from otgen.controller.context import AppContext

log = get_logger(__name__)

INTERNAL_HEADER = "x-otgen-mcp-principal"
AUTH_MODES = ("password", "token", "none")
ANONYMOUS_ROLES = ("viewer", "operator", "engineer")
ANONYMOUS_USER = "ai-assistant (no sign-in)"
PRINCIPAL_TTL_S = 3600  # an identity header is only ever used for the tool call it came with
PASSWORD_CACHE_S = 300  # scrypt is slow on purpose; an MCP client sends the same credentials with every message


class HostedMcp:
    """ASGI endpoint for ``/mcp``: checks the switch and the sign-in, then hands over to the MCP session manager."""

    def __init__(self, app: FastAPI, ctx: AppContext) -> None:
        from mcp.server.transport_security import TransportSecuritySettings

        from otgen.cli.mcp_server import Api, build_server

        self.app = app
        self.ctx = ctx
        self._key = secrets.token_bytes(32)
        self._passwords: dict[str, tuple[str, str, float]] = {}  # sha256(user, password) -> user id, hash, until
        self._client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://otgen-mcp.internal",
                                         timeout=300)
        self._api_cls = Api
        self.server = build_server(api_for_call=self._api_for_call)
        # Host/Origin are checked in __call__ (the controller is reached by IP or by any name, so no fixed host list)
        self.server.streamable_http_app(streamable_http_path="/mcp", transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False))
        self.manager = self.server.session_manager

    @contextlib.asynccontextmanager
    async def run(self) -> AsyncIterator[None]:
        async with self.manager.run():
            try:
                yield
            finally:
                await self._client.aclose()

    # ------------------------------------------------------------------ identity carried into the REST API
    def sign(self, p: Principal) -> str:
        payload = base64.urlsafe_b64encode(json.dumps(
            [p.user_id, p.username, p.role, int(time.time()) + PRINCIPAL_TTL_S]).encode()).decode()
        mac = hmac.new(self._key, payload.encode(), hashlib.sha256).hexdigest()
        return f"{payload}.{mac}"

    def verify(self, value: str) -> Principal | None:
        payload, _, mac = value.partition(".")
        if not hmac.compare_digest(mac, hmac.new(self._key, payload.encode(), hashlib.sha256).hexdigest()):
            return None
        try:
            user_id, username, role, expires = json.loads(base64.urlsafe_b64decode(payload))
        except (ValueError, binascii.Error):
            return None
        if expires < time.time() or role not in ROLES:
            return None
        return Principal(user_id, username, role)

    def _api_for_call(self, mcp_ctx: Context) -> Any:
        from mcp.server.mcpserver.exceptions import ToolError

        value = (mcp_ctx.headers or {}).get(INTERNAL_HEADER)
        if not value:
            raise ToolError("This call carries no otgen sign-in.")
        return self._api_cls(self._client, headers={INTERNAL_HEADER: value})

    # ------------------------------------------------------------------ sign-in
    async def authenticate(self, headers: dict[str, str]) -> Principal | None:
        mode = self.ctx.settings.get("mcp_auth") or "password"
        if mode == "none":
            role = self.ctx.settings.get("mcp_anonymous_role") or "viewer"
            return Principal("ai-assistant", ANONYMOUS_USER, role if role in ANONYMOUS_ROLES else "viewer")
        auth = headers.get("authorization", "")
        scheme, _, cred = auth.partition(" ")
        if mode == "token" and scheme.lower() == "bearer":
            return await self._by_token(cred.strip())
        if mode == "password" and scheme.lower() == "basic":
            return await self._by_password(cred.strip())
        return None

    async def _by_token(self, token: str) -> Principal | None:
        async with self.ctx.db.sessionmaker() as s:
            row = (await s.execute(select(ApiToken).where(ApiToken.token_hash == token_hash(token)))).scalar()
            if row is None or (row.expires_at is not None and _aware(row.expires_at) <= utcnow()):
                return None
            user = await s.get(User, row.user_id)
            if user is None or user.disabled:
                return None
            row.last_used = utcnow()
            await s.commit()
            role = row.role if ROLES.index(row.role) <= ROLES.index(user.role) else user.role
            return Principal(user.id, user.username, role)

    async def _by_password(self, cred: str) -> Principal | None:
        try:
            username, _, password = base64.b64decode(cred, validate=True).decode().partition(":")
        except (ValueError, binascii.Error):
            return None
        key = hashlib.sha256(f"{username}\0{password}".encode()).hexdigest()
        async with self.ctx.db.sessionmaker() as s:
            user = (await s.execute(select(User).where(User.username == username))).scalar()
            if user is None or user.disabled:
                self._passwords.pop(key, None)
                return None
            principal = Principal(user.id, user.username, user.role)  # the role as it is now
            cached = self._passwords.get(key)
            if cached and cached[:2] == (user.id, user.password_hash) and cached[2] > time.monotonic():
                return principal
            if not await asyncio.to_thread(verify_password, password, user.password_hash):
                return None
            if len(self._passwords) > 1000:
                self._passwords.clear()
            self._passwords[key] = (user.id, user.password_hash, time.monotonic() + PASSWORD_CACHE_S)
        return principal

    # ------------------------------------------------------------------ ASGI
    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        if not self.ctx.settings.get("mcp_enabled"):
            await _reply(send, 404, {"detail": "The otgen MCP server is turned off. An administrator can turn it on "
                                               "in the otgen web UI: Settings - AI assistant."})
            return
        origin = headers.get("origin")
        if origin and urlsplit(origin).netloc != headers.get("host"):
            # a web page in some browser must not drive the assistant endpoint (DNS rebinding, CSRF)
            await _reply(send, 403, {"detail": "Requests from web pages of other sites are not accepted."})
            return
        principal = await self.authenticate(headers)
        if principal is None:
            await asyncio.sleep(0.5)
            mode = self.ctx.settings.get("mcp_auth") or "password"
            challenge = 'Basic realm="otgen MCP", charset="UTF-8"' if mode == "password" else 'Bearer realm="otgen MCP"'
            detail = ("Sign in with an otgen user name and password (HTTP Basic)." if mode == "password"
                      else "Send an otgen API token: Authorization: Bearer <token>.")
            await _reply(send, 401, {"detail": detail}, [(b"www-authenticate", challenge.encode())])
            return
        raw = [(k, v) for k, v in scope["headers"] if k.lower() != INTERNAL_HEADER.encode()]
        raw.append((INTERNAL_HEADER.encode(), self.sign(principal).encode()))
        await self.manager.handle_request({**scope, "headers": raw}, receive, send)


async def _reply(send: Any, status: int, body: dict[str, Any], extra: list[tuple[bytes, bytes]] | None = None) -> None:
    data = json.dumps(body).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode()),
                            *(extra or [])]})
    await send({"type": "http.response.body", "body": data})
