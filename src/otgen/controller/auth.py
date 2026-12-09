"""Authentication (session cookie or API token) and role-based access control."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from otgen.controller.db import ApiToken, SessionToken, User, utcnow
from otgen.controller.services import new_token, token_hash

SESSION_COOKIE = "otgen_session"
SESSION_TTL = timedelta(days=7)
ROLES = ["viewer", "operator", "engineer", "admin"]


@dataclass
class Principal:
    user_id: str
    username: str
    role: str

    def has(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role)


async def get_session(request: Request) -> Any:
    async with request.app.state.ctx.db.sessionmaker() as s:
        yield s


async def create_session(s: AsyncSession, user: User) -> str:
    token = new_token()
    s.add(SessionToken(token_hash=token_hash(token), user_id=user.id, expires_at=utcnow() + SESSION_TTL))
    user.last_login = utcnow()
    await s.commit()
    return token


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


async def resolve_principal(request: Request, s: AsyncSession) -> Principal | None:
    internal = request.headers.get("x-otgen-mcp-principal")
    if internal is not None:  # a tool call of the MCP server hosted by this controller, signed in-process
        hosted = request.app.state.ctx.extras.get("mcp")
        return hosted.verify(internal) if hosted else None
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        row = (await s.execute(select(ApiToken).where(ApiToken.token_hash == token_hash(auth[7:].strip())))).scalar()
        if row and (row.expires_at is None or _aware(row.expires_at) > utcnow()):
            user = await s.get(User, row.user_id)
            if user and not user.disabled:
                row.last_used = utcnow()
                await s.commit()
                role = row.role if ROLES.index(row.role) <= ROLES.index(user.role) else user.role
                return Principal(user.id, user.username, role)
        return None
    cookie = request.cookies.get(SESSION_COOKIE) or request.query_params.get("session")
    if not cookie:
        return None
    sess = await s.get(SessionToken, token_hash(cookie))
    if not sess or _aware(sess.expires_at) < utcnow():
        return None
    user = await s.get(User, sess.user_id)
    if not user or user.disabled:
        return None
    return Principal(user.id, user.username, user.role)


def require(role: str = "viewer") -> Callable[..., Coroutine[Any, Any, Principal]]:
    async def dependency(request: Request, s: AsyncSession = Depends(get_session)) -> Principal:
        principal = await resolve_principal(request, s)
        if principal is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Please sign in.")
        if not principal.has(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"This action requires the '{role}' role.")
        return principal

    return dependency
