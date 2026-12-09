"""Setup wizard, authentication, settings, users, tokens, audit, backup, doctor, emergency stop, live events."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select

from otgen import __version__
from otgen.controller.api.deps import Admin, Ctx, Operator, Session, Viewer
from otgen.controller.auth import ROLES, SESSION_COOKIE, create_session, resolve_principal
from otgen.controller.db import (
    ApiToken,
    Attachment,
    AuditEvent,
    DeviceProfile,
    Node,
    Run,
    Scenario,
    Segment,
    SessionToken,
    Setting,
    User,
    Zone,
    utcnow,
)
from otgen.controller.mcp_http import ANONYMOUS_ROLES, AUTH_MODES
from otgen.controller.services import audit, hash_password, new_token, token_hash, verify_password
from otgen.core import registry
from otgen.core.models import SafetyPolicy

router = APIRouter(prefix="/api/v1")


# ------------------------------------------------------------------------------------------- setup
class SetupRequest(BaseModel):
    admin_username: str = Field(min_length=2, max_length=100)
    admin_password: str = Field(min_length=8, max_length=200)
    controller_name: str = "otgen"
    controller_address: str | None = None
    auto_discovery: bool = True
    trusted_lab_mode: bool = False
    safety: SafetyPolicy = Field(default_factory=SafetyPolicy)


@router.get("/setup/status")
async def setup_status(ctx: Ctx, request: Request) -> dict[str, Any]:
    host = request.headers.get("host", "")
    return {
        "setup_complete": bool(ctx.settings.get("setup_complete")),
        "version": __version__,
        "suggested_address": f"{ctx.config.scheme}://{host}" if host else None,
        "tls_fingerprint": ctx.tls_fingerprint,
    }


@router.post("/setup")
async def setup(body: SetupRequest, ctx: Ctx, s: Session, response: Response) -> dict[str, Any]:
    if ctx.settings.get("setup_complete"):
        raise HTTPException(409, "Setup has already been completed.")
    user = User(username=body.admin_username, password_hash=hash_password(body.admin_password), role="admin")
    s.add(user)
    await s.commit()
    await ctx.settings.update({
        "setup_complete": True, "controller_name": body.controller_name,
        "controller_address": body.controller_address, "auto_discovery": body.auto_discovery,
        "trusted_lab_mode": body.trusted_lab_mode, "safety": body.safety.model_dump(),
    })
    await audit(s, user.username, "setup.completed")
    token = await create_session(s, user)
    _set_cookie(response, token, ctx.config.tls)
    return {"ok": True, "user": {"username": user.username, "role": user.role}}


def _set_cookie(response: Response, token: str, secure: bool) -> None:
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict", secure=secure,
                        max_age=7 * 24 * 3600, path="/")


# ------------------------------------------------------------------------------------------- auth
class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/auth/login")
async def login(body: LoginRequest, ctx: Ctx, s: Session, response: Response) -> dict[str, Any]:
    user = (await s.execute(select(User).where(User.username == body.username))).scalar()
    if user is None or user.disabled or not verify_password(body.password, user.password_hash):
        await asyncio.sleep(0.5)
        raise HTTPException(401, "Wrong username or password.")
    token = await create_session(s, user)
    await audit(s, user.username, "auth.login")
    await s.commit()
    _set_cookie(response, token, ctx.config.tls)
    return {"username": user.username, "role": user.role}


@router.post("/auth/logout")
async def logout(request: Request, s: Session, response: Response) -> dict[str, bool]:
    cookie = request.cookies.get(SESSION_COOKIE)
    if cookie:
        await s.execute(delete(SessionToken).where(SessionToken.token_hash == token_hash(cookie)))
        await s.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/auth/me")
async def me(p: Viewer) -> dict[str, Any]:
    return {"id": p.user_id, "username": p.username, "role": p.role}


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8)


@router.post("/auth/password")
async def change_password(body: PasswordChange, p: Viewer, s: Session) -> dict[str, bool]:
    user = await s.get(User, p.user_id)
    if user is None or not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "The current password is not correct.")
    user.password_hash = hash_password(body.new_password)
    await audit(s, p.username, "auth.password_changed")
    await s.commit()
    return {"ok": True}


# ------------------------------------------------------------------------------------------- settings
@router.get("/settings")
async def get_settings(ctx: Ctx, _: Viewer) -> dict[str, Any]:
    return ctx.settings.public()


@router.patch("/settings")
async def update_settings(body: dict[str, Any], ctx: Ctx, p: Admin, s: Session) -> dict[str, Any]:
    allowed = {"controller_name", "controller_address", "auto_discovery", "trusted_lab_mode", "trusted_subnet",
               "safety", "retention_days", "auto_capture_on_failure", "default_run_duration_s",
               "mcp_enabled", "mcp_auth", "mcp_anonymous_role"}
    unknown = set(body) - allowed
    if unknown:
        raise HTTPException(400, f"Unknown settings: {', '.join(sorted(unknown))}")
    if "mcp_enabled" in body and not isinstance(body["mcp_enabled"], bool):
        raise HTTPException(400, "mcp_enabled must be true or false.")
    if "mcp_auth" in body and body["mcp_auth"] not in AUTH_MODES:
        raise HTTPException(400, f"mcp_auth must be one of: {', '.join(AUTH_MODES)}.")
    if "mcp_anonymous_role" in body and body["mcp_anonymous_role"] not in ANONYMOUS_ROLES:
        raise HTTPException(400, f"mcp_anonymous_role must be one of: {', '.join(ANONYMOUS_ROLES)}.")
    if "safety" in body:
        body["safety"] = SafetyPolicy.model_validate(body["safety"]).model_dump()
    await ctx.settings.update(body)
    await audit(s, p.username, "settings.updated", keys=sorted(body))
    await s.commit()
    if "controller_address" in body:  # the certificate must name the new address
        from otgen.controller.certs import refresh_certificate

        await refresh_certificate(ctx)
    if "safety" in body:
        from otgen.controller.gateway import push_config

        for node in (await s.execute(select(Node).where(Node.status == "adopted"))).scalars():
            await push_config(ctx, node)
    return ctx.settings.public()


# ------------------------------------------------------------------------------------------- users
class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=100)
    password: str = Field(min_length=8)
    role: str = "viewer"


class UserUpdate(BaseModel):
    role: str | None = None
    password: str | None = Field(default=None, min_length=8)
    disabled: bool | None = None


def _user(u: User) -> dict[str, Any]:
    return {"id": u.id, "username": u.username, "role": u.role, "disabled": u.disabled,
            "created_at": u.created_at, "last_login": u.last_login}


@router.get("/users")
async def list_users(_: Admin, s: Session) -> list[dict[str, Any]]:
    return [_user(u) for u in (await s.execute(select(User).order_by(User.username))).scalars()]


@router.post("/users")
async def create_user(body: UserCreate, p: Admin, s: Session) -> dict[str, Any]:
    if body.role not in ROLES:
        raise HTTPException(400, f"Role must be one of {', '.join(ROLES)}")
    if (await s.execute(select(User).where(User.username == body.username))).scalar():
        raise HTTPException(409, "A user with this name already exists.")
    u = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    s.add(u)
    await audit(s, p.username, "user.created", body.username, role=body.role)
    await s.commit()
    return _user(u)


@router.patch("/users/{user_id}")
async def update_user(user_id: str, body: UserUpdate, p: Admin, s: Session) -> dict[str, Any]:
    u = await s.get(User, user_id)
    if u is None:
        raise HTTPException(404, "User not found.")
    if body.role:
        if body.role not in ROLES:
            raise HTTPException(400, "Unknown role.")
        if u.id == p.user_id and body.role != "admin":
            raise HTTPException(400, "You cannot remove your own admin role.")
        u.role = body.role
    if body.password:
        u.password_hash = hash_password(body.password)
    if body.disabled is not None:
        if u.id == p.user_id:
            raise HTTPException(400, "You cannot disable yourself.")
        u.disabled = body.disabled
    await audit(s, p.username, "user.updated", u.username)
    await s.commit()
    return _user(u)


@router.delete("/users/{user_id}")
async def delete_user(user_id: str, p: Admin, s: Session) -> dict[str, bool]:
    u = await s.get(User, user_id)
    if u is None:
        raise HTTPException(404, "User not found.")
    if u.id == p.user_id:
        raise HTTPException(400, "You cannot delete yourself.")
    await s.delete(u)
    await audit(s, p.username, "user.deleted", u.username)
    await s.commit()
    return {"ok": True}


# ------------------------------------------------------------------------------------------- API tokens
class TokenCreate(BaseModel):
    name: str
    role: str = "operator"
    expires_days: int | None = 365


@router.get("/tokens")
async def list_tokens(p: Viewer, s: Session) -> list[dict[str, Any]]:
    rows = (await s.execute(select(ApiToken).where(ApiToken.user_id == p.user_id))).scalars()
    return [{"id": t.id, "name": t.name, "role": t.role, "created_at": t.created_at, "expires_at": t.expires_at,
             "last_used": t.last_used} for t in rows]


@router.post("/tokens")
async def create_token(body: TokenCreate, p: Viewer, s: Session) -> dict[str, Any]:
    if body.role not in ROLES or ROLES.index(body.role) > ROLES.index(p.role):
        raise HTTPException(400, "A token cannot have more rights than its owner.")
    token = "otg_" + new_token()
    expires = utcnow() + timedelta(days=body.expires_days) if body.expires_days else None
    row = ApiToken(name=body.name, token_hash=token_hash(token), user_id=p.user_id, role=body.role,
                   expires_at=expires)
    s.add(row)
    await audit(s, p.username, "token.created", body.name)
    await s.commit()
    return {"id": row.id, "token": token, "message": "Copy this token now - it will not be shown again."}


@router.delete("/tokens/{token_id}")
async def delete_token(token_id: str, p: Viewer, s: Session) -> dict[str, bool]:
    row = await s.get(ApiToken, token_id)
    if row is None or row.user_id != p.user_id:
        raise HTTPException(404, "Token not found.")
    await s.delete(row)
    await s.commit()
    return {"ok": True}


# ------------------------------------------------------------------------------------------- audit
@router.get("/audit")
async def list_audit(_: Admin, s: Session, limit: int = 200) -> list[dict[str, Any]]:
    rows = (await s.execute(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(min(limit, 2000)))).scalars()
    return [{"id": r.id, "ts": r.ts, "username": r.username, "action": r.action, "target": r.target,
             "details": r.details} for r in rows]


# ------------------------------------------------------------------------------------------- protocols
@router.get("/protocols")
async def list_protocols(_: Viewer) -> list[dict[str, Any]]:
    return [p.describe() for p in registry.plugins().values()]


# ------------------------------------------------------------------------------------------- emergency stop
@router.post("/emergency-stop")
async def emergency_stop(ctx: Ctx, p: Operator, s: Session) -> dict[str, Any]:
    nodes = await ctx.orchestrator.kill_all(p.username)
    await audit(s, p.username, "emergency_stop", nodes=nodes)
    await s.commit()
    return {"ok": True, "nodes": nodes}


# ------------------------------------------------------------------------------------------- dashboard
@router.get("/overview")
async def overview(ctx: Ctx, _: Viewer, s: Session) -> dict[str, Any]:
    nodes = (await s.execute(select(Node))).scalars().all()
    adopted = [n for n in nodes if n.status == "adopted"]
    segments = (await s.execute(select(func.count(Segment.id)))).scalar() or 0
    attached = (await s.execute(select(func.count(func.distinct(Attachment.segment_id))))).scalar() or 0
    scenarios = (await s.execute(select(func.count(Scenario.id)))).scalar() or 0
    runs_total = (await s.execute(select(func.count(Run.id)))).scalar() or 0
    active = (await s.execute(select(Run).where(Run.status.in_(("deploying", "running", "stopping")))
                              )).scalars().all()
    recent = (await s.execute(select(Run).order_by(Run.created_at.desc()).limit(8))).scalars().all()
    scenario_rows = (await s.execute(select(Scenario.spec))).scalars().all()
    has_devices = any(sp.get("devices") for sp in scenario_rows)
    has_connections = any(sp.get("connections") for sp in scenario_rows)
    from otgen.controller.orchestrator import run_to_dict

    return {
        # only connected pending nodes are adoptable and are shown on the Nodes page; a node that registered
        # once and went away (e.g. a template booted during the build) must not linger as "waiting for adoption"
        "nodes": {"total": len(adopted), "online": sum(1 for n in adopted if ctx.hub.online(n.id)),
                  "pending": sum(1 for n in nodes if n.status == "pending" and ctx.hub.connected(n.id))},
        "segments": segments, "segments_attached": attached, "scenarios": scenarios, "runs_total": runs_total,
        "active_runs": [run_to_dict(r) for r in active], "recent_runs": [run_to_dict(r) for r in recent],
        "checklist": {
            "adopt_node": len(adopted) > 0,
            "networks": attached > 0 or (segments > 0 and any(n.capabilities.get("runtime") == "local" for n in adopted)),
            "devices": has_devices,
            "connections": has_connections,
            "run": runs_total > 0,
        },
    }


# ------------------------------------------------------------------------------------------- doctor
@router.get("/doctor")
async def doctor(ctx: Ctx, _: Viewer, s: Session) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def add(name: str, status: str, message: str, link: str | None = None) -> None:
        checks.append({"check": name, "status": status, "message": message, "link": link})

    nodes = (await s.execute(select(Node))).scalars().all()
    adopted = [n for n in nodes if n.status == "adopted"]
    if not adopted:
        add("Nodes", "warning", "No node has been adopted yet. Start a node appliance; it appears automatically.",
            "/nodes")
    for n in adopted:
        if not ctx.hub.online(n.id):
            add(f"Node {n.name}", "error", "The node is offline. Check that the VM is running and can reach the "
                "controller.", f"/nodes/{n.id}")
            continue
        if n.capabilities.get("runtime") == "local":
            add(f"Node {n.name}", "warning", "The node runs in local (development) mode without network "
                "namespaces; devices share the host network.", f"/nodes/{n.id}")
        if not any(r == "test" for r in n.interface_roles.values()) and n.capabilities.get("runtime") != "local":
            add(f"Node {n.name}", "warning", "No interface is marked as test interface.", f"/nodes/{n.id}")
        cpu = n.stats.get("cpu_percent", 0)
        if cpu > 90:
            add(f"Node {n.name}", "warning", f"High CPU load ({cpu:.0f} %). Reduce devices or rates.",
                f"/nodes/{n.id}")
    pending = [n for n in nodes if n.status == "pending" and ctx.hub.connected(n.id)]
    if pending:
        add("Discovered nodes", "info", f"{len(pending)} node(s) are waiting for adoption.", "/nodes")
    segs = (await s.execute(select(Segment))).scalars().all()
    attached = {a.segment_id for a in (await s.execute(select(Attachment))).scalars()}
    dev_nodes = any(n.capabilities.get("runtime") == "local" for n in adopted)
    for seg in segs:
        if seg.id not in attached and not dev_nodes:
            add(f"Segment {seg.name}", "warning", "Not connected to any node - devices cannot be placed here.",
                "/networks")
        if not seg.gateway:
            add(f"Segment {seg.name}", "info", "No gateway configured - traffic cannot leave this segment.",
                "/networks")
    if not ctx.settings.get("controller_address"):
        add("Controller address", "info", "No controller address is set; nodes rely on automatic discovery.",
            "/settings")
    usage = shutil.disk_usage(ctx.config.data_dir)
    free_pct = usage.free / usage.total * 100
    add("Disk space", "ok" if free_pct > 15 else "warning", f"{free_pct:.0f} % free on the data volume.")
    if not [c for c in checks if c["status"] in ("error", "warning")]:
        add("Overall", "ok", "Everything looks good.")
    order = {"error": 0, "warning": 1, "info": 2, "ok": 3}
    return sorted(checks, key=lambda c: order[c["status"]])


# ------------------------------------------------------------------------------------------- backup
@router.get("/backup")
async def backup(ctx: Ctx, p: Admin, s: Session) -> Response:
    import json

    def rows(model: Any) -> list[dict[str, Any]]:
        return [{c.name: getattr(r, c.name) for c in model.__table__.columns} for r in data[model]]

    data: dict[Any, Any] = {}
    for model in (Setting, User, Zone, Segment, Node, Attachment, DeviceProfile, Scenario):
        data[model] = (await s.execute(select(model))).scalars().all()
    payload = {"format": "otgen-backup", "version": 1, "app_version": __version__, "created_at": utcnow(),
               "tables": {m.__tablename__: rows(m) for m in data}}
    await audit(s, p.username, "backup.downloaded")
    await s.commit()
    body = json.dumps(payload, default=str, indent=1)
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="otgen-backup-{stamp}.json"'})


@router.post("/backup/restore")
async def restore(body: dict[str, Any], ctx: Ctx, p: Admin, s: Session) -> dict[str, Any]:
    from datetime import datetime

    if body.get("format") != "otgen-backup":
        raise HTTPException(400, "This file is not an otgen backup.")
    tables = body.get("tables", {})
    models = [Setting, User, Zone, Segment, Node, Attachment, DeviceProfile, Scenario]
    for model in reversed(models):
        await s.execute(delete(model))
    for model in models:
        cols = {c.name: c for c in model.__table__.columns}
        for row in tables.get(model.__tablename__, []):
            clean: dict[str, Any] = {}
            for k, v in row.items():
                if k not in cols:
                    continue
                if v is not None and "DATETIME" in str(cols[k].type).upper() and isinstance(v, str):
                    v = datetime.fromisoformat(v)
                clean[k] = v
            s.add(model(**clean))
    await s.commit()
    await ctx.settings.load()
    await audit(s, p.username, "backup.restored")
    await s.commit()
    return {"ok": True, "message": "Backup restored. Nodes reconnect automatically."}


# ------------------------------------------------------------------------------------------- live events
@router.websocket("/events")
async def events(ws: WebSocket) -> None:
    ctx = ws.app.state.ctx
    async with ctx.db.sessionmaker() as s:
        principal = await resolve_principal(ws, s)  # type: ignore[arg-type]
    if principal is None:
        await ws.close(code=4401)
        return
    await ws.accept()
    queue = ctx.bus.subscribe()
    try:
        receiver = asyncio.create_task(_drain(ws))
        while not receiver.done():
            try:
                payload = await asyncio.wait_for(queue.get(), 20)
                await ws.send_text(payload)
            except TimeoutError:
                await ws.send_text('{"topic":"ping","data":null}')
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        ctx.bus.unsubscribe(queue)
        with contextlib.suppress(Exception):
            await ws.close()


async def _drain(ws: WebSocket) -> None:
    with contextlib.suppress(WebSocketDisconnect, RuntimeError):
        while True:
            await ws.receive_text()
