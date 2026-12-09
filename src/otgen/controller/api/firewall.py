"""Configure the FortiGate from the otgen model: preview, apply (with a configuration backup first), backups."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets
import socket
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import select

from otgen.controller.api.deps import Admin, Ctx, Engineer, Session
from otgen.controller.context import AppContext
from otgen.controller.db import DeviceProfile, Integration, Scenario, Segment, Zone
from otgen.controller.services import audit
from otgen.core import registry
from otgen.integrations.fortigate_config import (
    FortiConfigError,
    ModelIn,
    Options,
    Plan,
    SegmentIn,
    ZoneIn,
    apply,
    build_desired,
    plan,
    read_current,
)

router = APIRouter(prefix="/api/v1")
_apply_lock = asyncio.Lock()
_BACKUP_NAME = re.compile(r"^\d{8}-\d{6}\.conf$")
_ID = re.compile(r"^[A-Za-z0-9]{1,32}$")


class PushOptions(BaseModel):
    trunk_interface: str = ""
    send_logs: bool = True
    ips: bool = True
    ips_anomalies: bool = False
    strict_apps: bool = False


class ApplyRequest(BaseModel):
    digest: str


async def _integration(s: Any, integration_id: str) -> Integration:
    integ: Integration | None = await s.get(Integration, integration_id)
    if integ is None or integ.kind != "fortigate":
        raise HTTPException(404, "FortiGate connection not found.")
    if not integ.config.get("host") or not integ.secret:
        raise HTTPException(400, "Enter the FortiGate address and an API token for this connection first.")
    return integ


async def _controller_ip(ctx: AppContext, request: Request) -> str | None:
    host = urlparse(str(ctx.settings.get("controller_address") or request.base_url)).hostname or ""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        return await asyncio.to_thread(socket.gethostbyname, host)
    except OSError:
        return None


async def _model(s: Any) -> ModelIn:
    zones = [ZoneIn(z.id, z.name) for z in (await s.execute(select(Zone))).scalars()]
    segments = [SegmentIn(x.id, x.name, x.zone_id, x.vlan_id, x.cidr, x.gateway)
                for x in (await s.execute(select(Segment))).scalars()]
    plugins = registry.plugins()
    categories = {name: sorted({o.category.value for o in pl.operations}) for name, pl in plugins.items()}
    ports: dict[str, list[tuple[str, int]]] = {}
    profiles = {pr.id: pr.vendor for pr in (await s.execute(select(DeviceProfile))).scalars()}
    vendors: set[str] = set()
    in_use: set[str] = set()
    for spec in (await s.execute(select(Scenario.spec))).scalars():
        in_use |= {str(c.get("protocol")) for c in spec.get("connections", []) if c.get("protocol")}
        for dev in spec.get("devices", []):
            if profiles.get(dev.get("profile")):
                vendors.add(profiles[dev["profile"]])
            for role in dev.get("roles", []):
                in_use.add(str(role.get("protocol")))
                pl = plugins.get(role.get("protocol"))
                params = role.get("params") or {}
                if pl is None or pl.transport not in ("tcp", "udp"):
                    continue
                for key in ("port", "io_port"):
                    if isinstance(params.get(key), int):
                        transport = "udp" if key == "io_port" else pl.transport
                        ports.setdefault(pl.name, []).append((transport, int(params[key])))
    return ModelIn(zones, segments, "block", [], categories, ports, sorted(vendors), sorted(in_use))


async def _prepare(ctx: AppContext, request: Request, s: Any, integ: Integration) -> tuple[Plan, Options]:
    push = PushOptions.model_validate(integ.config.get("push") or {})
    if not push.trunk_interface:
        raise HTTPException(400, "Choose the firewall port that is the trunk to the nodes.")
    from otgen.controller.api.extra import PolicyDefinition

    model = await _model(s)
    policy = PolicyDefinition.model_validate(ctx.settings.get("policy") or {})
    model.default_outcome = policy.default_outcome
    model.rules = [r.model_dump() for r in policy.rules]
    syslog = await _controller_ip(ctx, request) if push.send_logs else None
    opts = Options(trunk_interface=push.trunk_interface, syslog_server=syslog, ips=push.ips,
                   ips_anomalies=push.ips and push.ips_anomalies, strict_apps=push.strict_apps)
    client = ctx.extras["integrations"].client_for(integ)
    try:
        current = await read_current(client, opts)
        result = plan(build_desired(model, opts), current, opts)
    except FortiConfigError as exc:
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(502, f"Could not read the FortiGate configuration: {exc}") from exc
    finally:
        await client.close()
    if push.send_logs and syslog is None:
        result.warnings.append("The controller address could not be resolved - logging to otgen is not configured.")
    return result, opts


@router.get("/integrations/{integration_id}/fortigate/push")
async def push_options(integration_id: str, ctx: Ctx, _: Engineer, s: Session) -> dict[str, Any]:
    integ = await _integration(s, integration_id)
    client = ctx.extras["integrations"].client_for(integ)
    try:
        interfaces = await client.get("/api/v2/cmdb/system/interface") or []
    except Exception as exc:
        raise HTTPException(502, f"Could not read the FortiGate interfaces: {exc}") from exc
    finally:
        await client.close()
    ports = [{"name": i.get("name"), "type": i.get("type"), "alias": i.get("alias") or "",
              "vlans": sum(1 for v in interfaces if v.get("type") == "vlan" and v.get("interface") == i.get("name"))}
             for i in interfaces if i.get("type") in ("physical", "aggregate", "redundant")]
    return {"options": PushOptions.model_validate(integ.config.get("push") or {}).model_dump(), "ports": ports}


@router.post("/integrations/{integration_id}/fortigate/plan")
async def preview(integration_id: str, body: PushOptions, ctx: Ctx, request: Request, p: Engineer,
                  s: Session) -> dict[str, Any]:
    integ = await _integration(s, integration_id)
    integ.config = {**integ.config, "push": body.model_dump()}
    await s.commit()
    result, _ = await _prepare(ctx, request, s, integ)
    return result.as_dict()


@router.post("/integrations/{integration_id}/fortigate/apply")
async def apply_config(integration_id: str, body: ApplyRequest, ctx: Ctx, request: Request, p: Admin,
                       s: Session) -> dict[str, Any]:
    if _apply_lock.locked():
        raise HTTPException(409, "A configuration is being applied right now.")
    async with _apply_lock:
        integ = await _integration(s, integration_id)
        result, _opts = await _prepare(ctx, request, s, integ)
        if result.digest != body.digest:
            raise HTTPException(409, "The firewall or the otgen model changed since the preview. Review the "
                                     "changes again before applying.")
        client = ctx.extras["integrations"].client_for(integ)
        backup_dir = ctx.config.data_dir / "fortigate-backups" / integ.id
        try:
            try:
                config, password = await client.backup(password=secrets.token_urlsafe(18))
            except Exception as exc:
                raise HTTPException(502, f"The configuration backup failed, nothing was changed: {exc}") from exc
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup = f"{datetime.now(UTC):%Y%m%d-%H%M%S}.conf"
            (backup_dir / backup).write_bytes(config)
            if password:  # FortiOS 8.0.1+: the secrets in the backup are encrypted with it
                key_file = backup_dir / f"{backup}.password"
                key_file.write_text(password, encoding="utf-8")
                key_file.chmod(0o600)
            log = await apply(client, result)
        finally:
            await client.close()
        ok = all(step["ok"] for step in log)
        failed = next((st for st in log if not st["ok"]), None)
        await audit(s, p.username, "fortigate.config_applied" if ok else "fortigate.config_failed", integ.name,
                    changes=sum(1 for st in log if st["ok"]), backup=backup,
                    **({"failed": f"{failed['op']} {failed['kind']} {failed['name']}: {failed.get('error')}"}
                       if failed else {}))
        await s.commit()
        return {"ok": ok, "log": log, "backup": backup}


@router.get("/integrations/{integration_id}/fortigate/backups")
async def list_backups(integration_id: str, ctx: Ctx, _: Admin) -> list[dict[str, Any]]:
    if not _ID.match(integration_id):
        raise HTTPException(404, "FortiGate connection not found.")
    d = ctx.config.data_dir / "fortigate-backups" / integration_id
    files = sorted(d.glob("*.conf"), reverse=True) if d.exists() else []

    def password(f: Any) -> str | None:
        key = f.with_name(f.name + ".password")
        return key.read_text(encoding="utf-8").strip() if key.exists() else None

    return [{"name": f.name, "size": f.stat().st_size, "password": password(f),
             "created_at": datetime.strptime(f.stem, "%Y%m%d-%H%M%S").replace(tzinfo=UTC).isoformat()}
            for f in files if _BACKUP_NAME.match(f.name)]


@router.get("/integrations/{integration_id}/fortigate/backups/{name}")
async def download_backup(integration_id: str, name: str, ctx: Ctx, _: Admin) -> FileResponse:
    if not _ID.match(integration_id) or not _BACKUP_NAME.match(name):
        raise HTTPException(404, "Backup not found.")
    path = ctx.config.data_dir / "fortigate-backups" / integration_id / name
    if not path.exists():
        raise HTTPException(404, "Backup not found.")
    return FileResponse(path, media_type="text/plain", filename=f"fortigate-{name}")
