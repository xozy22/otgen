"""Schedules, notifications, policy definitions, matrix test generator and integrations."""

from __future__ import annotations

import copy
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from otgen.controller.api.deps import Admin, Ctx, Engineer, Session, Viewer
from otgen.controller.db import (
    DeviceProfile,
    ExternalEvent,
    Integration,
    NotificationChannel,
    Scenario,
    ScenarioVersion,
    Schedule,
    Segment,
    Zone,
    utcnow,
)
from otgen.controller.services import audit
from otgen.core import registry
from otgen.core.models import (
    ConnectionSpec,
    DeviceSpec,
    EvidenceAssertion,
    Expectation,
    OperationStep,
    Position,
    RoleSpec,
    ScenarioSpec,
    TrafficPattern,
)

router = APIRouter(prefix="/api/v1")


# ------------------------------------------------------------------------------------------- schedules
class ScheduleIn(BaseModel):
    name: str
    scenario_id: str
    cron: str
    duration_s: int = Field(default=600, ge=10)
    enabled: bool = True


def _schedule(x: Schedule) -> dict[str, Any]:
    from otgen.controller.scheduler import next_fire

    nxt = None
    try:
        nxt = next_fire(x.cron, utcnow()) if x.enabled else None
    except (ValueError, KeyError):
        pass
    return {"id": x.id, "name": x.name, "scenario_id": x.scenario_id, "cron": x.cron, "duration_s": x.duration_s,
            "enabled": x.enabled, "last_run_at": x.last_run_at, "last_run_id": x.last_run_id, "next_run_at": nxt,
            "created_by": x.created_by}


def _check_cron(cron: str) -> None:
    from croniter import croniter

    if not croniter.is_valid(cron):
        raise HTTPException(422, f"'{cron}' is not a valid cron expression (e.g. '0 2 * * *' = daily at 02:00).")


@router.get("/schedules")
async def list_schedules(_: Viewer, s: Session) -> list[dict[str, Any]]:
    return [_schedule(x) for x in (await s.execute(select(Schedule).order_by(Schedule.name))).scalars()]


@router.post("/schedules")
async def create_schedule(body: ScheduleIn, p: Engineer, s: Session) -> dict[str, Any]:
    _check_cron(body.cron)
    x = Schedule(**body.model_dump(), created_by=p.username)
    s.add(x)
    await audit(s, p.username, "schedule.created", body.name)
    await s.commit()
    return _schedule(x)


@router.put("/schedules/{schedule_id}")
async def update_schedule(schedule_id: str, body: ScheduleIn, p: Engineer, s: Session) -> dict[str, Any]:
    _check_cron(body.cron)
    x = await s.get(Schedule, schedule_id)
    if x is None:
        raise HTTPException(404, "Schedule not found.")
    for k, v in body.model_dump().items():
        setattr(x, k, v)
    await s.commit()
    return _schedule(x)


@router.delete("/schedules/{schedule_id}")
async def delete_schedule(schedule_id: str, p: Engineer, s: Session) -> dict[str, bool]:
    x = await s.get(Schedule, schedule_id)
    if x:
        await s.delete(x)
        await s.commit()
    return {"ok": True}


# ------------------------------------------------------------------------------------------- notifications
class ChannelIn(BaseModel):
    name: str
    kind: str = "webhook"
    url: str
    events: list[str] = Field(default_factory=lambda: ["run.completed", "run.failed"])
    enabled: bool = True


def _channel(c: NotificationChannel) -> dict[str, Any]:
    return {"id": c.id, "name": c.name, "kind": c.kind, "url": c.url, "events": c.events, "enabled": c.enabled}


@router.get("/notifications")
async def list_channels(_: Admin, s: Session) -> list[dict[str, Any]]:
    return [_channel(c) for c in (await s.execute(select(NotificationChannel))).scalars()]


@router.post("/notifications")
async def create_channel(body: ChannelIn, p: Admin, s: Session) -> dict[str, Any]:
    if body.kind not in ("webhook", "slack", "teams"):
        raise HTTPException(400, "Kind must be webhook, slack or teams.")
    c = NotificationChannel(**body.model_dump())
    s.add(c)
    await audit(s, p.username, "notification.created", body.name)
    await s.commit()
    return _channel(c)


@router.put("/notifications/{channel_id}")
async def update_channel(channel_id: str, body: ChannelIn, _: Admin, s: Session) -> dict[str, Any]:
    c = await s.get(NotificationChannel, channel_id)
    if c is None:
        raise HTTPException(404, "Channel not found.")
    for k, v in body.model_dump().items():
        setattr(c, k, v)
    await s.commit()
    return _channel(c)


@router.delete("/notifications/{channel_id}")
async def delete_channel(channel_id: str, _: Admin, s: Session) -> dict[str, bool]:
    c = await s.get(NotificationChannel, channel_id)
    if c:
        await s.delete(c)
        await s.commit()
    return {"ok": True}


@router.post("/notifications/{channel_id}/test")
async def test_channel(channel_id: str, _: Admin, s: Session) -> dict[str, Any]:
    from otgen.controller.notifications import send

    c = await s.get(NotificationChannel, channel_id)
    if c is None:
        raise HTTPException(404, "Channel not found.")
    try:
        await send(c, "test", "This is a test notification from otgen.", {})
        return {"ok": True, "message": "Test notification sent."}
    except Exception as exc:
        return {"ok": False, "message": f"Sending failed: {exc}"}


# ------------------------------------------------------------------------------------------- policy definition
class PolicyRule(BaseModel):
    source_zone: str  # zone id or "*"
    target_zone: str
    protocol: str = "*"
    category: str = "*"
    outcome: str = "allow"


class PolicyDefinition(BaseModel):
    default_outcome: str = "block"
    rules: list[PolicyRule] = Field(default_factory=list)


@router.get("/policy")
async def get_policy(ctx: Ctx, _: Viewer) -> dict[str, Any]:
    return PolicyDefinition.model_validate(ctx.settings.get("policy") or {}).model_dump()


@router.put("/policy")
async def put_policy(body: PolicyDefinition, ctx: Ctx, p: Engineer, s: Session) -> dict[str, Any]:
    await ctx.settings.update({"policy": body.model_dump()})
    await audit(s, p.username, "policy.updated", rules=len(body.rules))
    await s.commit()
    return body.model_dump()


def policy_outcome(policy: PolicyDefinition, src_zone: str | None, dst_zone: str | None, protocol: str,
                   category: str) -> str:
    """Most specific matching rule wins (exact zone and protocol/category beat wildcards)."""
    best: tuple[int, str] | None = None
    for r in policy.rules:
        if r.source_zone not in ("*", src_zone) or r.target_zone not in ("*", dst_zone):
            continue
        if r.protocol not in ("*", protocol) or r.category not in ("*", category):
            continue
        score = sum(1 for v in (r.source_zone, r.target_zone, r.protocol, r.category) if v != "*")
        if best is None or score >= best[0]:
            best = (score, r.outcome)
    return best[1] if best else policy.default_outcome


async def _zone_of_segment(s: Any) -> dict[str, str | None]:
    return {x.id: x.zone_id for x in (await s.execute(select(Segment))).scalars()}


class ApplyPolicy(BaseModel):
    source: str = "otgen"  # otgen | fortigate
    integration_id: str | None = None
    add_policy_evidence: bool = True


@router.post("/scenarios/{scenario_id}/apply-policy")
async def apply_policy(scenario_id: str, body: ApplyPolicy, ctx: Ctx, p: Engineer, s: Session) -> dict[str, Any]:
    row = await s.get(Scenario, scenario_id)
    if row is None:
        raise HTTPException(404, "Scenario not found.")
    spec = ScenarioSpec.model_validate(row.spec)
    plugins = registry.plugins()
    changes: list[dict[str, Any]] = []
    if body.source == "fortigate":
        model, placement = await _fortigate_model(ctx, s, body.integration_id, spec)
        for c in spec.connections:
            src, dst = placement.get(c.source, {}).get("ip"), placement.get(c.target, {}).get("ip")
            plugin = plugins.get(c.protocol)
            if not src or not dst or plugin is None:
                continue
            proto = "icmp" if plugin.transport == "icmp" else ("udp" if plugin.transport == "udp" else "tcp")
            port = c.target_port or plugin.default_port
            decision = model.evaluate(src, c.target_address_override or dst, proto, port)
            outcome = "allow" if decision.action == "accept" else "block"
            evidence = []
            if body.add_policy_evidence and decision.policy_id:
                evidence = [EvidenceAssertion(source="fortigate", log_type="traffic", field="policy_id", op="==",
                                              value=decision.policy_id)]
            c.expect = Expectation(outcome=outcome, evidence=evidence)  # type: ignore[arg-type]
            changes.append({"connection_id": c.id, "outcome": outcome, "policy_id": decision.policy_id,
                            "policy_name": decision.policy_name, "reason": decision.reason,
                            "app_control": decision.app_control, "ips": decision.ips})
    else:
        policy = PolicyDefinition.model_validate(ctx.settings.get("policy") or {})
        seg_zone = await _zone_of_segment(s)
        for c in spec.connections:
            src_d, dst_d = spec.device(c.source), spec.device(c.target)
            plugin = plugins.get(c.protocol)
            if not src_d or not dst_d or plugin is None:
                continue
            sz, dz = seg_zone.get(src_d.segment_id or ""), seg_zone.get(dst_d.segment_id or "")
            cats = {plugin.operation(o.op).category.value for o in c.pattern.operations  # type: ignore[union-attr]
                    if plugin.operation(o.op)}
            per_cat = {cat: policy_outcome(policy, sz, dz, c.protocol, cat) for cat in cats}
            default = policy_outcome(policy, sz, dz, c.protocol, "*")
            c.expect = Expectation(outcome=default,  # type: ignore[arg-type]
                                   per_category={k: v for k, v in per_cat.items() if v != default})  # type: ignore[misc]
            changes.append({"connection_id": c.id, "outcome": default, "per_category": per_cat})
    row.spec = spec.model_dump(mode="json")
    row.version += 1
    row.updated_at = utcnow()
    s.add(ScenarioVersion(scenario_id=row.id, version=row.version, spec=row.spec, author=p.username))
    await audit(s, p.username, "scenario.policy_applied", row.name, source=body.source)
    await s.commit()
    return {"ok": True, "changes": changes, "version": row.version}


async def _fortigate_model(ctx: Ctx, s: Any, integration_id: str | None, spec: ScenarioSpec) -> tuple[Any, Any]:
    from otgen.integrations.fortigate import PolicyModel

    q = select(Integration).where(Integration.kind == "fortigate")
    if integration_id:
        q = q.where(Integration.id == integration_id)
    integ = (await s.execute(q)).scalars().first()
    if integ is None:
        raise HTTPException(400, "Add a FortiGate connection under Integrations first.")
    client = ctx.extras["integrations"].client_for(integ)
    try:
        snap = await client.snapshot()
    except Exception as exc:
        raise HTTPException(502, f"Could not read the FortiGate configuration: {exc}") from exc
    finally:
        await client.close()
    plan = await ctx.orchestrator.plan(spec, spec.seed or 1)
    return PolicyModel(snap), plan.placement


class MatrixRequest(BaseModel):
    name: str = "Policy matrix test"
    segment_ids: list[str] | None = None
    protocols: list[str] = Field(default_factory=lambda: ["modbus", "s7", "opcua"])
    include_icmp: bool = True
    duration_s: int = 60


MATRIX_OPS = {
    "modbus": [("read_holding_registers", {"address": 0, "count": 10}), ("write_single_register", {"address": 10})],
    "s7": [("read_var", {"items": ["DB1.DBW0"]}), ("write_var", {"item": "DB1.DBW12", "value": 1})],
    "opcua": [("read", {}), ("write", {})],
    "enip": [("list_identity", {}), ("read_tag", {}), ("write_tag", {})],
    "dnp3": [("integrity_poll", {}), ("direct_operate", {})],
    "iec104": [("general_interrogation", {}), ("single_command", {})],
    "bacnet": [("read_property", {}), ("write_property", {})],
    "mms": [("read", {}), ("write", {})],
    "fins": [("memory_read", {}), ("memory_write", {})],
    "melsec": [("batch_read", {}), ("batch_write", {})],
    "srtp": [("read_memory", {}), ("write_memory", {})],
    "hartip": [("read_primary_variable", {}), ("write_message", {})],
    "knx": [("group_read", {}), ("group_write", {})],
    "fox": [("read_points", {}), ("write_point", {})],
}


@router.post("/policy/matrix-scenario")
async def matrix_scenario(body: MatrixRequest, ctx: Ctx, p: Engineer, s: Session) -> dict[str, Any]:
    """Generate a scenario that tests every segment pair with every selected protocol (read + write)."""
    segs = (await s.execute(select(Segment))).scalars().all()
    if body.segment_ids:
        segs = [x for x in segs if x.id in body.segment_ids]
    if len(segs) < 2:
        raise HTTPException(400, "At least two segments are needed for a matrix test.")
    zones = {z.id: z.name for z in (await s.execute(select(Zone))).scalars()}
    plugins = registry.plugins()
    protocols = [x for x in body.protocols if x in plugins and x in MATRIX_OPS]
    if {"s7", "mms"} <= set(protocols):
        raise HTTPException(400, "S7 and IEC 61850 MMS both use TCP port 102 - test them in two matrix scenarios.")
    policy = PolicyDefinition.model_validate(ctx.settings.get("policy") or {})
    profiles = {x.id: x for x in (await s.execute(select(DeviceProfile))).scalars()}
    plc_tags = copy.deepcopy(profiles["siemens-s7-1500"].spec.get("tags", [])) if "siemens-s7-1500" in profiles else []
    devices: list[DeviceSpec] = []
    conns: list[ConnectionSpec] = []
    targets: dict[str, DeviceSpec] = {}
    probes: dict[str, DeviceSpec] = {}
    for i, seg in enumerate(segs):
        zone = zones.get(seg.zone_id or "", "")
        target = DeviceSpec(name=f"MX-Target-{seg.name}"[:60], profile="siemens-s7-1500", segment_id=seg.id,
                            roles=[RoleSpec(protocol=proto, role="server") for proto in protocols], tags=plc_tags,
                            position=Position(x=600, y=40 + i * 160), notes=f"Zone {zone}")
        probe = DeviceSpec(name=f"MX-Probe-{seg.name}"[:60], profile="engineering-workstation", segment_id=seg.id,
                           position=Position(x=80, y=40 + i * 160))
        targets[seg.id], probes[seg.id] = target, probe
        devices += [target, probe]
    for src in segs:
        for dst in segs:
            if src.id == dst.id:
                continue
            sz, dz = src.zone_id, dst.zone_id
            for proto in protocols:
                plugin = plugins[proto]
                ops = [OperationStep(op=o, params=prm) for o, prm in MATRIX_OPS[proto] if plugin.operation(o)]
                cats = {plugin.operation(o.op).category.value for o in ops}  # type: ignore[union-attr]
                per_cat = {c: policy_outcome(policy, sz, dz, proto, c) for c in cats}
                default = policy_outcome(policy, sz, dz, proto, "*")
                conns.append(ConnectionSpec(
                    name=f"{src.name} -> {dst.name} [{plugin.display_name}]", source=probes[src.id].id,
                    target=targets[dst.id].id, protocol=proto,
                    pattern=TrafficPattern(interval_ms=2000, operations=ops, timeout_ms=1500),
                    expect=Expectation(outcome=default,  # type: ignore[arg-type]
                                       per_category={k: v for k, v in per_cat.items() if v != default})))  # type: ignore[misc]
            if body.include_icmp:
                conns.append(ConnectionSpec(
                    name=f"{src.name} -> {dst.name} [Ping]", source=probes[src.id].id, target=targets[dst.id].id,
                    protocol="icmp", pattern=TrafficPattern(interval_ms=2000, operations=[OperationStep(op="echo")]),
                    expect=Expectation(outcome=policy_outcome(policy, sz, dz, "icmp", "*"))))  # type: ignore[arg-type]
    spec = ScenarioSpec(devices=devices, connections=conns, duration_s=body.duration_s, warmup_s=5)
    row = Scenario(name=body.name, description="Generated zone-by-zone policy test.", spec=spec.model_dump(mode="json"))
    s.add(row)
    await s.flush()
    s.add(ScenarioVersion(scenario_id=row.id, version=1, spec=row.spec, author=p.username))
    await audit(s, p.username, "scenario.matrix_generated", row.name, connections=len(conns))
    await s.commit()
    return {"id": row.id, "name": row.name, "devices": len(devices), "connections": len(conns)}


# ------------------------------------------------------------------------------------------- integrations
class IntegrationIn(BaseModel):
    kind: str
    name: str
    config: dict[str, Any] = Field(default_factory=dict)
    secret: str | None = None  # API token; only sent when changed
    enabled: bool = True


def _integration(i: Integration) -> dict[str, Any]:
    return {"id": i.id, "kind": i.kind, "name": i.name, "config": i.config, "enabled": i.enabled,
            "status": i.status, "has_secret": bool(i.secret)}


@router.get("/integrations")
async def list_integrations(ctx: Ctx, _: Viewer, s: Session) -> dict[str, Any]:
    rows = [_integration(i) for i in (await s.execute(select(Integration))).scalars()]
    mgr = ctx.extras.get("integrations")
    return {"items": rows, "syslog": {"port": mgr.port if mgr else None, **(mgr.stats if mgr else {})}}


@router.post("/integrations")
async def create_integration(body: IntegrationIn, ctx: Ctx, p: Admin, s: Session) -> dict[str, Any]:
    if body.kind not in ("fortigate", "fortianalyzer", "fortindr", "syslog"):
        raise HTTPException(400, "Unknown integration type.")
    i = Integration(kind=body.kind, name=body.name, config=body.config, enabled=body.enabled,
                    secret=ctx.settings.encrypt(body.secret) if body.secret else None)
    s.add(i)
    await audit(s, p.username, "integration.created", body.name, kind=body.kind)
    await s.commit()
    return _integration(i)


@router.put("/integrations/{integration_id}")
async def update_integration(integration_id: str, body: IntegrationIn, ctx: Ctx, p: Admin,
                             s: Session) -> dict[str, Any]:
    i = await s.get(Integration, integration_id)
    if i is None:
        raise HTTPException(404, "Integration not found.")
    i.name, i.config, i.enabled = body.name, body.config, body.enabled
    if body.secret:
        i.secret = ctx.settings.encrypt(body.secret)
    await audit(s, p.username, "integration.updated", body.name)
    await s.commit()
    return _integration(i)


@router.delete("/integrations/{integration_id}")
async def delete_integration(integration_id: str, p: Admin, s: Session) -> dict[str, bool]:
    i = await s.get(Integration, integration_id)
    if i:
        await s.delete(i)
        await s.commit()
    return {"ok": True}


@router.post("/integrations/{integration_id}/test")
async def test_integration(integration_id: str, ctx: Ctx, _: Admin, s: Session) -> dict[str, Any]:
    i = await s.get(Integration, integration_id)
    if i is None:
        raise HTTPException(404, "Integration not found.")
    if i.kind != "fortigate":
        mgr = ctx.extras.get("integrations")
        return {"ok": True, "message": f"Send syslog to this controller on port {mgr.port if mgr else 514} "
                                       f"(UDP or TCP). Received so far: {mgr.stats['parsed'] if mgr else 0} events."}
    client = ctx.extras["integrations"].client_for(i)
    try:
        status = await client.status()
        tunnels = await client.ipsec_status()
        snap = await client.snapshot()
        lic: dict[str, Any] = {}
        try:
            lic = await client.license_status()
        except Exception:  # noqa: S110 - license endpoint differs between versions
            pass
        ot = {k: v for k, v in (lic or {}).items() if "ot" in k.lower() or "industrial" in k.lower()}
        message = (f"Connected to {status.get('hostname') or status.get('model')} running {status.get('version')}. "
                   f"{len(snap['policies'])} policies, {len(tunnels)} IPsec tunnels.")
        i.status = {"ok": True, **status, "tunnels": tunnels, "policies": len(snap["policies"]), "ot_license": ot}
        await s.commit()
        return {"ok": True, "message": message, "status": i.status}
    except Exception as exc:
        i.status = {"ok": False, "error": str(exc)[:300]}
        await s.commit()
        return {"ok": False, "message": f"Connection failed: {exc}. Check address, API token and trusted hosts."}
    finally:
        await client.close()


@router.get("/integrations/{integration_id}/policies")
async def fortigate_policies(integration_id: str, ctx: Ctx, _: Viewer, s: Session) -> list[dict[str, Any]]:
    i = await s.get(Integration, integration_id)
    if i is None or i.kind != "fortigate":
        raise HTTPException(404, "FortiGate integration not found.")
    client = ctx.extras["integrations"].client_for(i)
    try:
        pols = await client.get("/api/v2/cmdb/firewall/policy")
    except Exception as exc:
        raise HTTPException(502, f"Could not read policies: {exc}") from exc
    finally:
        await client.close()

    def names(x: Any) -> str:
        return ", ".join(m.get("name", "") for m in x or [])

    return [{"id": p.get("policyid"), "name": p.get("name"), "action": p.get("action"), "status": p.get("status"),
             "srcintf": names(p.get("srcintf")), "dstintf": names(p.get("dstintf")),
             "srcaddr": names(p.get("srcaddr")), "dstaddr": names(p.get("dstaddr")),
             "service": names(p.get("service")), "application_list": p.get("application-list"),
             "ips_sensor": p.get("ips-sensor")} for p in pols]


@router.get("/evidence")
async def evidence(_: Viewer, s: Session, run_id: str | None = None, limit: int = 300) -> dict[str, Any]:
    q = select(ExternalEvent).order_by(ExternalEvent.id.desc()).limit(min(limit, 2000))
    if run_id:
        q = q.where(ExternalEvent.run_id == run_id)
    rows = (await s.execute(q)).scalars().all()
    total = (await s.execute(select(func.count(ExternalEvent.id)))).scalar()
    return {"total": total, "items": [{
        "id": e.id, "ts": e.ts, "source": e.source, "log_type": e.log_type, "src_ip": e.src_ip,
        "src_port": e.src_port, "dst_ip": e.dst_ip, "dst_port": e.dst_port, "action": e.action,
        "policy_id": e.policy_id, "policy_name": e.policy_name, "app": e.app, "attack": e.attack,
        "attack_id": e.attack_id,
        "severity": e.severity, "run_id": e.run_id, "flow_id": e.flow_id} for e in rows]}
