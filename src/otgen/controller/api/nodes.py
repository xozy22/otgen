"""Nodes, zones, segments, attachments, discovery and self-test."""

from __future__ import annotations

import ipaddress
import secrets
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, select

from otgen.controller.api.deps import Admin, Ctx, Engineer, Session, Viewer
from otgen.controller.db import Attachment, Node, Segment, Zone
from otgen.controller.gateway import adopt_node, node_to_dict, push_config
from otgen.controller.netsuggest import suggest_segments
from otgen.controller.services import audit
from otgen.core.messages import Discover, NodeAction, Rejected, SelfTest, SelfTestResult
from otgen.core.net import allocate_ip

router = APIRouter(prefix="/api/v1")


# ------------------------------------------------------------------------------------------- nodes
@router.get("/nodes")
async def list_nodes(ctx: Ctx, _: Viewer, s: Session) -> list[dict[str, Any]]:
    nodes = (await s.execute(select(Node).order_by(Node.created_at))).scalars().all()
    return [node_to_dict(n, ctx) for n in nodes if n.status != "pending" or ctx.hub.connected(n.id)]


@router.get("/nodes/{node_id}")
async def get_node(node_id: str, ctx: Ctx, _: Viewer, s: Session) -> dict[str, Any]:
    node = await s.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")
    data = node_to_dict(node, ctx)
    atts = (await s.execute(select(Attachment).where(Attachment.node_id == node_id))).scalars().all()
    data["attachments"] = [{"id": a.id, "segment_id": a.segment_id, "interface": a.interface, "mode": a.mode}
                           for a in atts]
    return data


class AdoptRequest(BaseModel):
    name: str | None = None


@router.post("/nodes/{node_id}/adopt")
async def adopt(node_id: str, body: AdoptRequest, ctx: Ctx, p: Admin, s: Session) -> dict[str, Any]:
    node = await adopt_node(ctx, node_id, body.name)
    if node is None:
        raise HTTPException(404, "Node not found.")
    await audit(s, p.username, "node.adopted", node.name, node_id=node_id)
    await s.commit()
    return node_to_dict(node, ctx)


@router.post("/nodes/{node_id}/reject")
async def reject(node_id: str, ctx: Ctx, p: Admin, s: Session) -> dict[str, bool]:
    node = await s.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")
    node.status = "rejected"
    await audit(s, p.username, "node.rejected", node.name)
    await s.commit()
    await ctx.hub.send(node_id, Rejected(reason="Rejected by an administrator."))
    ctx.bus.publish("node", node_to_dict(node, ctx))
    return {"ok": True}


class NodeUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    labels: dict[str, str] | None = None
    interface_roles: dict[str, str] | None = None
    log_level: str | None = None

    @field_validator("interface_roles")
    @classmethod
    def _roles(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        if v and any(r not in ("test", "management", "unused") for r in v.values()):
            raise ValueError("Interface role must be test, management or unused")
        return v


@router.patch("/nodes/{node_id}")
async def update_node(node_id: str, body: NodeUpdate, ctx: Ctx, p: Engineer, s: Session) -> dict[str, Any]:
    node = await s.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")
    if body.name:
        node.name = body.name
    if body.labels is not None:
        node.labels = body.labels
    if body.interface_roles is not None:
        node.interface_roles = {**node.interface_roles, **body.interface_roles}
    if body.log_level:
        node.log_level = body.log_level.upper()
    await audit(s, p.username, "node.updated", node.name)
    await s.commit()
    await push_config(ctx, node)
    data = node_to_dict(node, ctx)
    ctx.bus.publish("node", data)
    return data


@router.delete("/nodes/{node_id}")
async def delete_node(node_id: str, ctx: Ctx, p: Admin, s: Session) -> dict[str, bool]:
    node = await s.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")
    await s.execute(delete(Attachment).where(Attachment.node_id == node_id))
    await s.delete(node)
    await audit(s, p.username, "node.removed", node.name)
    await s.commit()
    link = ctx.hub.links.get(node_id)
    if link:
        await ctx.hub.send(node_id, Rejected(reason="This node was removed. It will be offered for adoption again."))
        await link.ws.close()
    ctx.bus.publish("node_removed", {"id": node_id})
    return {"ok": True}


class DiscoverRequest(BaseModel):
    interfaces: list[str] | None = None
    duration_s: float = Field(default=20, ge=3, le=120)


@router.post("/nodes/{node_id}/discover")
async def discover(node_id: str, body: DiscoverRequest, ctx: Ctx, _: Engineer, s: Session) -> dict[str, Any]:
    node = await s.get(Node, node_id)
    if node is None or not ctx.hub.online(node_id):
        raise HTTPException(409, "The node is not online.")
    ifaces = body.interfaces or [i for i, r in node.interface_roles.items() if r == "test"]
    if not ifaces:
        raise HTTPException(400, "Mark at least one interface as test interface first.")
    await ctx.hub.send(node_id, Discover(interfaces=ifaces, duration_s=body.duration_s))
    return {"ok": True, "interfaces": ifaces, "duration_s": body.duration_s}


class ActionRequest(BaseModel):
    action: str


@router.post("/nodes/{node_id}/action")
async def node_action(node_id: str, body: ActionRequest, ctx: Ctx, p: Admin, s: Session) -> dict[str, Any]:
    if body.action not in ("restart_agent", "reboot", "update"):
        raise HTTPException(400, "Unknown action.")
    if not ctx.hub.online(node_id):
        raise HTTPException(409, "The node is not online.")
    payload: dict[str, Any] = {}
    if body.action == "update":
        address = ctx.settings.get("controller_address") or ""
        payload["url"] = f"{address}/api/v1/agent/package"
    await ctx.hub.send(node_id, NodeAction(request_id=secrets.token_hex(6), action=body.action,  # type: ignore[arg-type]
                                           payload=payload))
    await audit(s, p.username, f"node.{body.action}", node_id)
    await s.commit()
    return {"ok": True}


@router.get("/network-suggestions")
async def network_suggestions(ctx: Ctx, _: Viewer, s: Session) -> list[dict[str, Any]]:
    nodes = [node_to_dict(n, ctx) for n in (await s.execute(select(Node).where(Node.status == "adopted"))).scalars()]
    segs = [{"id": x.id, "vlan_id": x.vlan_id, "cidr": x.cidr} for x in (await s.execute(select(Segment))).scalars()]
    atts = [{"segment_id": a.segment_id, "node_id": a.node_id} for a in (await s.execute(select(Attachment))).scalars()]
    return suggest_segments(nodes, segs, atts)


# ------------------------------------------------------------------------------------------- zones
class ZoneIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    color: str = "#6366f1"
    description: str = ""
    security_level: int | None = None


def _zone(z: Zone) -> dict[str, Any]:
    return {"id": z.id, "name": z.name, "color": z.color, "description": z.description,
            "security_level": z.security_level}


@router.get("/zones")
async def list_zones(_: Viewer, s: Session) -> list[dict[str, Any]]:
    return [_zone(z) for z in (await s.execute(select(Zone).order_by(Zone.name))).scalars()]


@router.post("/zones")
async def create_zone(body: ZoneIn, p: Engineer, s: Session) -> dict[str, Any]:
    z = Zone(**body.model_dump())
    s.add(z)
    await audit(s, p.username, "zone.created", z.name)
    await s.commit()
    return _zone(z)


@router.put("/zones/{zone_id}")
async def update_zone(zone_id: str, body: ZoneIn, p: Engineer, s: Session) -> dict[str, Any]:
    z = await s.get(Zone, zone_id)
    if z is None:
        raise HTTPException(404, "Zone not found.")
    for k, v in body.model_dump().items():
        setattr(z, k, v)
    await s.commit()
    return _zone(z)


@router.delete("/zones/{zone_id}")
async def delete_zone(zone_id: str, p: Engineer, s: Session) -> dict[str, bool]:
    z = await s.get(Zone, zone_id)
    if z:
        await s.delete(z)
        await audit(s, p.username, "zone.deleted", z.name)
        await s.commit()
    return {"ok": True}


# ------------------------------------------------------------------------------------------- segments
class SegmentIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    zone_id: str | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    cidr: str
    gateway: str | None = None
    pool_start: str | None = None
    pool_end: str | None = None
    description: str = ""

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, v: str) -> str:
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError as exc:
            raise ValueError("Enter a network like 10.10.10.0/24") from exc

    @field_validator("gateway", "pool_start", "pool_end")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        try:
            return str(ipaddress.ip_address(v))
        except ValueError as exc:
            raise ValueError(f"'{v}' is not a valid IP address") from exc


async def _segment(s: Any, seg: Segment) -> dict[str, Any]:
    atts = (await s.execute(select(Attachment).where(Attachment.segment_id == seg.id))).scalars().all()
    return {"id": seg.id, "name": seg.name, "zone_id": seg.zone_id, "vlan_id": seg.vlan_id, "cidr": seg.cidr,
            "gateway": seg.gateway, "pool_start": seg.pool_start, "pool_end": seg.pool_end,
            "description": seg.description,
            "attachments": [{"id": a.id, "node_id": a.node_id, "interface": a.interface, "mode": a.mode} for a in atts]}


def _check_segment(body: SegmentIn) -> None:
    net = ipaddress.ip_network(body.cidr)
    for label, ip in (("Gateway", body.gateway), ("Pool start", body.pool_start), ("Pool end", body.pool_end)):
        if ip and ipaddress.ip_address(ip) not in net:
            raise HTTPException(422, f"{label} {ip} is not inside {body.cidr}.")


@router.get("/segments")
async def list_segments(_: Viewer, s: Session) -> list[dict[str, Any]]:
    segs = (await s.execute(select(Segment).order_by(Segment.vlan_id, Segment.name))).scalars().all()
    return [await _segment(s, x) for x in segs]


@router.post("/segments")
async def create_segment(body: SegmentIn, p: Engineer, s: Session) -> dict[str, Any]:
    _check_segment(body)
    seg = Segment(**body.model_dump())
    s.add(seg)
    await audit(s, p.username, "segment.created", seg.name)
    await s.commit()
    return await _segment(s, seg)


@router.put("/segments/{segment_id}")
async def update_segment(segment_id: str, body: SegmentIn, p: Engineer, s: Session) -> dict[str, Any]:
    _check_segment(body)
    seg = await s.get(Segment, segment_id)
    if seg is None:
        raise HTTPException(404, "Segment not found.")
    for k, v in body.model_dump().items():
        setattr(seg, k, v)
    await audit(s, p.username, "segment.updated", seg.name)
    await s.commit()
    return await _segment(s, seg)


@router.delete("/segments/{segment_id}")
async def delete_segment(segment_id: str, p: Engineer, s: Session) -> dict[str, bool]:
    seg = await s.get(Segment, segment_id)
    if seg:
        await s.execute(delete(Attachment).where(Attachment.segment_id == segment_id))
        await s.delete(seg)
        await audit(s, p.username, "segment.deleted", seg.name)
        await s.commit()
    return {"ok": True}


class AttachmentIn(BaseModel):
    node_id: str
    interface: str
    mode: str = "macvlan"


@router.post("/segments/{segment_id}/attachments")
async def attach(segment_id: str, body: AttachmentIn, ctx: Ctx, p: Engineer, s: Session) -> dict[str, Any]:
    seg = await s.get(Segment, segment_id)
    node = await s.get(Node, body.node_id)
    if seg is None or node is None:
        raise HTTPException(404, "Segment or node not found.")
    if body.mode not in ("macvlan", "ipvlan"):
        raise HTTPException(400, "Mode must be macvlan or ipvlan.")
    existing = (await s.execute(select(Attachment).where(Attachment.segment_id == segment_id,
                                                         Attachment.node_id == body.node_id))).scalar()
    if existing:
        existing.interface, existing.mode = body.interface, body.mode
    else:
        s.add(Attachment(segment_id=segment_id, **body.model_dump()))
    if node.interface_roles.get(body.interface) != "test":
        node.interface_roles = {**node.interface_roles, body.interface: "test"}
    await audit(s, p.username, "segment.attached", seg.name, node=node.name, interface=body.interface)
    await s.commit()
    await push_config(ctx, node)
    return await _segment(s, seg)


@router.delete("/attachments/{attachment_id}")
async def detach(attachment_id: str, p: Engineer, s: Session) -> dict[str, bool]:
    att = await s.get(Attachment, attachment_id)
    if att:
        await s.delete(att)
        await s.commit()
    return {"ok": True}


class SelfTestRequest(BaseModel):
    segment_ids: list[str] | None = None


@router.post("/selftest")
async def selftest(body: SelfTestRequest, ctx: Ctx, _: Engineer, s: Session) -> list[dict[str, Any]]:
    """Pre-flight check: from every attached node, place a probe in each segment and ping the gateway."""
    segs = {x.id: x for x in (await s.execute(select(Segment))).scalars()}
    atts = (await s.execute(select(Attachment))).scalars().all()
    nodes = {n.id: n for n in (await s.execute(select(Node))).scalars()}
    per_node: dict[str, list[dict[str, Any]]] = {}
    for a in atts:
        seg = segs.get(a.segment_id)
        if seg is None or (body.segment_ids and seg.id not in body.segment_ids):
            continue
        probe = seg.pool_end or allocate_ip(seg.cidr, [], seg.gateway)
        hosts = list(ipaddress.ip_network(seg.cidr).hosts())
        if hosts:
            probe = str(hosts[-1])
        per_node.setdefault(a.node_id, []).append({
            "segment_id": seg.id, "name": seg.name, "interface": a.interface, "vlan_id": seg.vlan_id,
            "probe_ip": probe, "prefix_len": ipaddress.ip_network(seg.cidr).prefixlen, "gateway": seg.gateway,
            "mode": a.mode})
    results: list[dict[str, Any]] = []
    for node_id, segments in per_node.items():
        node = nodes.get(node_id)
        name = node.name if node else node_id
        if not ctx.hub.online(node_id):
            results += [{"node_id": node_id, "node_name": name, "segment_id": x["segment_id"], "status": "error",
                         "message": "Node is offline."} for x in segments]
            continue
        rid = secrets.token_hex(6)
        try:
            res: SelfTestResult = await ctx.hub.request(node_id, SelfTest(request_id=rid, segments=segments), rid, 60)
            results += [{"node_id": node_id, "node_name": name, **c} for c in res.checks]
        except Exception as exc:
            results += [{"node_id": node_id, "node_name": name, "segment_id": x["segment_id"], "status": "error",
                         "message": f"Self-test failed: {exc}"} for x in segments]
    for r in results:
        seg = segs.get(r.get("segment_id", ""))
        r["segment_name"] = seg.name if seg else None
    return results
