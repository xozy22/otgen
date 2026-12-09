"""Live infrastructure map: controller, integrations (firewalls), nodes, zones and segments, and how they connect.

One call gives the web UI everything for the Topology page. Firewall gateways are matched exactly: a segment whose
gateway is the address of an interface the FortiGate reported (status poll) is drawn behind that firewall interface.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter
from sqlalchemy import select

from otgen import __version__
from otgen.controller.api.deps import Ctx, Session, Viewer
from otgen.controller.db import Attachment, Integration, Node, Run, Segment, Zone

router = APIRouter(prefix="/api/v1")
ACTIVE = ("deploying", "running", "stopping")


def _in(ip: str | None, cidr: str | None) -> bool:
    if not ip or not cidr:
        return False
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


@router.get("/topology")
async def topology(ctx: Ctx, _: Viewer, s: Session) -> dict[str, Any]:
    nodes = (await s.execute(select(Node).order_by(Node.name))).scalars().all()
    segments = (await s.execute(select(Segment).order_by(Segment.vlan_id, Segment.name))).scalars().all()
    zones = (await s.execute(select(Zone).order_by(Zone.name))).scalars().all()
    integs = (await s.execute(select(Integration).order_by(Integration.name))).scalars().all()
    active = (await s.execute(select(Run).where(Run.status.in_(ACTIVE)))).scalars().all()
    attachments: dict[str, list[dict[str, Any]]] = {}
    for a in (await s.execute(select(Attachment))).scalars():
        attachments.setdefault(a.segment_id, []).append({"node_id": a.node_id, "interface": a.interface, "mode": a.mode})

    # nodes: adopted ones, plus pending ones that are connected right now (adoptable)
    shown = [n for n in nodes if n.status == "adopted" or (n.status == "pending" and ctx.hub.connected(n.id))]
    runs_by_node: dict[str, list[str]] = {}
    for r in active:
        for p in (r.placement or {}).values():
            names = runs_by_node.setdefault(p.get("node_id") or "", [])
            if r.name not in names:
                names.append(r.name)
    node_ca = ctx.extras.get("node_ca", {})
    ca_fp = ctx.tls.ca_fingerprint() if ctx.tls else None

    out_nodes = []
    for n in shown:
        roles = n.interface_roles or {}
        # VLAN sub-interfaces a run creates (ens19.101) are not interfaces of their own here
        test_ifaces = sorted(i for i, role in roles.items()
                             if role == "test" and ("." not in i or i.split(".")[0] not in roles))
        out_nodes.append({
            "id": n.id, "name": n.name, "status": n.status, "online": ctx.hub.online(n.id),
            "connected": ctx.hub.connected(n.id), "mgmt_ip": n.mgmt_ip, "agent_version": n.agent_version,
            "runtime": (n.capabilities or {}).get("runtime"), "test_interfaces": test_ifaces,
            "stats": n.stats or {}, "last_seen": n.last_seen, "active_runs": runs_by_node.get(n.id, []),
            "trusts_ca": bool(ca_fp and node_ca.get(n.id) == ca_fp),
        })

    # firewalls and other integrations; interface addresses come from the FortiGate status poll
    out_integs = []
    gateways: dict[str, dict[str, Any]] = {}  # ip -> {integration_id, interface}
    for i in integs:
        status = i.status or {}
        ifaces = [x for x in status.get("interfaces", []) if x.get("ip")]
        for x in ifaces:
            gateways.setdefault(x["ip"], {"integration_id": i.id, "interface": x.get("name")})
        push = (i.config or {}).get("push") or {}
        out_integs.append({
            "id": i.id, "kind": i.kind, "name": i.name, "enabled": i.enabled, "host": (i.config or {}).get("host"),
            "ok": status.get("ok"), "error": status.get("error"), "checked_at": status.get("checked_at"),
            "model": status.get("model"), "version": status.get("version"), "hostname": status.get("hostname"),
            "trunk_interface": push.get("trunk_interface"), "interfaces": len(ifaces),
        })

    out_segments = []
    for seg in segments:
        gw = gateways.get(seg.gateway or "") if _in(seg.gateway, seg.cidr) else None
        out_segments.append({
            "id": seg.id, "name": seg.name, "zone_id": seg.zone_id, "vlan_id": seg.vlan_id, "cidr": seg.cidr,
            "gateway": seg.gateway,
            "gateway_on": gw,  # {integration_id, interface} when a known firewall interface owns the gateway
            "attachments": attachments.get(seg.id, []),
        })

    mgr = ctx.extras.get("integrations")
    syslog = {"port": mgr.port if mgr else None, **(mgr.stats if mgr else {})}
    return {
        "controller": {
            "name": ctx.settings.get("controller_name") or "otgen",
            "address": ctx.settings.get("controller_address"), "version": __version__,
            "https": ctx.tls is not None, "tls_mode": ("legacy" if ctx.tls.legacy else "ca") if ctx.tls else "off",
            "mcp_enabled": bool(ctx.settings.get("mcp_enabled")), "mcp_auth": ctx.settings.get("mcp_auth"),
            "syslog": syslog, "active_runs": [r.name for r in active],
        },
        "integrations": out_integs,
        "nodes": out_nodes,
        "zones": [{"id": z.id, "name": z.name, "color": z.color} for z in zones],
        "segments": out_segments,
    }
