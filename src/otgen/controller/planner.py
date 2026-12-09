"""Deployment planning: turns a scenario into per-node endpoint and flow deployments.

Pure functions without database access so they can be unit-tested and used for dry-run previews.
"""

from __future__ import annotations

import ipaddress
import zlib
from dataclasses import dataclass, field
from typing import Any

from otgen.core import registry
from otgen.core.models import EndpointDeploy, FlowDeploy, SafetyPolicy, ScenarioSpec
from otgen.core.net import allocate_ip, generate_mac, ip_in_cidrs


@dataclass
class SegmentInfo:
    id: str
    name: str
    cidr: str
    gateway: str | None = None
    vlan_id: int | None = None
    pool_start: str | None = None
    pool_end: str | None = None
    zone_id: str | None = None


@dataclass
class AttachmentInfo:
    segment_id: str
    node_id: str
    interface: str
    mode: str = "macvlan"


@dataclass
class NodeInfo:
    id: str
    name: str
    online: bool
    runtime: str = "netns"
    protocols: list[str] = field(default_factory=list)


@dataclass
class Issue:
    level: str  # error | warning | info
    message: str
    device_id: str | None = None
    connection_id: str | None = None
    fix: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


@dataclass
class Plan:
    endpoints: dict[str, list[EndpointDeploy]] = field(default_factory=dict)
    flows: dict[str, list[FlowDeploy]] = field(default_factory=dict)
    placement: dict[str, dict[str, Any]] = field(default_factory=dict)
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(i.level == "error" for i in self.issues)

    @property
    def node_ids(self) -> set[str]:
        return set(self.endpoints) | set(self.flows)


def flow_seed(seed: int, connection_id: str) -> int:
    return (seed * 1_000_003 + zlib.crc32(connection_id.encode())) & 0x7FFFFFFF


def phase_windows(spec: ScenarioSpec, connection_id: str) -> list[tuple[float, float]]:
    if not spec.phases:
        return []
    windows: list[tuple[float, float]] = []
    t = 0.0
    for phase in spec.phases:
        if phase.connections is None or connection_id in phase.connections:
            windows.append((t, t + phase.duration_s))
        t += phase.duration_s
    return windows or [(0.0, 0.0)]


def build_plan(
    spec: ScenarioSpec,
    segments: dict[str, SegmentInfo],
    attachments: list[AttachmentInfo],
    nodes: dict[str, NodeInfo],
    profile_vendors: dict[str, str],
    seed: int,
    safety: SafetyPolicy,
    used_ips: set[str] | None = None,
) -> Plan:
    plan = Plan()
    used = set(used_ips or ())
    load: dict[str, int] = {n: 0 for n in nodes}
    device_ip: dict[str, str] = {}
    device_node: dict[str, str] = {}
    plugins = registry.plugins()

    busy = set(used)  # addresses of devices in other active runs
    for d in spec.devices:
        if d.ip and not d.external and d.ip in busy:
            plan.issues.append(Issue("error", f"IP {d.ip} of '{d.name}' is already used by another running scenario.",
                                     device_id=d.id))
        if d.ip:
            used.add(d.ip)

    for d in spec.devices:
        if d.external:
            if not d.ip:
                plan.issues.append(Issue("error", f"External device '{d.name}' needs an IP address.", device_id=d.id))
                continue
            device_ip[d.id] = d.ip
            plan.placement[d.id] = {"external": True, "ip": d.ip}
            continue
        seg = segments.get(d.segment_id or "")
        if seg is None:
            plan.issues.append(Issue("error", f"Device '{d.name}' is not placed in a network segment.", device_id=d.id,
                                     fix={"action": "select_segment"}))
            continue
        candidates = [a for a in attachments if a.segment_id == seg.id and nodes.get(a.node_id)
                      and nodes[a.node_id].online]
        local_nodes = [n for n in nodes.values() if n.online and n.runtime == "local"]
        att: AttachmentInfo | None = None
        node_id: str | None = None
        if d.node_id:
            node = nodes.get(d.node_id)
            if not node or not node.online:
                plan.issues.append(Issue("error", f"Device '{d.name}' is pinned to a node that is offline.",
                                         device_id=d.id))
                continue
            att = next((a for a in candidates if a.node_id == d.node_id), None)
            if att is None and node.runtime != "local":
                plan.issues.append(Issue("error", f"Node '{node.name}' has no interface in segment '{seg.name}'.",
                                         device_id=d.id, fix={"action": "attach_segment", "segment_id": seg.id,
                                                              "node_id": node.id}))
                continue
            node_id = d.node_id
        elif candidates:
            att = min(candidates, key=lambda a: load.get(a.node_id, 0))
            node_id = att.node_id
        elif local_nodes:
            node_id = min(local_nodes, key=lambda n: load.get(n.id, 0)).id
        else:
            plan.issues.append(Issue(
                "error", f"Segment '{seg.name}' is not connected to any online node, so '{d.name}' cannot be placed.",
                device_id=d.id, fix={"action": "attach_segment", "segment_id": seg.id}))
            continue
        assert node_id is not None
        node = nodes[node_id]
        ip = d.ip
        if ip:
            if ipaddress.ip_address(ip) not in ipaddress.ip_network(seg.cidr, strict=False):
                plan.issues.append(Issue("error", f"IP {ip} of '{d.name}' is outside segment {seg.cidr}.",
                                         device_id=d.id))
                continue
        else:
            ip = allocate_ip(seg.cidr, used, seg.gateway, seg.pool_start, seg.pool_end)
            if ip is None:
                plan.issues.append(Issue("error", f"No free IP address left in segment '{seg.name}'.", device_id=d.id))
                continue
            used.add(ip)
        mac = d.mac or generate_mac(profile_vendors.get(d.profile or ""), d.id)
        for role in d.roles:
            if role.protocol not in plugins:
                plan.issues.append(Issue("error", f"Unknown protocol '{role.protocol}' on '{d.name}'.", device_id=d.id))
            elif node.protocols and role.protocol not in node.protocols:
                plan.issues.append(Issue("warning", f"Node '{node.name}' does not support '{role.protocol}'.",
                                         device_id=d.id))
        mode = "local" if node.runtime == "local" else (att.mode if att else "macvlan")
        ep = EndpointDeploy(
            device_id=d.id, name=d.name, ip=ip, prefix_len=ipaddress.ip_network(seg.cidr, strict=False).prefixlen,
            gateway=seg.gateway, mac=mac, interface=att.interface if att else None, vlan_id=seg.vlan_id,
            mode=mode,  # type: ignore[arg-type]
            roles=d.roles, tags=d.tags,
        )
        plan.endpoints.setdefault(node_id, []).append(ep)
        load[node_id] = load.get(node_id, 0) + 1
        device_ip[d.id] = ip
        device_node[d.id] = node_id
        plan.placement[d.id] = {"node_id": node_id, "node_name": node.name, "ip": ip, "mac": mac,
                                "interface": ep.interface, "vlan_id": seg.vlan_id, "segment_id": seg.id,
                                "mode": mode}

    for c in spec.connections:
        if not c.enabled:
            continue
        src = spec.device(c.source)
        dst = spec.device(c.target)
        label = c.name or f"{src.name if src else '?'} -> {dst.name if dst else '?'}"
        if src is None or dst is None:
            plan.issues.append(Issue("error", f"Connection '{label}' references a missing device.", connection_id=c.id))
            continue
        if src.external:
            plan.issues.append(Issue("error", f"Connection '{label}' starts at an external device; otgen can only "
                                     "generate traffic from simulated devices.", connection_id=c.id))
            continue
        plugin = plugins.get(c.protocol)
        if plugin is None:
            plan.issues.append(Issue("error", f"Unknown protocol '{c.protocol}' in '{label}'.", connection_id=c.id))
            continue
        if src.id not in device_node or dst.id not in device_ip:
            continue  # device issues already reported
        target_ip = c.target_address_override or device_ip[dst.id]
        if not ip_in_cidrs(target_ip, safety.allowed_cidrs):
            plan.issues.append(Issue("error", f"'{label}' targets {target_ip}, which is outside the allowed target "
                                     "ranges (Settings > Safety).", connection_id=c.id))
            continue
        role = next((r for r in dst.roles if r.protocol == c.protocol and r.role == "server"), None)
        if role is None and plugin.transport not in ("icmp",) and not dst.external:
            plan.issues.append(Issue("warning", f"'{dst.name}' has no {plugin.display_name} server role; "
                                     f"connection '{label}' will fail.", connection_id=c.id,
                                     fix={"action": "add_role", "device_id": dst.id, "protocol": c.protocol}))
        dangerous = [s.op for s in c.pattern.operations if (spec_op := plugin.operation(s.op)) and spec_op.dangerous]
        if dangerous and dst.external and not safety.allow_dangerous_on_external:
            plan.issues.append(Issue("error", f"'{label}' uses dangerous operations ({', '.join(dangerous)}) against "
                                     "an external device. Enable this in Settings > Safety first.",
                                     connection_id=c.id))
            continue
        unknown = [s.op for s in c.pattern.operations if plugin.operation(s.op) is None]
        if unknown:
            plan.issues.append(Issue("error", f"'{label}' uses unknown operations: {', '.join(unknown)}.",
                                     connection_id=c.id))
            continue
        params = dict(role.params) if role else {}
        port = c.target_port or params.get("port") or plugin.default_port
        flow = FlowDeploy(
            flow_id=c.id, name=label, source_device_id=src.id, target_device_id=dst.id, target_ip=target_ip,
            target_port=int(port) if port else None, protocol=c.protocol, pattern=c.pattern, target_params=params,
            target_tags=dst.tags, seed=flow_seed(seed, c.id), active_windows=phase_windows(spec, c.id),
        )
        plan.flows.setdefault(device_node[src.id], []).append(flow)

    if not spec.devices:
        plan.issues.append(Issue("error", "The scenario has no devices yet."))
    elif not any(plan.flows.values()) and plan.ok:
        plan.issues.append(Issue("warning", "No connections are defined, so no client traffic will be generated."))
    return plan
