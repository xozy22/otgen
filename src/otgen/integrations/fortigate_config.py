"""Configure a FortiGate from the otgen model: VLAN interfaces, addresses, services, firewall policies, application
control, IPS and syslog to the controller.

Safety rules
* otgen manages only objects whose name starts with the prefix (``otgen-``). It never changes or deletes anything
  else. The one exception: an existing VLAN interface on the trunk port with an otgen segment's VLAN ID is taken
  over under its existing name (FortiOS allows only one interface per VLAN ID); it is never deleted.
* Every change is previewed first. Applying recomputes the plan and refuses to run if it differs from the preview
  (the FortiGate or the otgen model changed in between).
* A syslog slot that already sends to another server (e.g. a SIEM) is never touched; otgen uses a free slot.

The otgen communication policy (zone -> zone, protocol, operation category: allow/block) becomes:
* per zone pair one accept policy with the allowed services; protocols of which only some operations are allowed
  get an application control list that blocks the forbidden operation categories;
* deny policies above it for protocols that are entirely forbidden while the zone pair allows "everything";
* one final deny policy with logging (the communication that the policy does not allow).
"""

from __future__ import annotations

import hashlib
import ipaddress
import itertools
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from otgen.integrations.fortigate_apps import allowed_signatures, enforceable, identifiable, signatures_for
from otgen.integrations.fortigate_ips import ANOMALY_APPS, anomaly_apps, anomaly_rules, select_rules

PREFIX = "otgen-"
SYSLOG_SLOTS = ("log.syslogd", "log.syslogd2", "log.syslogd3", "log.syslogd4")
KINDS = ("interface", "address", "addrgrp", "service", "servicegrp", "applist", "ips", "policy", "syslog")
KIND_LABEL = {"interface": "VLAN interfaces", "address": "Address objects", "addrgrp": "Address groups",
              "service": "Services", "servicegrp": "Service groups",
              "applist": "Application control", "ips": "Intrusion prevention", "policy": "Firewall policies",
              "syslog": "Logging to otgen"}
PATHS = {"interface": "/api/v2/cmdb/system/interface", "address": "/api/v2/cmdb/firewall/address",
         "service": "/api/v2/cmdb/firewall.service/custom", "applist": "/api/v2/cmdb/application/list",
         "ips": "/api/v2/cmdb/ips/sensor", "policy": "/api/v2/cmdb/firewall/policy",
         "addrgrp": "/api/v2/cmdb/firewall/addrgrp", "servicegrp": "/api/v2/cmdb/firewall.service/group"}
# otgen creates no groups, but removes leftover otgen-* groups (e.g. from a hand-built lab): they would keep
# the old otgen-* addresses and services in use
GROUP_KINDS = ("addrgrp", "servicegrp")

# ports of the simulated servers, by protocol (more are added from the device roles of the scenarios)
DEFAULT_PORTS: dict[str, list[tuple[str, int]]] = {
    "modbus": [("tcp", 502)], "s7": [("tcp", 102)], "opcua": [("tcp", 4840)], "dnp3": [("tcp", 20000)],
    "iec104": [("tcp", 2404)], "enip": [("tcp", 44818), ("udp", 44818), ("udp", 2222)], "bacnet": [("udp", 47808)],
    "mqtt": [("tcp", 1883)], "snmp": [("udp", 161)], "http": [("tcp", 80)], "throughput": [("tcp", 5201)],
    "mms": [("tcp", 102)], "fins": [("udp", 9600)], "melsec": [("tcp", 5007)], "knx": [("udp", 3671)],
    "fox": [("tcp", 1911)], "hartip": [("tcp", 5094)], "srtp": [("tcp", 18245)], "pcworx": [("tcp", 1962)],
}
ICMP_SERVICE = "PING"  # built into every FortiGate
SUSPICIOUS = "suspicious"  # app_rules key: protocols whose suspicious operations application control blocks
# not configured on the firewall: layer 2, replays, and test traffic that must never get a rule of its own
NOT_ROUTED = {"goose", "profinet_dcp", "replay", "masquerade"}


class FortiConfigError(Exception):
    """A user-facing problem (shown as is)."""


# ------------------------------------------------------------------------------------------- input model
@dataclass(frozen=True)
class ZoneIn:
    id: str
    name: str


@dataclass(frozen=True)
class SegmentIn:
    id: str
    name: str
    zone_id: str | None
    vlan_id: int | None
    cidr: str
    gateway: str | None


@dataclass
class Options:
    trunk_interface: str
    syslog_server: str | None = None  # controller IP; None = leave logging alone
    ips: bool = True  # virtual patching: block known vulnerabilities of the devices' vendors and protocols
    ips_anomalies: bool = False  # also block suspicious OT operations everywhere (stricter than the policy)
    strict_apps: bool = False  # application control allow lists: only the allowed protocols pass, not just their ports
    prefix: str = PREFIX


@dataclass
class ModelIn:
    zones: list[ZoneIn]
    segments: list[SegmentIn]
    default_outcome: str
    rules: list[dict[str, Any]]
    categories: dict[str, list[str]]  # protocol -> operation categories it has
    ports: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    vendors: list[str] = field(default_factory=list)  # vendors of the simulated devices
    protocols_in_use: list[str] = field(default_factory=list)


def outcome(model: ModelIn, src: str, dst: str, protocol: str, category: str) -> str:
    """Most specific matching rule wins (same rule as the otgen policy editor)."""
    best: tuple[int, str] | None = None
    for r in model.rules:
        if r.get("source_zone") not in ("*", src) or r.get("target_zone") not in ("*", dst):
            continue
        if r.get("protocol", "*") not in ("*", protocol) or r.get("category", "*") not in ("*", category):
            continue
        score = sum(1 for k in ("source_zone", "target_zone", "protocol", "category") if r.get(k, "*") != "*")
        if best is None or score >= best[0]:
            best = (score, str(r.get("outcome", "allow")))
    return best[1] if best else model.default_outcome


def _allows_everything(model: ModelIn, src: str, dst: str) -> bool:
    return outcome(model, src, dst, "\x00any", "\x00any") == "allow"


def slug(text: str, limit: int) -> str:
    """Readable short name: whole words while they fit ("Protection / IEDs" -> "protection")."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    out = ""
    for w in words:
        candidate = f"{out}-{w}" if out else w
        if len(candidate) > limit:
            break
        out = candidate
    return out or (words[0][:limit] if words else "zone")


# ------------------------------------------------------------------------------------------- desired state
@dataclass
class Desired:
    kind: str
    name: str
    body: dict[str, Any]
    label: str  # what it is, in words
    match: dict[str, Any] = field(default_factory=dict)  # how to find an existing object (interfaces: by VLAN)


@dataclass
class DesiredState:
    objects: list[Desired]
    warnings: list[str]
    policy_order: list[str]
    app_rules: dict[str, dict[str, set[str]]]  # applist name -> protocol -> blocked categories
    ips_scope: dict[str, Any] = field(default_factory=dict)
    # applist name -> allow list: {"protocols": [...], "unknown": "block" | "pass"} (only with strict_apps)
    app_allow: dict[str, dict[str, Any]] = field(default_factory=dict)


def build_desired(model: ModelIn, opts: Options) -> DesiredState:
    p = opts.prefix
    warnings: list[str] = []
    objs: list[Desired] = []
    zones = {z.id: z for z in model.zones}
    seg_by_zone: dict[str, list[SegmentIn]] = {}
    for seg in model.segments:
        if not seg.zone_id or seg.zone_id not in zones:
            warnings.append(f"Segment '{seg.name}' is not assigned to a zone - it is not configured on the firewall.")
            continue
        if not seg.vlan_id:
            warnings.append(f"Segment '{seg.name}' has no VLAN ID - it is not configured on the firewall.")
            continue
        if not seg.gateway:
            warnings.append(f"Segment '{seg.name}' has no gateway - the firewall interface needs it as its address.")
            continue
        seg_by_zone.setdefault(seg.zone_id, []).append(seg)

    intf_of: dict[str, str] = {}  # segment id -> interface name (placeholder for VLAN takeover, fixed in plan())
    addr_of: dict[str, str] = {}
    for zid in sorted(seg_by_zone, key=lambda z: zones[z].name):
        for seg in sorted(seg_by_zone[zid], key=lambda s: s.vlan_id or 0):
            net = ipaddress.ip_network(seg.cidr, strict=False)
            name = f"{p}v{seg.vlan_id}"
            intf_of[seg.id] = name
            objs.append(Desired("interface", name, {
                "name": name, "type": "vlan", "interface": opts.trunk_interface, "vlanid": seg.vlan_id,
                "ip": f"{seg.gateway} {net.netmask}", "allowaccess": "ping", "role": "lan",
                "alias": seg.name[:25], "description": f"otgen segment '{seg.name}' (zone {zones[zid].name})"},
                f"VLAN {seg.vlan_id} on {opts.trunk_interface} - {seg.name}, gateway {seg.gateway}",
                {"vlanid": seg.vlan_id, "interface": opts.trunk_interface}))
            aname = f"{p}net-{seg.vlan_id}"
            addr_of[seg.id] = aname
            objs.append(Desired("address", aname, {"name": aname, "type": "ipmask",
                                                   "subnet": f"{net.network_address} {net.netmask}",
                                                   "comment": f"otgen segment {seg.name}"},
                                f"{net} - {seg.name}"))

    routed = [proto for proto in sorted(model.categories) if proto not in NOT_ROUTED]
    svc_of: dict[str, str] = {}
    for proto in routed:
        if proto == "icmp":
            svc_of[proto] = ICMP_SERVICE
            continue
        ports = sorted(set(model.ports.get(proto, []) + DEFAULT_PORTS.get(proto, [])))
        if not ports:
            continue
        tcp = " ".join(str(port) for t, port in ports if t == "tcp")
        udp = " ".join(str(port) for t, port in ports if t == "udp")
        name = f"{p}svc-{proto}"[:79]
        svc_of[proto] = name
        objs.append(Desired("service", name, {"name": name, "tcp-portrange": tcp,
                                              "udp-portrange": udp, "comment": f"otgen protocol {proto}"},
                            f"{proto}: " + ", ".join(f"{t.upper()} {port}" for t, port in ports)))

    ips_name = f"{p}ips"
    ips_scope = {"vendors": sorted(set(model.vendors)), "protocols": sorted(set(model.protocols_in_use)),
                 "anomalies": opts.ips_anomalies}
    if opts.ips:
        # entries are completed in plan() from the firewall's IPS database (rule IDs differ between versions)
        objs.append(Desired("ips", ips_name, {"name": ips_name, "comment": "otgen: virtual patching",
                                              "extended-log": "enable"},
                            "Virtual patching for the simulated devices"))

    zone_ids = [z for z in sorted(seg_by_zone, key=lambda z: zones[z].name)]
    all_intfs = [intf_of[s.id] for z in zone_ids for s in seg_by_zone[z]]
    all_addrs = [addr_of[s.id] for z in zone_ids for s in seg_by_zone[z]]
    policies: list[Desired] = []
    app_rules: dict[str, dict[str, set[str]]] = {}
    app_allow: dict[str, dict[str, Any]] = {}
    used_names: set[str] = set()

    def unique(name: str) -> str:
        base, n = name[:35], 2
        while name in used_names or len(name) > 35:
            name = f"{base[:32]}-{n}"
            n += 1
        used_names.add(name)
        return name

    for src in zone_ids:
        for dst in zone_ids:
            if src == dst and len(seg_by_zone[src]) < 2:
                continue  # one segment per zone: traffic inside it never reaches the firewall
            sname, dname = zones[src].name, zones[dst].name
            s_intf = [intf_of[s.id] for s in seg_by_zone[src]]
            d_intf = [intf_of[s.id] for s in seg_by_zone[dst]]
            s_addr = [addr_of[s.id] for s in seg_by_zone[src]]
            d_addr = [addr_of[s.id] for s in seg_by_zone[dst]]
            everything = _allows_everything(model, src, dst)
            allowed: list[str] = []
            denied: list[str] = []
            restricted: dict[str, set[str]] = {}
            for proto in routed:
                if proto not in svc_of:
                    continue
                cats = model.categories.get(proto) or ["*"]
                per_cat = {c: outcome(model, src, dst, proto, c) for c in cats}
                if not any(v == "allow" for v in per_cat.values()):
                    if everything:
                        denied.append(proto)
                    continue
                allowed.append(proto)
                blocked = {c for c, v in per_cat.items() if v != "allow"}
                if blocked:
                    if enforceable(proto):
                        restricted[proto] = blocked
                    else:
                        warnings.append(f"{sname} -> {dname}: {proto} is allowed but its operations "
                                        f"{', '.join(sorted(blocked))} cannot be told apart by the firewall "
                                        "(no application control signatures) - they pass too.")
            pair = f"{sname} -> {dname}"
            if denied:
                name = unique(f"{p}{slug(sname, 11)}-{slug(dname, 11)}-deny")
                policies.append(Desired("policy", name, {
                    "name": name, "srcintf": s_intf, "dstintf": d_intf, "srcaddr": s_addr, "dstaddr": d_addr,
                    "action": "deny", "service": [svc_of[x] for x in denied], "schedule": "always",
                    "logtraffic": "all", "comments": f"otgen: {pair} - forbidden: {', '.join(denied)}"},
                    f"{pair}: deny {', '.join(denied)}"))
            if not allowed and not everything:
                continue
            body: dict[str, Any] = {
                "name": "", "srcintf": s_intf, "dstintf": d_intf, "srcaddr": s_addr, "dstaddr": d_addr,
                "action": "accept", "service": ["ALL"] if everything else [svc_of[x] for x in allowed],
                "schedule": "always", "logtraffic": "all", "utm-status": "enable", "inspection-mode": "flow",
                "ssl-ssh-profile": "no-inspection", "application-list": "",
                "ips-sensor": ips_name if opts.ips else "",
                "comments": f"otgen: {pair} - " + ("everything" if everything else ", ".join(allowed)),
            }
            text = f"{pair}: allow " + ("everything" if everything else ", ".join(allowed))
            rules: dict[str, set[str]] = dict(restricted)
            if opts.ips_anomalies:  # "block suspicious OT operations" also where the policy allows the protocol
                risky = {x for x in (routed if everything else allowed) if x in ANOMALY_APPS}
                if risky:
                    rules[SUSPICIOUS] = risky
            allow_only: dict[str, Any] = {}
            if opts.strict_apps and not everything and allowed:
                # the port alone is not enough: only these protocols may use the allowed ports
                unknown = sorted(x for x in allowed if not identifiable(x))
                if unknown:
                    warnings.append(f"{pair}: application control cannot recognise {', '.join(unknown)} - "
                                    "unidentified traffic stays allowed on this policy (other protocols on the "
                                    "allowed ports are still blocked).")
                # and each allowed protocol only on its standard port (HTTP may not use 502 either), unless a
                # simulated device listens elsewhere: the firewall only knows the standard ports
                custom = sorted({f"{x} {t.upper()}/{port}" for x in allowed for t, port in model.ports.get(x, [])
                                 if (t, port) not in DEFAULT_PORTS.get(x, [])})
                if custom:
                    warnings.append(f"{pair}: {', '.join(custom)} is not the standard port - protocols are not "
                                    "bound to their standard ports on this policy.")
                allow_only = {"protocols": sorted(allowed), "unknown": "pass" if unknown else "block",
                              "default_ports": not custom}
            if rules or allow_only:
                aname = f"{p}ac-{hashlib.sha256(pair.encode()).hexdigest()[:8]}"
                app_rules[aname] = rules
                if allow_only:
                    app_allow[aname] = allow_only
                body["application-list"] = aname
                limits = "; ".join(f"{x}: no {', '.join(sorted(c))}" for x, c in sorted(restricted.items()))
                if SUSPICIOUS in rules:
                    limits = "; ".join(filter(None, [limits, "suspicious OT operations blocked"]))
                if allow_only:
                    limits = "; ".join(filter(None, [limits, "other protocols on these ports blocked"]))
                body["comments"] += f" ({limits})"
                text += f" ({limits})"
            name = unique(f"{p}{slug(sname, 12)}-to-{slug(dname, 12)}")
            body["name"] = name
            policies.append(Desired("policy", name, body, text))

    if zone_ids:
        action = "deny" if model.default_outcome != "allow" else "accept"
        name = unique(f"{p}default-{'deny' if action == 'deny' else 'allow'}")
        body = {"name": name, "srcintf": all_intfs, "dstintf": all_intfs, "srcaddr": all_addrs,
                "dstaddr": all_addrs, "action": action, "service": ["ALL"], "schedule": "always",
                "logtraffic": "all", "comments": "otgen: everything the communication policy does not allow"}
        if action == "accept":
            body.update({"utm-status": "enable", "inspection-mode": "flow", "ssl-ssh-profile": "no-inspection",
                         "ips-sensor": ips_name if opts.ips else ""})
        policies.append(Desired("policy", name, body, "Everything else between the zones: "
                                + ("denied and logged" if action == "deny" else "allowed")))

    # application lists are completed in plan() once the FortiGate's signature IDs are known
    for aname, rules in app_rules.items():
        parts = [f"suspicious operations of {', '.join(sorted(c))}" if x == SUSPICIOUS
                 else f"{x}: block {', '.join(sorted(c))}" for x, c in sorted(rules.items())]
        if aname in app_allow:
            parts.append(f"only {', '.join(app_allow[aname]['protocols'])} - everything else blocked")
        objs.append(Desired("applist", aname, {"name": aname}, "; ".join(parts)))
    objs.extend(policies)
    if opts.syslog_server:
        objs.append(Desired("syslog", "syslog", {"status": "enable", "server": opts.syslog_server, "mode": "udp",
                                                 "port": 514, "format": "default"},
                            f"Send traffic, application control and IPS logs to otgen ({opts.syslog_server})"))
    return DesiredState(objs, warnings, [x.name for x in policies], app_rules, ips_scope, app_allow)


# ------------------------------------------------------------------------------------------- plan
@dataclass
class Action:
    kind: str
    op: str  # create | update | delete | keep | adopt
    name: str
    label: str
    changes: list[str] = field(default_factory=list)
    body: dict[str, Any] = field(default_factory=dict)
    mkey: str | int | None = None
    path: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "op": self.op, "name": self.name, "label": self.label, "changes": self.changes}


@dataclass
class Plan:
    actions: list[Action]
    warnings: list[str]
    policy_order: list[str]
    digest: str

    def summary(self) -> dict[str, int]:
        out = {"create": 0, "update": 0, "delete": 0, "keep": 0}
        for a in self.actions:
            out["update" if a.op == "adopt" else a.op] += 1
        return out

    def as_dict(self) -> dict[str, Any]:
        groups = []
        for kind in KINDS:
            items = [a.as_dict() for a in self.actions if a.kind == kind]
            if items:
                groups.append({"kind": kind, "label": KIND_LABEL[kind], "actions": items})
        return {"groups": groups, "warnings": self.warnings, "summary": self.summary(), "digest": self.digest,
                "changes": sum(1 for a in self.actions if a.op != "keep")}


def _names(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v.get("name") if isinstance(v, dict) else v) for v in value]
    return [] if value in (None, "") else [str(value)]


def _ref(names: list[str]) -> list[dict[str, str]]:
    return [{"name": n} for n in names]


_LIST_FIELDS = {"srcintf", "dstintf", "srcaddr", "dstaddr", "service"}


def _diff(kind: str, want: dict[str, Any], have: dict[str, Any]) -> list[str]:
    changes = []
    for key, value in want.items():
        if key in ("name", "entries", "type", "vlanid", "interface", "comments", "comment", "description"):
            continue
        cur = have.get(key)
        if key in _LIST_FIELDS:
            if sorted(_names(cur)) != sorted(_names(value)):
                changes.append(f"{key}: {', '.join(_names(cur)) or '-'} -> {', '.join(_names(value)) or '-'}")
        elif key == "allowaccess":
            if not set(str(value).split()) <= set(str(cur or "").split()):
                changes.append(f"allow access: {cur or '-'} -> {cur + ' ' if cur else ''}{value}")
        elif key == "port":
            if int(cur or 0) != int(value):
                changes.append(f"port: {cur} -> {value}")
        elif str(cur if cur is not None else "") != str(value):
            changes.append(f"{key}: {cur if cur not in (None, '') else '-'} -> {value if value != '' else '-'}")
    return changes


def _entries_norm(entries: Any) -> list[dict[str, Any]]:
    """Comparable form of application list / IPS sensor entries."""
    def ids(v: Any) -> list[int]:
        # IPS sensor entries also have filter fields such as "application": "all" (a string, not a list)
        if not isinstance(v, list):
            return []
        return sorted(int(x.get("id") or 0) if isinstance(x, dict) else int(x) for x in v)

    return [{"application": ids(e.get("application")), "rule": ids(e.get("rule")), "action": e.get("action") or "",
             "severity": _severity(e.get("severity")), "status": e.get("status") or ""}
            for e in entries or []]


def _severity(value: Any) -> str:
    # FortiOS 8.0 answers "all" for entries without a severity filter (e.g. a list of signatures)
    text = " ".join(sorted(str(value or "").split()))
    return "" if text == "all" else text


def _entries_changes(want: Any, have: Any) -> list[str]:
    """What differs between the wanted and the existing entries, in words."""
    w, h = _entries_norm(want), _entries_norm(have)
    if len(w) != len(h):
        return [f"entries: {len(h)} -> {len(w)}"]
    out = []
    for i, (a, b) in enumerate(zip(w, h, strict=True), start=1):
        for key in a:
            if a[key] == b[key]:
                continue
            if isinstance(a[key], list):
                added, removed = len(set(a[key]) - set(b[key])), len(set(b[key]) - set(a[key]))
                out.append(f"entry {i} {key}: +{added} / -{removed} signatures")
            else:
                out.append(f"entry {i} {key}: {b[key] or '-'} -> {a[key] or '-'}")
    return out


def plan(state: DesiredState, current: dict[str, Any], opts: Options) -> Plan:
    """Compare the desired objects with what is on the FortiGate. current: {kind: [objects]} plus 'apps' and syslog."""
    p = opts.prefix
    actions: list[Action] = []
    warnings = list(state.warnings)
    rename: dict[str, str] = {}  # desired interface name -> existing interface name (VLAN takeover)

    have_intf = {str(i.get("name")): i for i in current.get("interface", [])}
    for d in [o for o in state.objects if o.kind == "interface"]:
        existing = next((i for i in have_intf.values() if str(i.get("type")) == "vlan"
                         and int(i.get("vlanid") or -1) == d.match["vlanid"]
                         and str(i.get("interface")) == d.match["interface"]), None)
        if existing is None and d.name in have_intf:
            raise FortiConfigError(f"Interface {d.name} exists but is not VLAN {d.match['vlanid']} on "
                                   f"{d.match['interface']} - rename or remove it first.")
        if existing is None:
            actions.append(Action("interface", "create", d.name, d.label, body=d.body, mkey=d.name))
            continue
        ename = str(existing["name"])
        rename[d.name] = ename
        body = {k: v for k, v in d.body.items() if k not in ("name", "type", "interface", "vlanid")}
        if not ename.startswith(p):
            body.pop("description", None)  # keep the description of an interface we only take over
        changes = _diff("interface", body, existing)
        op = ("adopt" if changes else "keep") if not ename.startswith(p) else ("update" if changes else "keep")
        label = d.label + ("" if ename.startswith(p) else f" - existing interface '{ename}' is taken over")
        actions.append(Action("interface", op, ename, label, changes, body, ename))
    for name, i in have_intf.items():
        if name.startswith(p) and name not in {a.name for a in actions if a.kind == "interface"}:
            actions.append(Action("interface", "delete", name, f"VLAN {i.get('vlanid')} - no longer an otgen segment",
                                  mkey=name))

    def fix(names: list[str]) -> list[str]:
        return [rename.get(n, n) for n in names]

    apps = current.get("apps", [])
    for kind in ("address", "service", "applist", "ips"):
        have = {str(o.get("name")): o for o in current.get(kind, [])}
        wanted = [o for o in state.objects if o.kind == kind]
        for d in wanted:
            body = dict(d.body)
            if kind == "applist":
                blocked_ids: list[int] = []
                for proto, cats in sorted(state.app_rules.get(d.name, {}).items()):
                    if proto == SUSPICIOUS:
                        found = anomaly_apps(apps, cats)
                        if not found:
                            warnings.append("The application control signatures for suspicious OT operations "
                                            "were not found on the firewall.")
                        blocked_ids += [int(a["id"]) for a in found]
                        continue
                    sigs = signatures_for(apps, proto, cats)
                    if not sigs:
                        warnings.append(f"No application control signatures found on the firewall for {proto} "
                                        f"({', '.join(sorted(cats))}) - update the FortiGuard application database.")
                    blocked_ids += [int(a["id"]) for a in sigs]
                body.update(_applist_body(d.label, blocked_ids, state.app_allow.get(d.name), apps, warnings))
            label = d.label
            if kind == "ips":
                body, label = _ips_body(body, state.ips_scope, current.get("ips_rules", []), warnings)
            cur = have.get(d.name)
            if cur is None:
                actions.append(Action(kind, "create", d.name, label, body=body, mkey=d.name))
                continue
            changes = _diff(kind, body, cur)
            if "entries" in body:
                changes += _entries_changes(body["entries"], cur.get("entries"))
            actions.append(Action(kind, "update" if changes else "keep", d.name, label, changes, body, d.name))
        for name in have:
            if name.startswith(p) and name not in {o.name for o in wanted}:
                actions.append(Action(kind, "delete", name, "no longer needed", mkey=name))

    for kind in GROUP_KINDS:
        for grp in current.get(kind, []):
            name = str(grp.get("name") or "")
            if name.startswith(p):
                members = ", ".join(_names(grp.get("member"))) or "empty"
                actions.append(Action(kind, "delete", name, f"leftover group ({members})", mkey=name))

    have_pol = [x for x in current.get("policy", [])]
    by_name = {str(x.get("name")): x for x in have_pol if x.get("name")}
    wanted_pol = [o for o in state.objects if o.kind == "policy"]
    for d in wanted_pol:
        body = dict(d.body)
        for key in ("srcintf", "dstintf"):
            body[key] = fix(body[key])
        cur = by_name.get(d.name)
        api_body = {k: (_ref(v) if k in _LIST_FIELDS else v) for k, v in body.items()}
        if cur is None:
            actions.append(Action("policy", "create", d.name, d.label, body=api_body))
            continue
        changes = _diff("policy", body, cur)
        actions.append(Action("policy", "update" if changes else "keep", d.name, d.label, changes, api_body,
                              int(cur.get("policyid"))))
    for x in have_pol:
        name = str(x.get("name") or "")
        if name.startswith(p) and name not in {o.name for o in wanted_pol}:
            actions.append(Action("policy", "delete", name, f"policy #{x.get('policyid')} - replaced",
                                  mkey=int(x.get("policyid"))))
    ours = set(rename.values()) | {o.name for o in state.objects if o.kind == "interface"}
    for x in have_pol:
        name = str(x.get("name") or "")
        if name.startswith(p):
            continue
        used = set(_names(x.get("srcintf"))) | set(_names(x.get("dstintf")))
        if used & ours or "any" in used:
            warnings.append(f"Policy #{x.get('policyid')} '{name or '(no name)'}' is not managed by otgen but "
                            f"uses {', '.join(sorted(used & ours) or ['any'])} - it may match otgen traffic first.")

    syslog = next((o for o in state.objects if o.kind == "syslog"), None)
    if syslog:
        slots = current.get("syslog", {})
        target = syslog.body["server"]
        slot = next((s for s in SYSLOG_SLOTS if str(slots.get(s, {}).get("server", "")) == target), None)
        slot = slot or next((s for s in SYSLOG_SLOTS if slots.get(s, {}).get("status") != "enable"
                             and str(slots.get(s, {}).get("server", "")) in ("", "0.0.0.0")), None)
        if slot is None:
            warnings.append("All four syslog slots of the firewall send to other servers - otgen does not change "
                            "them. Free one, or send the logs to otgen via FortiAnalyzer.")
        else:
            cur = slots.get(slot, {})
            changes = _diff("syslog", syslog.body, cur)
            label = syslog.label + f" (slot {slot.replace('log.', '')})"
            actions.append(Action("syslog", "update" if changes else "keep", slot, label, changes, syslog.body,
                                  path=f"/api/v2/cmdb/{slot}/setting"))

    digest = hashlib.sha256(json.dumps([[a.kind, a.op, a.name, a.body, a.changes] for a in actions],
                                       sort_keys=True, default=str).encode()).hexdigest()[:16]
    return Plan(actions, warnings, state.policy_order, digest)


def _applist_body(label: str, blocked_ids: list[int], allow: dict[str, Any] | None, apps: list[dict[str, Any]],
                  warnings: list[str]) -> dict[str, Any]:
    """Application list entries, first match wins: blocked operations, then what may pass.

    Without an allow list everything else passes (entry 2). With one, only the signatures of the allowed protocols
    pass, each on its standard port only; other applications (e.g. HTTPS, SSH on an OT port) and unidentified
    traffic are blocked."""
    blocked = sorted(set(blocked_ids))
    entries: list[dict[str, Any]] = []
    if blocked:
        entries.append({"id": 1, "application": [{"id": i} for i in blocked], "action": "block", "log": "enable"})
    body: dict[str, Any] = {"comment": f"otgen: {label}"[:255], "other-application-log": "enable",
                            "unknown-application-log": "enable"}
    if not allow:
        entries.append({"id": 2, "action": "pass", "log": "enable"})
        return {**body, "entries": entries, "other-application-action": "pass", "unknown-application-action": "pass",
                "enforce-default-app-port": "disable"}
    passed: set[int] = set()
    for proto in allow["protocols"]:
        sigs = allowed_signatures(apps, proto)
        if identifiable(proto) and not sigs:
            warnings.append(f"No application control signatures found on the firewall for {proto} - it would be "
                            "blocked by the allow list. Update the FortiGuard application database.")
        passed |= {int(a["id"]) for a in sigs}
    passed -= set(blocked)
    if passed:
        entries.append({"id": 2, "application": [{"id": i} for i in sorted(passed)], "action": "pass",
                        "log": "enable"})
    return {**body, "entries": entries, "other-application-action": "block",
            "unknown-application-action": allow["unknown"],
            "enforce-default-app-port": "enable" if allow.get("default_ports") else "disable"}


def _ips_body(body: dict[str, Any], scope: dict[str, Any], rules: list[dict[str, Any]],
              warnings: list[str]) -> tuple[dict[str, Any], str]:
    """IPS sensor entries. The first matching entry decides, so the blocking entries come first."""
    entries: list[dict[str, Any]] = []
    parts: list[str] = []
    if not rules:
        warnings.append("The firewall did not list its IPS signatures - virtual patching only uses the signatures "
                        "that are enabled by default. Check that the API admin may read IPS settings.")
    else:
        ids, coverage = select_rules(rules, scope.get("vendors", []), scope.get("protocols", []))
        if ids:
            entries.append({"id": 1, "rule": [{"id": i} for i in ids], "status": "enable", "action": "block",
                            "log": "enable", "log-packet": "enable"})
            covered = ", ".join(f"{k} {v}" for k, v in sorted(coverage.items()) if v)
            parts.append(f"{len(ids)} vulnerability signatures set to block ({covered})")
        missing = sorted(k for k, v in coverage.items() if not v)
        if missing:
            warnings.append(f"No vulnerability signatures on the firewall for: {', '.join(missing)}.")
        if scope.get("anomalies"):
            anomalies = anomaly_rules(rules)
            if anomalies:
                entries.append({"id": 2, "rule": [{"id": i} for i in anomalies], "status": "enable",
                                "action": "block", "log": "enable", "log-packet": "enable"})
                parts.append(f"{len(anomalies)} suspicious OT operations blocked everywhere")
            else:
                warnings.append("The signatures for suspicious OT operations were not found on the firewall.")
    entries.append({"id": len(entries) + 1, "severity": "medium high critical", "status": "default",
                    "action": "default", "log": "enable", "log-packet": "enable"})
    parts.append("all other known vulnerabilities (medium and above) with their default action")
    return {**body, "entries": entries}, "Virtual patching: " + "; ".join(parts)


# ------------------------------------------------------------------------------------------- read / apply
async def read_current(client: Any, opts: Options) -> dict[str, Any]:
    current: dict[str, Any] = {}
    for kind, path in PATHS.items():
        current[kind] = await client.get(path) or []
    current["apps"] = await client.get("/api/v2/cmdb/application/name", format="id|name") or []
    try:
        current["ips_rules"] = await client.get("/api/v2/cmdb/ips/rule", format="name|rule-id|severity") or []
    except Exception:  # older releases do not list predefined signatures; reported in plan()
        current["ips_rules"] = []
    syslog: dict[str, Any] = {}
    for slot in SYSLOG_SLOTS:
        try:
            data = await client.get(f"/api/v2/cmdb/{slot}/setting")
        except Exception:  # noqa: S112 - this model has fewer syslog slots
            continue
        syslog[slot] = data if isinstance(data, dict) else (data[0] if data else {})
    current["syslog"] = syslog
    if opts.trunk_interface not in {str(i.get("name")) for i in current["interface"]}:
        raise FortiConfigError(f"The firewall has no interface '{opts.trunk_interface}' (the trunk to the nodes).")
    return current


# New objects and policies first, old policies only afterwards: if a step fails, the previous rules are still
# in place instead of the zones being cut off. Objects are deleted once no policy uses them any more.
ORDER = [("interface", "create"), ("interface", "update"), ("interface", "adopt"),
         ("address", "create"), ("address", "update"), ("service", "create"), ("service", "update"),
         ("applist", "create"), ("applist", "update"), ("ips", "create"), ("ips", "update"),
         ("policy", "create"), ("policy", "update"), ("policy", "delete"), ("applist", "delete"), ("ips", "delete"),
         ("servicegrp", "delete"), ("addrgrp", "delete"), ("service", "delete"), ("address", "delete"),
         ("interface", "delete"), ("syslog", "update")]


async def apply(client: Any, the_plan: Plan) -> list[dict[str, Any]]:
    """Carry out a plan in dependency order. Stops at the first error; returns what was done."""
    log: list[dict[str, Any]] = []
    for kind, op in ORDER:
        for a in [x for x in the_plan.actions if x.kind == kind and x.op == op]:
            path = a.path or PATHS[kind]
            try:
                if op == "delete":
                    await client.delete(f"{path}/{quote(str(a.mkey), safe='')}")
                elif op == "create":
                    await client.post(path, a.body)
                elif kind == "syslog":
                    await client.put(path, a.body)
                else:
                    await client.put(f"{path}/{quote(str(a.mkey), safe='')}", a.body)
            except Exception as exc:  # reported to the user; nothing else is attempted
                log.append({"kind": kind, "op": op, "name": a.name, "ok": False, "error": str(exc)})
                return log
            log.append({"kind": kind, "op": op, "name": a.name, "ok": True})
    try:
        moved = await order_policies(client, the_plan.policy_order)
        if moved:
            log.append({"kind": "policy", "op": "order", "name": f"{moved} moved", "ok": True})
    except Exception as exc:
        log.append({"kind": "policy", "op": "order", "name": "policy order", "ok": False, "error": str(exc)})
    return log


async def order_policies(client: Any, order: list[str]) -> int:
    """Put the otgen policies into the planned order (FortiGate matches the first policy top-down)."""
    policies = await client.get(PATHS["policy"]) or []
    ids = {str(x.get("name")): int(x["policyid"]) for x in policies if x.get("name") in order}
    moved = 0
    for prev, name in itertools.pairwise(order):
        current = [str(x.get("name")) for x in await client.get(PATHS["policy"]) or []]
        if prev in current and name in current and current.index(name) < current.index(prev):
            await client.put(f"{PATHS['policy']}/{ids[name]}", {}, action="move", after=ids[prev])
            moved += 1
    return moved
