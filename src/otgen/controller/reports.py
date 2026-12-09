"""Run reports: HTML (printable to PDF), JUnit XML, CSV and JSON."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from jinja2 import Environment, select_autoescape

from otgen.controller.explain import (
    CATEGORY_PHRASE,
    EXPECTED_PHRASE,
    HEADLINE,
    expected_kind,
    explain,
    firewall_story,
    recommendation,
    shared_evidence_line,
)
from otgen.controller.report_template import REPORT_HTML
from otgen.integrations.fortigate_ips import is_vulnerability

_env = Environment(autoescape=select_autoescape(default=True))
_TEMPLATE = _env.from_string(REPORT_HTML)

EXTERNAL_ZONE = "External"
# one chip per protocol and zone pair: the most telling state wins
_STATE_RANK = {"observed": 0, "allowed": 1, "blocked": 1, "filtered": 2, "unclear": 3, "deviation": 4}
_NEUTRAL = "#94a3b8"


def _dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _duration(start: datetime | None, end: datetime | None) -> str:
    if not start or not end:
        return "-"
    secs = int((end - start).total_seconds())
    return f"{secs // 60} min {secs % 60:02d} s" if secs >= 60 else f"{secs} s"


def build_report(run: dict[str, Any], spec: dict[str, Any], *, scenario_description: str = "",
                 segments: list[dict[str, Any]] | None = None, zones: list[dict[str, Any]] | None = None,
                 profiles: dict[str, dict[str, Any]] | None = None, plugins: dict[str, Any] | None = None,
                 meta: dict[str, str] | None = None) -> dict[str, Any]:
    """Turn a run into a customer-readable model: device names, zones, plain-language results.

    IP addresses and raw metrics only appear in the technical appendix.
    """
    segments, zones, profiles, plugins = segments or [], zones or [], profiles or {}, plugins or {}
    zone_by_id = {z["id"]: z for z in zones}
    seg_by_id = {s["id"]: s for s in segments}
    placement = run.get("placement") or {}
    flows = (run.get("verdicts") or {}).get("flows", [])

    def proto_name(p: str) -> str:
        plugin = plugins.get(p)
        return plugin.display_name if plugin else p

    # ---------------------------------------------------------------- devices grouped by zone
    zone_info: dict[str, dict[str, Any]] = {}

    def zone_entry(name: str, color: str = _NEUTRAL, description: str = "") -> dict[str, Any]:
        return zone_info.setdefault(name, {"name": name, "color": color, "description": description,
                                           "networks": [], "devices": []})

    devices: dict[str, dict[str, Any]] = {}
    for d in spec.get("devices", []):
        seg = seg_by_id.get(d.get("segment_id") or placement.get(d["id"], {}).get("segment_id") or "")
        zone = zone_by_id.get(seg.get("zone_id") or "") if seg else None
        if d.get("external"):
            zname, zcolor, zdesc = EXTERNAL_ZONE, _NEUTRAL, "Real devices in the network that were not simulated."
        elif zone:
            zname, zcolor, zdesc = zone["name"], zone.get("color") or _NEUTRAL, zone.get("description", "")
        else:
            zname, zcolor, zdesc = (seg["name"] if seg else "Unzoned"), _NEUTRAL, ""
        z = zone_entry(zname, zcolor, zdesc)
        if seg:
            net = f"VLAN {seg['vlan_id']} - {seg['cidr']}" if seg.get("vlan_id") else seg["cidr"]
            if net not in z["networks"]:
                z["networks"].append(net)
        prof = profiles.get(d.get("profile") or "")
        services = []
        for r in d.get("roles", []):
            if r.get("role") == "server":
                n = proto_name(r["protocol"])
                if n not in services:
                    services.append(n)
        place = placement.get(d["id"], {})
        dev = {"id": d["id"], "name": d["name"], "zone": zname, "color": zcolor,
               "type": prof["name"] if prof else ("External device" if d.get("external") else "Simulated device"),
               "vendor": (prof or {}).get("vendor", ""), "services": services, "external": bool(d.get("external")),
               "ip": place.get("ip") or d.get("ip") or "", "mac": place.get("mac") or "",
               "vlan": place.get("vlan_id"), "node": place.get("node_name") or ""}
        devices[d["id"]] = dev
        z["devices"].append(dev)

    zone_color = {n: z["color"] for n, z in zone_info.items()}
    for f in flows:  # zones that only appear in verdicts (e.g. older runs)
        for zn in (f.get("source_zone"), f.get("target_zone")):
            if zn and zn not in zone_color:
                zone_color[zn] = _NEUTRAL

    # ---------------------------------------------------------------- connections in plain language
    firewall_label = "The firewall"
    paths: list[dict[str, Any]] = []
    used_protocols: dict[str, str] = {}
    for f in flows:
        plugin = plugins.get(f["protocol"])
        pname = f.get("protocol_name") or proto_name(f["protocol"])
        used_protocols[pname] = getattr(plugin, "description", "") if plugin else ""
        ops: list[str] = []
        for cat, c in (f.get("categories") or {}).items():
            phrase = CATEGORY_PHRASE.get(cat, cat)
            descs = []
            for op in c.get("ops", []):
                spec_op = plugin.operation(op) if plugin else None
                descs.append(spec_op.description if spec_op else op)
            ops.append(f"{phrase} ({', '.join(descs)})" if descs else phrase)
        kind = expected_kind(f.get("expected"))
        expected_text = EXPECTED_PHRASE.get(f.get("expected") or "", "Observe only")
        # some actions allowed, others blocked (e.g. read yes, control commands no): a "restricted" connection
        cat_kinds = {c: expected_kind(v.get("expected")) for c, v in (f.get("categories") or {}).items()
                     if v.get("expected")}
        if {"allow", "block"} <= set(cat_kinds.values()):
            kind = "restricted"
            allowed = [CATEGORY_PHRASE.get(c, c) for c, k in cat_kinds.items() if k == "allow"]
            blocked = [CATEGORY_PHRASE.get(c, c) for c, k in cat_kinds.items() if k == "block"]
            expected_text = f"May {', '.join(allowed)}; must not {', '.join(blocked)}"
        status = f.get("status", "observed")
        paths.append({
            "id": f["flow_id"], "source": f["source"], "target": f["target"],
            "source_zone": f.get("source_zone", ""), "target_zone": f.get("target_zone", ""),
            "source_color": zone_color.get(f.get("source_zone", ""), _NEUTRAL),
            "target_color": zone_color.get(f.get("target_zone", ""), _NEUTRAL),
            "protocol": pname, "operations": ops, "kind": kind,
            "expected": expected_text,
            "headline": ("Only the permitted actions work" if kind == "restricted" and status == "pass"
                         else HEADLINE.get(f["actual"], f["actual"])),
            "explanation": f.get("explanation") or explain(f, protocol_name=pname,
                                                            one_way=bool(plugin and plugin.one_way)),
            "recommendation": (f.get("recommendation") or recommendation(f)) if status == "fail" else "",
            "status": status, "same_zone": f.get("source_zone") == f.get("target_zone"),
            "firewall": firewall_story((f.get("evidence") or {}).get("items") or [], firewall_label)
                        + ([shared_evidence_line(ev_shared)] if (ev_shared := (f.get("evidence") or {})
                                                                 .get("shared_with")) else []),
            "raw": f,
        })

    allow_paths = [p for p in paths if p["kind"] == "allow"]
    block_paths = [p for p in paths if p["kind"] == "block"]
    restricted_paths = [p for p in paths if p["kind"] == "restricted"]
    observe_paths = [p for p in paths if p["kind"] == "observe"]
    deviations = [p for p in paths if p["status"] == "fail"]
    evidence = _evidence_summary(paths, {d['name']: d for d in devices.values()})
    unclear = [p for p in paths if p["status"] == "inconclusive"]

    # ---------------------------------------------------------------- zone-to-zone matrix
    order = [z for z in zone_info if z != EXTERNAL_ZONE]
    for p in paths:
        for zn in (p["source_zone"], p["target_zone"]):
            if zn and zn not in order and zn != EXTERNAL_ZONE:
                order.append(zn)
    if any(EXTERNAL_ZONE in (p["source_zone"], p["target_zone"]) for p in paths):
        order.append(EXTERNAL_ZONE)
    cells: dict[str, dict[str, list[dict[str, str]]]] = {a: {b: [] for b in order} for a in order}
    for p in paths:
        if p["source_zone"] in cells and p["target_zone"] in cells[p["source_zone"]]:
            state = "deviation" if p["status"] == "fail" else (
                "unclear" if p["status"] == "inconclusive" else (
                    {"block": "blocked", "allow": "allowed", "restricted": "filtered"}.get(p["kind"], "observed")))
            cell = cells[p["source_zone"]][p["target_zone"]]
            prev = next((e for e in cell if e["protocol"] == p["protocol"]), None)
            if prev is None:
                cell.append({"protocol": p["protocol"], "state": state})
            elif {prev["state"], state} == {"allowed", "blocked"}:
                prev["state"] = "filtered"  # the same protocol is both allowed and blocked here: it is filtered
            elif _STATE_RANK.get(state, 0) > _STATE_RANK.get(prev["state"], 0):
                prev["state"] = state

    totals = (run.get("summary") or {}).get("totals") or {}
    start, end = _dt(run.get("started_at")), _dt(run.get("ended_at"))
    simulated = [d for d in devices.values() if not d["external"]]
    if not flows:
        verdict, verdict_tone = "No results", "neutral"
        verdict_text = "This run has no evaluated connections."
    elif deviations:
        verdict, verdict_tone = f"{len(deviations)} deviation{'s' if len(deviations) != 1 else ''} found", "bad"
        verdict_text = ("The firewall did not behave as intended for the connections listed under "
                        "'Deviations and recommendations'.")
    elif unclear:
        verdict, verdict_tone = "Partly inconclusive", "warn"
        verdict_text = "Some connections produced no usable measurement. All measured connections behaved as intended."
    else:
        verdict, verdict_tone = "The firewall behaves as intended", "good"
        verdict_text = ("Every permitted communication worked and every forbidden communication was blocked."
                        + (" Where only certain actions are allowed, the firewall let exactly those through."
                           if restricted_paths else ""))

    return {
        "title": (meta or {}).get("title") or "Firewall segmentation test",
        "customer": (meta or {}).get("customer", ""),
        "firewall": (meta or {}).get("firewall", ""),
        "prepared_by": (meta or {}).get("prepared_by") or run.get("created_by", ""),
        "scenario": run.get("name", ""), "description": scenario_description,
        "run_id": run.get("id", ""), "date": start.strftime("%d %b %Y, %H:%M UTC") if start else "-",
        "duration": _duration(start, end),
        "verdict": verdict, "verdict_tone": verdict_tone, "verdict_text": verdict_text,
        "scope": {"devices": len(simulated), "external": len(devices) - len(simulated),
                  "zones": len([z for z in zone_info if z != EXTERNAL_ZONE]), "paths": len(paths),
                  "protocols": len(used_protocols), "messages": int(totals.get("sent") or 0)},
        "allow_ok": sum(1 for p in allow_paths if p["status"] == "pass"), "allow_total": len(allow_paths),
        "block_ok": sum(1 for p in block_paths if p["status"] == "pass"), "block_total": len(block_paths),
        "restricted_ok": sum(1 for p in restricted_paths if p["status"] == "pass"),
        "restricted_total": len(restricted_paths), "restricted_paths": restricted_paths,
        "zones": list(zone_info.values()), "matrix_order": order, "matrix": cells, "zone_color": zone_color,
        "allow_paths": allow_paths, "block_paths": block_paths, "observe_paths": observe_paths,
        "deviations": deviations, "unclear": unclear, "paths": paths, "devices": devices,
        "glossary": sorted(used_protocols.items()), "evidence": evidence,
    }


def _evidence_summary(paths: list[dict[str, Any]], devices: dict[str, dict[str, Any]] | None = None
                      ) -> dict[str, Any]:
    """What the firewall logged across the whole run, by device names."""
    devices = devices or {}
    total = 0
    policies: dict[str, dict[str, Any]] = {}
    ips: list[dict[str, Any]] = []
    patches: dict[tuple[str, str], dict[str, Any]] = {}
    blocked_apps: list[dict[str, Any]] = []
    recognised: set[str] = set()
    for p in paths:
        for i in (p["raw"].get("evidence") or {}).get("items") or []:
            total += i["count"]
            pair = {"source": p["source"], "target": p["target"], "count": i["count"]}
            if i.get("log_type") == "traffic" and i.get("policy_id") is not None:
                key = f"{i.get('policy_name') or 'policy'} (#{i['policy_id']})"
                entry = policies.setdefault(key, {"policy": key, "allowed": 0, "denied": 0, "paths": set()})
                entry["denied" if i.get("action") == "deny" else "allowed"] += i["count"]
                entry["paths"].add(f"{p['source']} → {p['target']}")
            elif i.get("log_type") == "ips" and i.get("attack") and is_vulnerability(i.get("severity")):
                # an attack on a known vulnerability of the target device: the virtual patch at work
                dev = devices.get(p["target"], {})
                entry = patches.setdefault((p["target"], i["attack"]), {
                    "target": p["target"], "zone": dev.get("zone", ""), "vendor": dev.get("vendor", ""),
                    "type": dev.get("type", ""), "signature": i["attack"], "severity": i.get("severity") or "",
                    "attack_id": i.get("attack_id"), "sources": set(), "count": 0, "blocked": 0})
                entry["sources"].add(p["source"])
                entry["count"] += i["count"]
                if (i.get("action") or "") in ("block", "blocked", "dropped", "reset", "drop", "clear_session"):
                    entry["blocked"] += i["count"]
            elif i.get("log_type") == "ips" and i.get("attack"):
                ips.append({**pair, "signature": i["attack"], "severity": i.get("severity") or "",
                            "action": i.get("action") or ""})
            elif i.get("log_type") == "app-ctrl" and i.get("app"):
                if (i.get("action") or "") in ("block", "blocked", "reset", "dropped"):
                    blocked_apps.append({**pair, "app": i["app"]})
                else:
                    recognised.add(i["app"])
    for e in policies.values():
        e["paths"] = sorted(e["paths"])
    virtual_patches = []
    for e in sorted(patches.values(), key=lambda x: (x["target"], x["signature"])):
        e["sources"] = sorted(e["sources"])
        e["link"] = f"https://www.fortiguard.com/encyclopedia/ips/{e['attack_id']}" if e.get("attack_id") else ""
        virtual_patches.append(e)
    return {"total": total, "policies": sorted(policies.values(), key=lambda e: e["policy"]), "ips": ips,
            "virtual_patches": virtual_patches,
            "blocked_apps": blocked_apps, "recognised": sorted(recognised)}


def html_report(run: dict[str, Any], version: str, *, spec: dict[str, Any] | None = None,
                **context: Any) -> str:
    model = build_report(run, spec or run.get("spec") or {}, **context)
    return _TEMPLATE.render(r=model, version=version)


def junit_report(run: dict[str, Any]) -> str:
    flows = (run.get("verdicts") or {}).get("flows", [])
    failures = sum(1 for f in flows if f["status"] == "fail")
    skipped = sum(1 for f in flows if f["status"] in ("inconclusive", "observed"))
    out = io.StringIO()
    out.write('<?xml version="1.0" encoding="UTF-8"?>\n')
    out.write(f"<testsuite name={quoteattr('otgen: ' + run['name'])} tests=\"{len(flows)}\" "
              f"failures=\"{failures}\" skipped=\"{skipped}\">\n")
    for f in flows:
        out.write(f"  <testcase classname={quoteattr(f['protocol'])} name={quoteattr(f['name'])}>\n")
        if f["status"] == "fail":
            msg = f"expected {f.get('expected')} but was {f.get('actual')}"
            details = json.dumps({"categories": f.get("categories"), "assertions": f.get("assertions")}, default=str)
            out.write(f"    <failure message={quoteattr(msg)}>{escape(details)}</failure>\n")
        elif f["status"] in ("inconclusive", "observed"):
            out.write(f"    <skipped message={quoteattr(f['status'])}/>\n")
        out.write("  </testcase>\n")
    out.write("</testsuite>\n")
    return out.getvalue()


def csv_report(run: dict[str, Any]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["connection", "protocol", "source", "source_ip", "target", "target_ip", "source_zone", "target_zone",
                "expected", "actual", "verdict", "sent", "ok", "failed", "success_rate", "latency_avg_ms",
                "latency_p95_ms", "latency_max_ms"])
    for f in (run.get("verdicts") or {}).get("flows", []):
        m = f["metrics"]
        w.writerow([f["name"], f["protocol"], f["source"], f["source_ip"], f["target"], f["target_ip"],
                    f["source_zone"], f["target_zone"], f.get("expected") or "", f["actual"], f["status"],
                    m["sent"], m["ok"], m["failed"], m["success_rate"], m["latency_avg_ms"], m["latency_p95_ms"],
                    m["latency_max_ms"]])
    return out.getvalue()
