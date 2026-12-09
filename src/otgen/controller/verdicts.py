"""Verdict engine: correlates client results with server observations and compares them with expectations."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import UTC, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from otgen.controller.context import AppContext
from otgen.controller.db import ExternalEvent, FlowSample, Run, Segment, ServerSample, Zone
from otgen.controller.explain import explain, firewall_story, recommendation, shared_evidence_line
from otgen.core import registry
from otgen.core.models import ConnectionSpec, EvidenceAssertion, ExpectedOutcome, ScenarioSpec

BLOCKED = {"block_drop", "block_reject"}
EVIDENCE_GRACE = timedelta(seconds=60)
_ICMP = 1


def connection_ports(conn: ConnectionSpec, spec: ScenarioSpec, plugin: Any) -> set[int]:
    """Destination ports a connection uses, to tell several connections between the same two devices apart."""
    ports = {p for p in (conn.target_port, getattr(plugin, "default_port", None)) if p}
    target = spec.device(conn.target)
    for role in (target.roles if target else []):
        if role.protocol == conn.protocol and role.params.get("port"):
            ports.add(int(role.params["port"]))
    if conn.protocol == "enip":
        ports.add(2222)  # implicit I/O
    return ports


def connection_events(conn: ConnectionSpec, spec: ScenarioSpec, plugin: Any,
                      events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Firewall log events that belong to this connection (same devices, same protocol)."""
    if not events or plugin is None or plugin.transport == "l2":
        return []
    if plugin.transport == "icmp":
        return [e for e in events if e.get("proto") == _ICMP]
    ports = connection_ports(conn, spec, plugin)
    return [e for e in events if e.get("proto") != _ICMP and e.get("dst_port") in ports]


def classify(client_ok: int, client_failed: int, errors: dict[str, int], server_seen: int) -> str:
    """Actual network behaviour of one connection/category."""
    sent = client_ok + client_failed
    if sent == 0:
        return "no_traffic"
    rate = client_ok / sent
    if rate >= 0.9:
        return "allow"
    if rate > 0.1:
        return "intermittent"
    if errors.get("exception_response", 0) >= client_failed * 0.5 and server_seen:
        return "allow"  # reached the device, which answered with an application error
    if server_seen > 0:
        return "return_path_blocked"
    dominant = max(errors, key=lambda k: errors[k]) if errors else "timeout"
    if dominant in ("refused", "reset", "unreachable"):
        return "block_reject"
    return "block_drop"


def matches(expected: str, actual: str) -> bool:
    if expected == ExpectedOutcome.ANY:
        return True
    if expected == ExpectedOutcome.BLOCK:
        return actual in BLOCKED or actual == "block_protocol"
    if expected == ExpectedOutcome.MODIFY:
        return actual == "allow_nat"
    if expected == ExpectedOutcome.ALLOW:
        return actual in ("allow", "allow_nat")
    return expected == actual


def _cmp(value: float, op: str, target: float) -> bool:
    return {"<": value < target, "<=": value <= target, ">": value > target, ">=": value >= target,
            "==": abs(value - target) < 1e-9}[op]


def check_evidence(assertion: EvidenceAssertion, events: list[dict[str, Any]]) -> tuple[bool, str]:
    relevant = [e for e in events if e["source"] == assertion.source
                and (assertion.log_type is None or e["log_type"] == assertion.log_type)]
    values = [e.get(assertion.field) for e in relevant if e.get(assertion.field) is not None]
    if assertion.op == "exists":
        return bool(values), f"{len(values)} matching {assertion.source} log entries"
    if not values:
        return False, f"No {assertion.source} log entries with '{assertion.field}' were correlated"
    target = str(assertion.value)
    if assertion.op == "==":
        ok = all(str(v) == target for v in values)
    elif assertion.op == "!=":
        ok = all(str(v) != target for v in values)
    else:
        ok = any(target.lower() in str(v).lower() for v in values)
    seen = sorted({str(v) for v in values})[:5]
    return ok, f"Seen: {', '.join(seen)}"


async def evaluate_run(ctx: AppContext, s: AsyncSession, run: Run) -> tuple[dict[str, Any], dict[str, Any]]:
    spec = ScenarioSpec.model_validate(run.spec)
    start_ts = 0
    if run.started_at:
        started = run.started_at if run.started_at.tzinfo else run.started_at.replace(tzinfo=UTC)
        start_ts = int(started.timestamp()) + spec.warmup_s

    flows: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "sent": 0, "ok": 0, "failed": 0, "errors": defaultdict(int), "by_op": defaultdict(lambda: [0, 0]),
        "lat_weighted": 0.0, "lat_n": 0, "p95": [], "lat_max": 0.0, "last_error": None,
    })
    for row in (await s.execute(select(FlowSample).where(FlowSample.run_id == run.id, FlowSample.ts >= start_ts))
                ).scalars():
        f = flows[row.flow_id]
        f["sent"] += row.sent
        f["ok"] += row.ok
        f["failed"] += row.failed
        for k, v in row.errors.items():
            f["errors"][k] += v
        for op, (ok, fail) in row.by_op.items():
            f["by_op"][op][0] += ok
            f["by_op"][op][1] += fail
        if row.lat_avg is not None and row.ok:
            f["lat_weighted"] += row.lat_avg * row.ok
            f["lat_n"] += row.ok
        if row.lat_p95 is not None:
            f["p95"].append(row.lat_p95)
        if row.lat_max is not None:
            f["lat_max"] = max(f["lat_max"], row.lat_max)
        if row.last_error:
            f["last_error"] = row.last_error

    servers: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    server_totals: dict[str, int] = defaultdict(int)
    for row in (await s.execute(select(ServerSample).where(ServerSample.run_id == run.id,
                                                           ServerSample.ts >= start_ts))).scalars():
        server_totals[row.device_id] += row.requests
        for key, n in row.by_source_op.items():
            servers[row.device_id][key] += n

    zones = {z.id: z.name for z in (await s.execute(select(Zone))).scalars()}
    seg_zone = {x.id: zones.get(x.zone_id or "", "Unzoned") for x in (await s.execute(select(Segment))).scalars()}

    events_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    if run.started_at:
        q = select(ExternalEvent).where(ExternalEvent.ts >= run.started_at)
        if run.ended_at:  # firewalls log a session when it closes, shortly after the run ended
            q = q.where(ExternalEvent.ts <= run.ended_at + EVIDENCE_GRACE)
        for e in (await s.execute(q.limit(50000))).scalars():
            events_by_pair[(e.src_ip or "", e.dst_ip or "")].append({
                "source": e.source, "log_type": e.log_type, "action": e.action, "policy_id": e.policy_id,
                "policy_name": e.policy_name, "app": e.app, "attack": e.attack, "attack_id": e.attack_id,
                "severity": e.severity,
                "dst_port": e.dst_port, "proto": e.proto,
            })

    plugins = registry.plugins()
    results: list[dict[str, Any]] = []
    matrix: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for conn in spec.connections:
        if not conn.enabled:
            continue
        results.append(_evaluate_connection(conn, spec, run, flows.get(conn.id), servers, plugins, seg_zone,
                                            events_by_pair, matrix))

    for cell in matrix.values():
        cell["expected"] = sorted(cell["expected"])
        cell["actual"] = sorted(cell["actual"])
    counts: dict[str, int] = defaultdict(int)
    for r in results:
        counts[r["status"]] += 1
    total_sent = sum(f["sent"] for f in flows.values())
    total_ok = sum(f["ok"] for f in flows.values())
    summary = {
        "totals": {"flows": len(results), "sent": total_sent, "ok": total_ok,
                   "failed": sum(f["failed"] for f in flows.values()),
                   "success_rate": round(total_ok / total_sent, 4) if total_sent else None,
                   "server_requests": sum(server_totals.values())},
        "verdict_counts": dict(counts),
        "result": "fail" if counts.get("fail") else ("pass" if counts.get("pass") else "observed"),
    }
    verdicts = {"flows": results, "matrix": list(matrix.values()), "counts": dict(counts)}
    return summary, verdicts


def _evaluate_connection(conn: ConnectionSpec, spec: ScenarioSpec, run: Run, f: dict[str, Any] | None,
                         servers: dict[str, dict[str, int]], plugins: dict[str, Any], seg_zone: dict[str, str],
                         events_by_pair: dict[tuple[str, str], list[dict[str, Any]]],
                         matrix: dict[tuple[str, str, str, str], dict[str, Any]]) -> dict[str, Any]:
    src = spec.device(conn.source)
    dst = spec.device(conn.target)
    plugin = plugins.get(conn.protocol)
    src_place = run.placement.get(conn.source, {})
    dst_place = run.placement.get(conn.target, {})
    src_ip = src_place.get("ip", "")
    target_ip = conn.target_address_override or dst_place.get("ip", "")
    f = f or {"sent": 0, "ok": 0, "failed": 0, "errors": {}, "by_op": {}, "lat_weighted": 0, "lat_n": 0,
              "p95": [], "lat_max": 0.0, "last_error": None}

    def category(op: str) -> str:
        op = plugin.observed_as.get(op, op) if plugin else op
        spec_op = plugin.operation(op) if plugin else None
        return spec_op.category.value if spec_op else "other"

    observed = servers.get(conn.target, {})
    seen_by_cat: dict[str, int] = defaultdict(int)
    seen_by_op: dict[str, int] = defaultdict(int)
    server_op_names: set[str] = set()  # op names the target reports at all (from any source)
    seen_other_src: dict[str, int] = defaultdict(int)
    # layer-2 protocols have no IP header: servers report the source MAC instead
    src_key = str(src_place.get("mac") or "").lower() if plugin and plugin.transport == "l2" else src_ip
    # requests from other simulated devices belong to their own connections (a PLC polled by several clients);
    # only unknown source addresses can be this connection's traffic after NAT
    scenario_addrs = {str(p.get(k) or "").lower() for p in run.placement.values() for k in ("ip", "mac")} - {""}
    own_ops = {s.op for s in conn.pattern.operations} if plugin and plugin.observes_by_name else None
    for key, n in observed.items():
        ip, _, op = key.partition("|")
        proto, sep, op_name = op.partition(":")
        if sep:  # observations carry the protocol; only count this connection's protocol
            if proto != conn.protocol:
                continue
            op = op_name
        op = plugin.observed_as.get(op, op) if plugin else op
        if own_ops is not None and op not in own_ops:
            continue  # another connection's operation on the same target
        server_op_names.add(op)
        if ip.lower() == src_key:
            seen_by_cat[category(op)] += n
            seen_by_op[op] += n
        elif ip.lower() not in scenario_addrs:
            seen_other_src[category(op)] += n

    cats: dict[str, dict[str, Any]] = {}
    for op, (ok, fail) in f["by_op"].items():
        c = cats.setdefault(category(op), {"client_ok": 0, "client_failed": 0, "ops": []})
        c["client_ok"] += ok
        c["client_failed"] += fail
        c["ops"].append(op)
    expect = conn.expect
    is_server_observable = not (plugin and plugin.transport == "icmp") and not (dst and dst.external)
    for cat, c in cats.items():
        seen = seen_by_cat.get(cat, 0)
        nat_seen = seen_other_src.get(cat, 0)
        errors = dict(f["errors"]) if c["client_failed"] else {}
        if plugin and plugin.one_way:
            # fire-and-forget: the sender always "succeeds"; what counts is how much the receiver got. The receiver
            # cannot always tell which operation a frame came from, so compare totals over the whole connection
            sent = sum(x["client_ok"] + x["client_failed"] for x in cats.values())
            ratio = (sum(seen_by_cat.values()) + sum(seen_other_src.values())) / sent if sent else 0
            actual = "no_traffic" if not sent else "allow" if ratio >= 0.9 else "block_drop" if ratio == 0 else "intermittent"
        elif cat == "malformed" and seen + nat_seen > 0:
            actual = "allow"  # it reached the device, which rightly dropped the connection: the firewall let it pass
        else:
            actual = classify(c["client_ok"], c["client_failed"], errors, seen + nat_seen if is_server_observable else 0)
        if actual == "allow" and is_server_observable and seen == 0 and nat_seen > 0:
            actual = "allow_nat"
        c.update(server_seen=seen, server_seen_other_source=nat_seen, actual=actual)
        if expect:
            exp = expect.per_category.get(cat, expect.outcome)  # type: ignore[call-overload]
            c["expected"] = str(exp.value if hasattr(exp, "value") else exp)
            c["status"] = "pass" if matches(c["expected"], actual) else (
                "inconclusive" if actual == "no_traffic" else "fail")

    # per operation: which commands got through and which were stopped (one category can mix both, e.g. an IPS
    # that blocks "restart communications" but not "force listen only" - both are control commands)
    operations: list[dict[str, Any]] = []
    for op, (ok, fail) in f["by_op"].items():
        cat = category(op)
        c = cats[cat]
        spec_op = plugin.operation(op) if plugin else None
        # the target names operations individually if it reported any of this category's operations by name;
        # otherwise (generic server-side names) only the category total is known
        named = server_op_names & set(c["ops"])
        seen = seen_by_op.get(op, 0) if named else c["server_seen"]
        if (plugin and plugin.one_way) or len(c["ops"]) == 1:
            op_actual = c["actual"]
        elif cat == "malformed" and seen > 0:
            op_actual = "allow"
        else:
            op_actual = classify(ok, fail, dict(f["errors"]) if fail else {}, seen if is_server_observable else 0)
        entry = {"op": op, "label": spec_op.description if spec_op else op, "category": cat, "ok": ok,
                 "failed": fail, "server_seen": seen, "actual": op_actual}
        if c.get("expected"):
            entry["expected"] = c["expected"]
            entry["status"] = "pass" if matches(c["expected"], op_actual) else (
                "inconclusive" if op_actual == "no_traffic" else "fail")
        operations.append(entry)

    actuals = {c["actual"] for c in cats.values()}
    if not actuals:
        actual_overall = "no_traffic"
    elif len(actuals) == 1:
        actual_overall = next(iter(actuals))
    elif actuals & {"allow", "allow_nat"} and actuals & (BLOCKED | {"return_path_blocked"}):
        actual_overall = "block_protocol"
    else:
        actual_overall = "mixed"

    lat_avg = f["lat_weighted"] / f["lat_n"] if f["lat_n"] else None
    p95_list = sorted(f["p95"])
    if not p95_list:
        lat_p95 = None
    elif len(p95_list) < 20:  # too few per-second samples for a percentile: use the worst second
        lat_p95 = p95_list[-1]
    else:
        lat_p95 = p95_list[min(len(p95_list) - 1, math.ceil(0.95 * (len(p95_list) - 1)))]
    metrics = {"sent": f["sent"], "ok": f["ok"], "failed": f["failed"],
               "success_rate": round(f["ok"] / f["sent"], 4) if f["sent"] else None,
               "latency_avg_ms": round(lat_avg, 3) if lat_avg is not None else None,
               "latency_p95_ms": lat_p95, "latency_max_ms": f["lat_max"] or None,
               "errors": dict(f["errors"]), "last_error": f["last_error"],
               "server_seen": sum(seen_by_cat.values()), "server_seen_other_source": sum(seen_other_src.values())}

    notes: list[str] = []
    if actual_overall == "return_path_blocked":
        notes.append("Requests reached the target but responses never came back - check the return path "
                     "(asymmetric routing, missing reverse rule or session handling).")
    if any(c["actual"] == "allow_nat" for c in cats.values()):
        notes.append("The target saw the requests from a different source address (NAT in the path).")

    assertion_results = []
    status = "observed"
    if expect:
        statuses = [c.get("status") for c in cats.values()]
        if not cats:
            status = "inconclusive"
            notes.append("No operations were executed during the evaluation window.")
        elif "fail" in statuses:
            status = "fail"
        elif all(x == "pass" for x in statuses):
            status = "pass"
        else:
            status = "inconclusive"
        for a in expect.assertions:
            value = metrics.get(a.metric)
            if a.metric == "requests":
                value = f["sent"]
            if value is None:
                assertion_results.append({**a.model_dump(), "actual": None, "passed": False,
                                          "message": "No data for this metric"})
                status = "fail" if status != "inconclusive" else status
                continue
            target = a.value / 100 if a.metric == "success_rate" and a.value > 1 else a.value
            ok = _cmp(float(value), a.op, target)
            assertion_results.append({**a.model_dump(), "actual": value, "passed": ok})
            if not ok:
                status = "fail"
        evidence = connection_events(conn, spec, plugin, events_by_pair.get((src_ip, target_ip), []))
        for ev in expect.evidence:
            ok, message = check_evidence(ev, evidence)
            assertion_results.append({"evidence": ev.model_dump(), "passed": ok, "message": message})
            if not ok:
                status = "fail"

    evidence_summary: dict[str, Any] = {}
    evidence_events = connection_events(conn, spec, plugin, events_by_pair.get((src_ip, target_ip), []))
    if evidence_events:
        by: dict[str, int] = defaultdict(int)
        items: dict[tuple[Any, ...], dict[str, Any]] = {}
        for e in evidence_events:
            by[f"{e['source']}:{e['log_type']}:{e['action']}:{e.get('policy_id')}:{e.get('app') or ''}"] += 1
            key = (e["source"], e["log_type"], e["action"], e.get("policy_id"), e.get("app"), e.get("attack"))
            item = items.setdefault(key, {"source": e["source"], "log_type": e["log_type"], "action": e["action"],
                                          "policy_id": e.get("policy_id"), "policy_name": e.get("policy_name"),
                                          "app": e.get("app"), "attack": e.get("attack"),
                                          "attack_id": e.get("attack_id"),
                                          "severity": e.get("severity"), "count": 0})
            item["count"] += 1
        evidence_summary = {"count": len(evidence_events), "top": sorted(by.items(), key=lambda kv: -kv[1])[:10],
                            "items": sorted(items.values(), key=lambda i: -i["count"])}

    src_zone = seg_zone.get(src_place.get("segment_id", ""), "External" if src and src.external else "Unzoned")
    dst_zone = seg_zone.get(dst_place.get("segment_id", ""), "External" if dst and dst.external else "Unzoned")
    for cat, c in cats.items():
        key = (src_zone, dst_zone, conn.protocol, cat)
        cell = matrix.setdefault(key, {"source_zone": src_zone, "target_zone": dst_zone, "protocol": conn.protocol,
                                       "category": cat, "flows": 0, "expected": set(), "actual": set(),
                                       "status": "observed"})
        cell["flows"] += 1
        if c.get("expected"):
            cell["expected"].add(c["expected"])
        cell["actual"].add(c["actual"])
        rank = {"fail": 3, "inconclusive": 2, "pass": 1, "observed": 0}
        st = c.get("status", "observed")
        if rank[st] > rank[cell["status"]]:
            cell["status"] = st

    result = {
        "flow_id": conn.id, "name": conn.name or f"{src.name if src else '?'} -> {dst.name if dst else '?'}",
        "source": src.name if src else conn.source, "target": dst.name if dst else conn.target,
        "source_ip": src_ip, "target_ip": target_ip, "protocol": conn.protocol,
        "protocol_name": plugin.display_name if plugin else conn.protocol,
        "source_zone": src_zone, "target_zone": dst_zone,
        "expected": (expect.outcome.value if expect else None), "actual": actual_overall, "status": status,
        "categories": cats, "operations": operations, "metrics": metrics, "assertions": assertion_results, "notes": notes,
        "evidence": evidence_summary,
    }
    result["explanation"] = explain(result, protocol_name=result["protocol_name"],
                                    one_way=bool(plugin and plugin.one_way))
    if status == "fail":
        result["recommendation"] = recommendation(result)
    result["firewall"] = firewall_story(evidence_summary.get("items") or [])
    shared = shared_evidence_with(conn, spec, plugin, plugins) if evidence_summary else []
    if shared:
        evidence_summary["shared_with"] = shared
        result["firewall"].append(shared_evidence_line(shared))
    return result


def shared_evidence_with(conn: ConnectionSpec, spec: ScenarioSpec, plugin: Any, plugins: dict[str, Any]) -> list[str]:
    """Other connections whose firewall log lines are indistinguishable from this one's (same devices and port)."""
    if plugin is None or plugin.transport == "l2":
        return []
    ports = connection_ports(conn, spec, plugin)
    out = []
    for other in spec.connections:
        if other.id == conn.id or other.source != conn.source or other.target != conn.target:
            continue
        op = plugins.get(other.protocol)
        if op is None or op.transport == "l2":
            continue
        if plugin.transport == "icmp" or op.transport == "icmp":
            same = plugin.transport == op.transport
        else:
            same = bool(ports & connection_ports(other, spec, op))
        if same:
            out.append(other.name or other.id)
    return out
