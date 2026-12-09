"""Customer report: device names and zones instead of addresses, plain-language results."""

from __future__ import annotations

from typing import Any

from otgen.controller.reports import build_report, html_report
from otgen.core import registry


def _flow(fid: str, src: str, dst: str, sz: str, dz: str, proto: str, expected: str, actual: str, status: str,
          ok: int, failed: int) -> dict[str, Any]:
    return {"flow_id": fid, "name": f"{src} -> {dst}", "source": src, "target": dst, "source_ip": "10.0.1.10",
            "target_ip": "10.0.2.10", "protocol": proto, "source_zone": sz, "target_zone": dz, "expected": expected,
            "actual": actual, "status": status,
            "categories": {"read": {"client_ok": ok, "client_failed": failed, "server_seen": ok, "actual": actual,
                                    "ops": ["read_holding_registers"]}},
            "metrics": {"sent": ok + failed, "ok": ok, "failed": failed, "latency_avg_ms": 1.2 if ok else None,
                        "latency_p95_ms": None, "errors": {"timeout": failed} if failed else {}, "server_seen": ok},
            "notes": [], "assertions": []}


RUN = {
    "id": "r1", "name": "Cell segmentation", "created_by": "admin",
    "started_at": "2026-12-07T10:00:00+00:00", "ended_at": "2026-12-07T10:01:00+00:00",
    "summary": {"totals": {"sent": 120}},
    "placement": {"hmi": {"ip": "10.0.1.10", "segment_id": "s1", "vlan_id": 101},
                  "plc": {"ip": "10.0.2.10", "segment_id": "s2", "vlan_id": 102}},
    "verdicts": {"flows": [
        _flow("c1", "HMI-1", "PLC-A1", "SCADA", "Cell A", "modbus", "allow", "allow", "pass", 60, 0),
        _flow("c2", "PLC-A1", "HMI-1", "Cell A", "SCADA", "modbus", "block", "allow", "fail", 60, 0),
    ]},
}
SPEC = {"devices": [
    {"id": "hmi", "name": "HMI-1", "profile": "hmi-panel", "segment_id": "s1", "roles": []},
    {"id": "plc", "name": "PLC-A1", "profile": "schneider-m580", "segment_id": "s2",
     "roles": [{"protocol": "modbus", "role": "server"}]},
]}
CONTEXT = {
    "segments": [{"id": "s1", "name": "VLAN 101", "zone_id": "z1", "vlan_id": 101, "cidr": "10.0.1.0/24"},
                 {"id": "s2", "name": "VLAN 102", "zone_id": "z2", "vlan_id": 102, "cidr": "10.0.2.0/24"}],
    "zones": [{"id": "z1", "name": "SCADA", "color": "#6366f1"}, {"id": "z2", "name": "Cell A", "color": "#10b981"}],
    "profiles": {"hmi-panel": {"name": "HMI panel", "vendor": "Siemens"},
                 "schneider-m580": {"name": "Schneider Modicon M580", "vendor": "Schneider Electric"}},
}


def test_report_model_groups_devices_by_zone_and_counts_results() -> None:
    r = build_report(RUN, SPEC, plugins=registry.plugins(), **CONTEXT)
    assert [z["name"] for z in r["zones"]] == ["SCADA", "Cell A"]
    assert r["zones"][1]["devices"][0]["services"] == ["Modbus TCP"]
    assert (r["allow_ok"], r["allow_total"], r["block_ok"], r["block_total"]) == (1, 1, 0, 1)
    assert r["verdict_tone"] == "bad" and len(r["deviations"]) == 1
    assert r["matrix"]["SCADA"]["Cell A"] == [{"protocol": "Modbus TCP", "state": "allowed"}]
    assert r["matrix"]["Cell A"]["SCADA"] == [{"protocol": "Modbus TCP", "state": "deviation"}]
    dev = r["deviations"][0]
    assert "HMI-1 answered 60 of 60" in dev["explanation"]
    assert "should not be possible" in dev["recommendation"]


def test_html_report_shows_names_and_keeps_addresses_in_the_appendix() -> None:
    html = html_report(RUN, "test", spec=SPEC, plugins=registry.plugins(),
                       meta={"customer": "ACME <Plant>", "firewall": "FortiGate"}, **CONTEXT)
    body, appendix = html.split("Appendix: technical details")
    assert "10.0.1.10" not in body and "10.0.1.10" in appendix
    assert "HMI-1" in body and "Schneider Modicon M580" in body and "Deviations and recommendations" in body
    assert "ACME &lt;Plant&gt;" in html  # user input is escaped


def test_read_allowed_control_blocked_is_reported_as_restricted() -> None:
    flow = _flow("c3", "HMI-1", "PLC-A1", "SCADA", "Cell A", "s7", "allow", "block_protocol", "pass", 14, 0)
    flow["categories"] = {
        "read": {"client_ok": 14, "client_failed": 0, "server_seen": 14, "actual": "allow", "expected": "allow",
                 "ops": ["read_var"]},
        "control": {"client_ok": 0, "client_failed": 29, "server_seen": 0, "actual": "block_drop",
                    "expected": "block", "ops": ["cpu_stop"]},
    }
    run = {**RUN, "verdicts": {"flows": [flow]}}
    r = build_report(run, SPEC, plugins=registry.plugins(), **CONTEXT)
    assert r["restricted_total"] == 1 and r["restricted_ok"] == 1 and r["allow_total"] == 0
    p = r["restricted_paths"][0]
    assert p["headline"] == "Only the permitted actions work"
    assert p["expected"] == "May read process values; must not send control commands"
    assert r["matrix"]["SCADA"]["Cell A"] == [{"protocol": "S7comm", "state": "filtered"}]
    html = html_report(run, "test", spec=SPEC, plugins=registry.plugins(), **CONTEXT)
    assert "Restricted communication" in html and "Commands filtered correctly" in html


def test_firewall_evidence_appears_with_device_names() -> None:
    flow = _flow("c2", "PLC-A1", "HMI-1", "Cell A", "SCADA", "modbus", "block", "block_drop", "pass", 0, 38)
    flow["evidence"] = {"count": 139, "items": [
        {"source": "fortigate", "log_type": "traffic", "action": "deny", "policy_id": 7,
         "policy_name": "otgen-ot-default-deny", "app": None, "attack": None, "severity": None, "count": 139}]}
    run = {**RUN, "verdicts": {"flows": [flow]}}
    r = build_report(run, SPEC, plugins=registry.plugins(), **CONTEXT)
    assert r["evidence"]["total"] == 139
    assert r["evidence"]["policies"] == [{"policy": "otgen-ot-default-deny (#7)", "allowed": 0, "denied": 139,
                                          "paths": ["PLC-A1 → HMI-1"]}]
    html = html_report(run, "test", spec=SPEC, plugins=registry.plugins(), **CONTEXT)
    assert "What the firewall recorded" in html
    assert "The firewall denied 139 connection attempts by policy &#39;otgen-ot-default-deny&#39; (#7)." in html


def test_attacks_on_known_vulnerabilities_are_reported_as_virtual_patches() -> None:
    flow = _flow("c1", "HMI-1", "PLC-A1", "SCADA", "Cell A", "s7", "allow", "allow", "pass", 60, 0)
    flow["evidence"] = {"count": 21, "items": [
        {"source": "fortigate", "log_type": "ips", "action": "dropped", "policy_id": 3, "app": None,
         "attack": "Siemens.S7-300.S7-400.S7comm.PLCs.DoS", "attack_id": 49359, "severity": "medium", "count": 1},
        {"source": "fortigate", "log_type": "ips", "action": "dropped", "policy_id": 3, "app": None,
         "attack": "Modbus.TCP.Restart.Communications.Option", "attack_id": 11522, "severity": "info", "count": 20}]}
    run = {**RUN, "verdicts": {"flows": [flow]}}
    r = build_report(run, SPEC, plugins=registry.plugins(), **CONTEXT)
    [patch] = r["evidence"]["virtual_patches"]
    assert patch["target"] == "PLC-A1" and patch["sources"] == ["HMI-1"] and patch["blocked"] == patch["count"] == 1
    assert patch["link"] == "https://www.fortiguard.com/encyclopedia/ips/49359"
    assert [e["signature"] for e in r["evidence"]["ips"]] == ["Modbus.TCP.Restart.Communications.Option"]
    html = html_report(run, "test", spec=SPEC, plugins=registry.plugins(), **CONTEXT)
    assert "Virtual patching: attacks on known vulnerabilities" in html
    assert "Suspicious operations stopped by the IPS" in html
    assert "encyclopedia/ips/49359" in html
