"""Verdict engine edge cases found in the real lab (FortiGate OT segmentation run)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from otgen.controller.verdicts import _evaluate_connection
from otgen.core import registry
from otgen.core.models import ScenarioSpec


def _spec(protocol: str, ops: list[str], expect: str) -> ScenarioSpec:
    return ScenarioSpec.model_validate({
        "devices": [{"id": "a", "name": "PLC-A1"}, {"id": "h", "name": "HMI-1"}, {"id": "b", "name": "PLC-B1"}],
        "connections": [{"id": "c", "source": "a", "target": "b", "protocol": protocol,
                         "pattern": {"operations": [{"op": o} for o in ops]}, "expect": {"outcome": expect}}],
    })


def _run() -> Any:
    return SimpleNamespace(placement={
        "a": {"ip": "10.100.102.100", "mac": "00:1b:1b:00:00:01", "segment_id": "s102"},
        "h": {"ip": "10.100.101.100", "mac": "00:1b:1b:00:00:02", "segment_id": "s101"},
        "b": {"ip": "10.100.103.100", "mac": "00:1b:1b:00:00:03", "segment_id": "s103"},
    })


def _flow(op: str, ok: int, failed: int, errors: dict[str, int] | None = None) -> dict[str, Any]:
    return {"sent": ok + failed, "ok": ok, "failed": failed, "errors": errors or {}, "by_op": {op: [ok, failed]},
            "lat_weighted": 0.0, "lat_n": 0, "p95": [], "lat_max": 0.0, "last_error": None}


def _evaluate(spec: ScenarioSpec, flow: dict[str, Any], observed: dict[str, int]) -> dict[str, Any]:
    return _evaluate_connection(spec.connections[0], spec, _run(), flow, {"b": observed}, registry.plugins(),
                                {}, {}, {})


def test_blocked_flow_to_server_polled_by_another_client_is_block_not_return_path() -> None:
    # PLC-B1 answers the HMI (allowed); the PLC-A1 -> PLC-B1 flow is dropped by the firewall
    spec = _spec("modbus", ["read_holding_registers"], "block")
    res = _evaluate(spec, _flow("read_holding_registers", 0, 37, {"timeout": 37}),
                    {"10.100.101.100|modbus:read_holding_registers": 56})
    assert res["actual"] == "block_drop"
    assert res["status"] == "pass"
    assert res["metrics"]["server_seen_other_source"] == 0


def test_unknown_source_address_still_counts_as_nat() -> None:
    spec = _spec("modbus", ["read_holding_registers"], "allow")
    res = _evaluate(spec, _flow("read_holding_registers", 30, 0), {"10.100.103.1|modbus:read_holding_registers": 30})
    assert res["actual"] == "allow_nat"


def test_one_way_goose_counts_receiver_frames_across_operations() -> None:
    spec = _spec("goose", ["heartbeat"], "allow")
    # older agents report heartbeats as "publish"; totals must still match
    res = _evaluate(spec, _flow("heartbeat", 55, 0), {"00:1b:1b:00:00:01|goose:publish": 55})
    assert res["actual"] == "allow"
    assert res["status"] == "pass"


def test_one_way_goose_nothing_received_is_block() -> None:
    spec = _spec("goose", ["heartbeat"], "allow")
    res = _evaluate(spec, _flow("heartbeat", 55, 0), {})
    assert res["actual"] == "block_drop"
    assert res["status"] == "fail"


def test_firewall_events_are_split_per_connection_by_protocol() -> None:
    from otgen.controller.verdicts import connection_events

    spec = ScenarioSpec.model_validate({
        "devices": [{"id": "h", "name": "HMI-1"}, {"id": "p", "name": "PLC-A1"}],
        "connections": [{"id": "s7", "source": "h", "target": "p", "protocol": "s7"},
                        {"id": "ping", "source": "h", "target": "p", "protocol": "icmp"}],
    })
    events = [{"log_type": "traffic", "action": "accept", "dst_port": 102, "proto": 6},
              {"log_type": "app-ctrl", "action": "block", "app": "S7_PLC.Stop", "dst_port": 102, "proto": 6},
              {"log_type": "traffic", "action": "deny", "dst_port": None, "proto": 1}]
    plugins = registry.plugins()
    s7 = connection_events(spec.connections[0], spec, plugins["s7"], events)
    ping = connection_events(spec.connections[1], spec, plugins["icmp"], events)
    assert [e.get("app") for e in s7] == [None, "S7_PLC.Stop"]
    assert [e["action"] for e in ping] == ["deny"]


def test_firewall_story_reads_like_a_sentence() -> None:
    from otgen.controller.explain import firewall_story

    lines = firewall_story([
        {"log_type": "traffic", "action": "close", "policy_id": 3, "policy_name": "otgen-scada-to-cells", "count": 2},
        {"log_type": "app-ctrl", "action": "pass", "app": "S7_Read.Variable", "count": 30},
        {"log_type": "app-ctrl", "action": "block", "app": "S7_PLC.Stop", "count": 30},
        {"log_type": "ips", "action": "dropped", "attack": "Siemens.S7-300.S7-400.S7comm.PLCs.DoS",
         "severity": "medium", "count": 1},
    ])
    assert lines == [
        "The firewall allowed the sessions by policy 'otgen-scada-to-cells' (#3).",
        "Application control recognised S7_Read.Variable.",
        "Application control blocked S7_PLC.Stop.",
        "IPS blocked an attack on a known vulnerability (virtual patch): Siemens.S7-300.S7-400.S7comm.PLCs.DoS "
        "(medium), 1x.",
    ]


def test_server_observation_aliases_point_to_real_operations() -> None:
    for name, plugin in registry.plugins().items():
        for observed, op in plugin.observed_as.items():
            assert plugin.operation(op), f"{name}: '{observed}' maps to unknown operation '{op}'"


def test_malformed_frame_that_reached_the_device_is_not_a_firewall_block() -> None:
    # the simulated PLC drops the connection on a bad MBAP header; the firewall did nothing
    spec = _spec("modbus", ["malformed_frame"], "any")
    res = _evaluate(spec, _flow("malformed_frame", 0, 18, {"reset": 18}), {"00:1b:1b:00:00:01|x": 0,
                    "10.100.102.100|modbus:malformed": 18})
    assert res["categories"]["malformed"]["actual"] == "allow"


def test_connections_on_the_same_port_are_flagged_as_sharing_firewall_records() -> None:
    from otgen.controller.verdicts import shared_evidence_with

    spec = ScenarioSpec.model_validate({
        "devices": [{"id": "e", "name": "EWS-1"}, {"id": "p", "name": "PLC-B1"}],
        "connections": [{"id": "a", "name": "Modbus read", "source": "e", "target": "p", "protocol": "modbus"},
                        {"id": "b", "name": "Modbus restart", "source": "e", "target": "p", "protocol": "modbus"},
                        {"id": "c", "name": "Ping", "source": "e", "target": "p", "protocol": "icmp"}],
    })
    plugins = registry.plugins()
    assert shared_evidence_with(spec.connections[0], spec, plugins["modbus"], plugins) == ["Modbus restart"]
    assert shared_evidence_with(spec.connections[2], spec, plugins["icmp"], plugins) == []


def test_operations_show_which_commands_the_ips_stopped_and_which_got_through() -> None:
    # lab run 759af6bfe8a7: the FortiGate IPS dropped "restart communications" but let "force listen only" and an
    # oversized frame pass - all in one Modbus connection where control commands and malformed frames are forbidden
    spec = ScenarioSpec.model_validate({
        "devices": [{"id": "a", "name": "EWS-1"}, {"id": "b", "name": "PLC-B1"}],
        "connections": [{"id": "c", "source": "a", "target": "b", "protocol": "modbus",
                         "pattern": {"operations": [{"op": o} for o in (
                             "read_holding_registers", "restart_communications", "force_listen_only",
                             "malformed_frame")]},
                         "expect": {"outcome": "allow", "per_category": {"control": "block", "malformed": "block"}}}],
    })
    flow = {"sent": 80, "ok": 40, "failed": 40, "errors": {"timeout": 20, "reset": 20},
            "by_op": {"read_holding_registers": [20, 0], "restart_communications": [0, 20],
                      "force_listen_only": [20, 0], "malformed_frame": [0, 20]},
            "lat_weighted": 0.0, "lat_n": 0, "p95": [], "lat_max": 0.0, "last_error": None}
    ip = "10.100.102.100"
    observed = {f"{ip}|modbus:read_holding_registers": 20, f"{ip}|modbus:force_listen_only": 20,
                f"{ip}|modbus:malformed": 20}
    res = _evaluate_connection(spec.connections[0], spec, _run(), flow, {"b": observed}, registry.plugins(),
                               {}, {}, {})
    ops = {o["op"]: o for o in res["operations"]}
    assert ops["restart_communications"]["actual"] == "block_drop"
    assert ops["restart_communications"]["status"] == "pass"
    assert ops["force_listen_only"]["status"] == "fail"
    assert ops["malformed_frame"]["actual"] == "allow"
    assert res["status"] == "fail"
    assert "Stopped as intended: FC 8/01" in res["explanation"]
    assert "Got through although forbidden: FC 8/04" in res["explanation"]
    assert "invalid MBAP length" in res["explanation"]
    assert res["recommendation"].startswith("The firewall does not stop: FC 8/04")


def test_suspicious_operation_and_unblocked_vulnerability_read_differently() -> None:
    from otgen.controller.explain import firewall_story

    lines = firewall_story([
        {"log_type": "ips", "action": "dropped", "attack": "Modbus.TCP.Restart.Communications.Option",
         "severity": "info", "count": 20},
        {"log_type": "ips", "action": "detected", "attack": "Siemens.SIMATIC.WinCC.Buffer.Overflow",
         "severity": "high", "count": 2},
    ])
    assert lines == ["IPS blocked: Modbus.TCP.Restart.Communications.Option (info), 20x.",
                     "IPS detected an attack on a known vulnerability but did NOT block it: "
                     "Siemens.SIMATIC.WinCC.Buffer.Overflow (high), 2x."]


def test_masquerading_connections_to_one_tunnel_endpoint_do_not_share_observations() -> None:
    # lab: SSH on 20000 got through, the raw tunnel on 2404 to the same endpoint was dropped by the firewall -
    # the SSH sessions the endpoint saw must not make the tunnel look like "return path blocked"
    spec = _spec("masquerade", ["raw_tunnel"], "block")
    res = _evaluate(spec, _flow("raw_tunnel", 0, 19, {"timeout": 19}),
                    {"10.100.102.100|masquerade:ssh_session": 19})
    assert res["actual"] == "block_drop" and res["status"] == "pass"
