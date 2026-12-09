"""End-to-end: setup -> discovery/adoption -> network -> scenario -> run -> verdicts (local runtime)."""

from __future__ import annotations

from typing import Any

from conftest import wait_for


async def _adopted_node(controller: Any, agent_factory: Any) -> dict[str, Any]:
    await controller.setup_admin()
    conn = await agent_factory(controller.base)
    c = controller.client

    async def pending() -> Any:
        nodes = (await c.get("/api/v1/nodes")).json()
        return next((n for n in nodes if n["status"] == "pending" and n["connected"]), None)

    node = await wait_for(pending)
    assert node["pairing_code"] == conn.identity.pairing_code
    r = await c.post(f"/api/v1/nodes/{node['id']}/adopt", json={"name": "node-1"})
    assert r.status_code == 200, r.text
    await wait_for(lambda: conn.adopted)
    return node


async def test_full_flow(controller: Any, agent_factory: Any) -> None:
    c = controller.client
    node = await _adopted_node(controller, agent_factory)

    zone_a = (await c.post("/api/v1/zones", json={"name": "Cell"})).json()
    zone_b = (await c.post("/api/v1/zones", json={"name": "Operations"})).json()
    seg_a = (await c.post("/api/v1/segments", json={"name": "Cell", "zone_id": zone_a["id"],
                                                     "cidr": "127.0.10.0/24"})).json()
    seg_b = (await c.post("/api/v1/segments", json={"name": "Ops", "zone_id": zone_b["id"],
                                                     "cidr": "127.0.20.0/24"})).json()
    assert seg_a["cidr"] == "127.0.10.0/24"

    tpl = await c.post("/api/v1/scenarios/from-template", json={
        "template_id": "quickstart-modbus", "segment_map": {"Field": seg_a["id"], "Operations": seg_b["id"]}})
    assert tpl.status_code == 200, tpl.text
    scenario = tpl.json()
    spec = scenario["spec"]
    # expectation: reads allowed (there is no firewall between loopback addresses)
    spec["connections"][0]["expect"] = {"outcome": "allow", "assertions": [
        {"metric": "success_rate", "op": ">=", "value": 0.99}]}
    spec["connections"][0]["pattern"]["interval_ms"] = 100
    spec["duration_s"] = 4
    r = await c.put(f"/api/v1/scenarios/{scenario['id']}", json={"name": scenario["name"], "spec": spec})
    assert r.status_code == 200, r.text

    v = (await c.post("/api/v1/scenarios/validate", json={"spec": spec})).json()
    assert v["ok"], v

    run = (await c.post("/api/v1/runs", json={"scenario_id": scenario["id"]})).json()

    async def finished() -> Any:
        data = (await c.get(f"/api/v1/runs/{run['id']}")).json()
        return data if data["status"] in ("completed", "failed", "aborted") else None

    result = await wait_for(finished, timeout=30)
    assert result["status"] == "completed", result
    flows = result["verdicts"]["flows"]
    assert len(flows) == 1
    f = flows[0]
    assert f["metrics"]["sent"] > 10
    assert f["metrics"]["server_seen"] > 10, f
    assert f["actual"] == "allow"
    assert f["status"] == "pass", f
    assert result["summary"]["result"] == "pass"

    for fmt in ("html", "json", "xml", "csv"):
        rep = await c.get(f"/api/v1/runs/{run['id']}/report.{fmt}")
        assert rep.status_code == 200
    ts = (await c.get(f"/api/v1/runs/{run['id']}/timeseries")).json()
    assert ts

    ov = (await c.get("/api/v1/overview")).json()
    assert ov["checklist"]["adopt_node"] and ov["checklist"]["run"]
    assert node["id"]


async def test_blocked_flow_detected(controller: Any, agent_factory: Any) -> None:
    """A connection to a port without a server must be classified as block_reject (connection refused)."""
    c = controller.client
    await _adopted_node(controller, agent_factory)
    seg = (await c.post("/api/v1/segments", json={"name": "Lab", "cidr": "127.0.30.0/24"})).json()
    spec = {
        "duration_s": 3,
        "devices": [
            {"id": "plc", "name": "PLC", "segment_id": seg["id"], "roles": [
                {"protocol": "modbus", "role": "server", "params": {"port": 15020}}]},
            {"id": "hmi", "name": "HMI", "segment_id": seg["id"]},
        ],
        "connections": [
            {"id": "c1", "source": "hmi", "target": "plc", "protocol": "modbus", "target_port": 15999,
             "pattern": {"interval_ms": 200, "timeout_ms": 300,
                         "operations": [{"op": "read_holding_registers"}]},
             "expect": {"outcome": "block"}},
        ],
    }
    sc = (await c.post("/api/v1/scenarios", json={"name": "blocked", "spec": spec})).json()
    run = (await c.post("/api/v1/runs", json={"scenario_id": sc["id"]})).json()

    async def finished() -> Any:
        data = (await c.get(f"/api/v1/runs/{run['id']}")).json()
        return data if data["status"] in ("completed", "failed") else None

    result = await wait_for(finished, timeout=30)
    f = result["verdicts"]["flows"][0]
    # Linux answers with RST (block_reject); Windows retries SYNs on loopback and times out (block_drop)
    assert f["actual"] in ("block_reject", "block_drop"), f
    assert f["status"] == "pass"
