"""Integration: controller + agent run a multi-protocol scenario and produce verdicts, matrix and reports."""

from __future__ import annotations

from typing import Any

from conftest import wait_for


async def _adopt(controller: Any, agent_factory: Any) -> None:
    await controller.setup_admin()
    conn = await agent_factory(controller.base)
    c = controller.client

    async def pending() -> Any:
        nodes = (await c.get("/api/v1/nodes")).json()
        return next((n for n in nodes if n["connected"]), None)

    node = await wait_for(pending)
    await c.post(f"/api/v1/nodes/{node['id']}/adopt", json={"name": "node-1"})
    await wait_for(lambda: conn.adopted)


async def test_multiprotocol_run_and_reports(controller: Any, agent_factory: Any) -> None:
    c = controller.client
    await _adopt(controller, agent_factory)
    zone = (await c.post("/api/v1/zones", json={"name": "Cell"})).json()
    seg = (await c.post("/api/v1/segments", json={"name": "Cell", "zone_id": zone["id"], "cidr": "127.0.40.0/24"})).json()

    # one PLC offering several protocols, polled by clients; all on loopback so everything is allowed
    tags = [{"name": "Temp", "type": "float32", "generator": {"type": "sine", "min": 0, "max": 100},
             "addresses": {"modbus": "hr:0", "s7": "DB1.DBD0", "opcua": "Temp", "enip": "Temp", "dnp3": "ai:0",
                           "iec104": "ioa:1", "bacnet": "ai:1"}}]
    spec: dict[str, Any] = {
        "duration_s": 4, "warmup_s": 1, "seed": 99,
        "devices": [
            {"id": "plc", "name": "PLC", "segment_id": seg["id"], "tags": tags, "roles": [
                {"protocol": "modbus", "role": "server", "params": {}},
                {"protocol": "dnp3", "role": "server", "params": {"port": 20010}},
                {"protocol": "bacnet", "role": "server", "params": {"port": 47810}},
            ]},
            {"id": "hmi", "name": "HMI", "segment_id": seg["id"]},
        ],
        "connections": [
            {"id": "mb", "source": "hmi", "target": "plc", "protocol": "modbus",
             "pattern": {"interval_ms": 150, "operations": [{"op": "read_holding_registers", "params": {"address": 0, "count": 4}}]},
             "expect": {"outcome": "allow", "assertions": [{"metric": "success_rate", "op": ">=", "value": 0.95}]}},
            {"id": "d3", "source": "hmi", "target": "plc", "protocol": "dnp3", "target_port": 20010,
             "pattern": {"interval_ms": 300, "operations": [{"op": "integrity_poll"}]},
             "expect": {"outcome": "allow"}},
            {"id": "bn", "source": "hmi", "target": "plc", "protocol": "bacnet", "target_port": 47810,
             "pattern": {"interval_ms": 300, "operations": [{"op": "read_property", "params": {"object": "ai:1"}}]},
             "expect": {"outcome": "allow"}},
        ],
    }
    sc = (await c.post("/api/v1/scenarios", json={"name": "multi", "spec": spec})).json()
    run = (await c.post("/api/v1/runs", json={"scenario_id": sc["id"]})).json()

    async def finished() -> Any:
        data = (await c.get(f"/api/v1/runs/{run['id']}")).json()
        return data if data["status"] in ("completed", "failed") else None

    result = await wait_for(finished, timeout=40)
    assert result["status"] == "completed", result
    flows = {f["flow_id"]: f for f in result["verdicts"]["flows"]}
    assert set(flows) == {"mb", "d3", "bn"}
    for fid, f in flows.items():
        assert f["status"] == "pass", (fid, f)
        assert f["actual"] == "allow", (fid, f)
        assert f["metrics"]["server_seen"] > 0, (fid, f)
    assert result["summary"]["result"] == "pass"
    assert result["verdicts"]["matrix"], "expected a policy matrix"

    # reports render
    for fmt, ctype in [("html", "text/html"), ("json", "json"), ("xml", "xml"), ("csv", "csv")]:
        rep = await c.get(f"/api/v1/runs/{run['id']}/report.{fmt}")
        assert rep.status_code == 200 and ctype in rep.headers["content-type"], fmt
    assert "<testsuite" in (await c.get(f"/api/v1/runs/{run['id']}/report.xml")).text


async def test_same_scenario_cannot_run_twice(controller: Any, agent_factory: Any) -> None:
    c = controller.client
    await _adopt(controller, agent_factory)
    seg = (await c.post("/api/v1/segments", json={"name": "Lab", "cidr": "127.0.43.0/24"})).json()
    spec = {"devices": [{"id": "plc", "name": "PLC", "segment_id": seg["id"],
                         "roles": [{"protocol": "modbus", "role": "server", "params": {"port": 15021}}]},
                        {"id": "hmi", "name": "HMI", "segment_id": seg["id"]}],
            "connections": [{"id": "c", "source": "hmi", "target": "plc", "protocol": "modbus", "target_port": 15021}]}
    sc = (await c.post("/api/v1/scenarios", json={"name": "twice", "spec": spec})).json()
    first = await c.post("/api/v1/runs", json={"scenario_id": sc["id"]})
    assert first.status_code == 200
    second = await c.post("/api/v1/runs", json={"scenario_id": sc["id"]})
    assert second.status_code == 409 and "already running" in second.json()["detail"]
    await c.post(f"/api/v1/runs/{first.json()['id']}/stop")

    async def stopped() -> Any:
        return (await c.get(f"/api/v1/runs/{first.json()['id']}")).json()["status"] == "completed"

    await wait_for(stopped, timeout=30)
    assert (await c.post("/api/v1/runs", json={"scenario_id": sc["id"], "duration_s": 1})).status_code == 200


async def test_policy_matrix_generator(controller: Any, agent_factory: Any) -> None:
    c = controller.client
    await _adopt(controller, agent_factory)
    z1 = (await c.post("/api/v1/zones", json={"name": "Cell"})).json()
    z2 = (await c.post("/api/v1/zones", json={"name": "Ops"})).json()
    await c.post("/api/v1/segments", json={"name": "Cell", "zone_id": z1["id"], "cidr": "127.0.41.0/24"})
    await c.post("/api/v1/segments", json={"name": "Ops", "zone_id": z2["id"], "cidr": "127.0.42.0/24"})
    gen = await c.post("/api/v1/policy/matrix-scenario", json={"protocols": ["modbus"], "include_icmp": True, "duration_s": 30})
    assert gen.status_code == 200, gen.text
    data = gen.json()
    # 2 zones -> 2 directed pairs, modbus + icmp = 4 connections, 4 devices (probe+target per segment)
    assert data["connections"] == 4
    assert data["devices"] == 4
    validation = (await c.post("/api/v1/scenarios/validate", json={"spec": (await c.get(f"/api/v1/scenarios/{data['id']}")).json()["spec"]})).json()
    assert validation["ok"], validation


async def test_failed_deployment_ends_as_failed_not_stuck(controller: Any, agent_factory: Any, monkeypatch: Any) -> None:
    """Regression (lab): an endpoint that cannot be created must fail the run with a readable error."""
    from otgen.agent.runtime import LocalRuntime

    original = LocalRuntime.create

    def create(self: Any, ep: Any, key: Any = None) -> Any:
        if ep.name == "PLC":
            raise RuntimeError("RTNETLINK answers: Address already in use")
        return original(self, ep, key)

    monkeypatch.setattr(LocalRuntime, "create", create)
    c = controller.client
    await _adopt(controller, agent_factory)
    seg = (await c.post("/api/v1/segments", json={"name": "Lab", "cidr": "127.0.44.0/24"})).json()
    spec = {"devices": [{"id": "plc", "name": "PLC", "segment_id": seg["id"],
                         "roles": [{"protocol": "modbus", "role": "server", "params": {"port": 15023}}]},
                        {"id": "hmi", "name": "HMI", "segment_id": seg["id"]}],
            "connections": [{"id": "c", "source": "hmi", "target": "plc", "protocol": "modbus", "target_port": 15023}]}
    sc = (await c.post("/api/v1/scenarios", json={"name": "broken", "spec": spec})).json()
    run = (await c.post("/api/v1/runs", json={"scenario_id": sc["id"]})).json()

    async def finished() -> Any:
        r = (await c.get(f"/api/v1/runs/{run['id']}")).json()
        return r if r["status"] not in ("deploying", "running") else None

    result = await wait_for(finished, timeout=30)
    assert result["status"] == "failed"
    assert "Deployment failed" in result["error"] and "node-1" in result["error"]


async def test_overview_ignores_stale_disconnected_pending_node(controller: Any) -> None:
    """A node that registered once and went away (e.g. a template booted during the build) must not linger as
    'waiting for adoption' on the dashboard - only connected, adoptable nodes count."""
    from sqlalchemy import insert

    from otgen.controller.db import Node

    await controller.setup_admin()
    c = controller.client
    async with controller.ctx.db.sessionmaker() as s:
        await s.execute(insert(Node).values(id="ghosttemplate01", name="otgen-node-template",
                                             public_key="x", status="pending", mgmt_ip="192.168.10.212"))
        await s.commit()
    ov = (await c.get("/api/v1/overview")).json()
    assert ov["nodes"]["pending"] == 0  # disconnected, so not adoptable and not shown on the Nodes page
    nodes = (await c.get("/api/v1/nodes")).json()
    assert all(n["id"] != "ghosttemplate01" for n in nodes)
