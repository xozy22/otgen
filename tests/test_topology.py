"""Topology view: one call shows controller, nodes, zones, segments and which firewall interface is each gateway."""

from __future__ import annotations

from typing import Any

from conftest import wait_for
from otgen.controller.db import Integration


async def test_topology_connects_nodes_segments_and_firewall_gateways(controller: Any, agent_factory: Any) -> None:
    await controller.setup_admin()
    c = controller.client
    await c.patch("/api/v1/settings", json={"trusted_lab_mode": True})
    zone = (await c.post("/api/v1/zones", json={"name": "Cell A", "color": "#10b981"})).json()
    seg = (await c.post("/api/v1/segments", json={"name": "VLAN 102", "zone_id": zone["id"], "vlan_id": 102,
                                                   "cidr": "10.100.102.0/24", "gateway": "10.100.102.1"})).json()
    lab = (await c.post("/api/v1/segments", json={"name": "VLAN 555", "vlan_id": 555, "cidr": "192.168.55.0/24",
                                                   "gateway": "192.168.55.50"})).json()
    node = await agent_factory(controller.base, "node-a")
    await wait_for(lambda: node.adopted)
    node_id = node.identity.node_id
    r = await c.post(f"/api/v1/segments/{seg['id']}/attachments", json={"node_id": node_id, "interface": "ens19"})
    assert r.status_code < 300, r.text
    integ = (await c.post("/api/v1/integrations", json={"kind": "fortigate", "name": "FGT-Lab",
                                                         "config": {"host": "192.0.2.1", "push": {"trunk_interface": "port3"}}})).json()
    async with controller.ctx.db.sessionmaker() as s:  # what the status poll stores
        row = await s.get(Integration, integ["id"])
        row.status = {"ok": True, "model": "FortiGate-VM64", "version": "v8.0.2",
                      "interfaces": [{"name": "ot-cellA", "ip": "10.100.102.1", "prefix": 24, "vlan_id": 102}]}
        await s.commit()

    topo = (await c.get("/api/v1/topology")).json()
    assert topo["controller"]["mcp_enabled"] is False and topo["controller"]["tls_mode"] == "off"
    nodes = {n["id"]: n for n in topo["nodes"]}
    assert nodes[node_id]["online"] is True and nodes[node_id]["status"] == "adopted"
    segs = {s["id"]: s for s in topo["segments"]}
    assert segs[seg["id"]]["attachments"] == [{"node_id": node_id, "interface": "ens19", "mode": "macvlan"}]
    assert segs[seg["id"]]["gateway_on"] == {"integration_id": integ["id"], "interface": "ot-cellA"}
    assert segs[lab["id"]]["gateway_on"] is None  # its gateway is not a firewall interface otgen knows
    fw = topo["integrations"][0]
    assert fw["name"] == "FGT-Lab" and fw["ok"] is True and fw["trunk_interface"] == "port3" and fw["interfaces"] == 1
    assert [z["name"] for z in topo["zones"]] == ["Cell A"]
