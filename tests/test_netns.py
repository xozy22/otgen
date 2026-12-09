"""Linux netns runtime: endpoints in their own network namespaces with macvlan interfaces and vendor MACs.

Runs only as root on Linux (e.g. in CI or `docker run --privileged`). A dummy interface stands in for the
node's test NIC; macvlan in bridge mode switches traffic between the endpoints, including L2 multicast.
"""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Any

import pytest

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux") or os.geteuid() != 0,
                                reason="needs Linux and root (network namespaces)")

PARENT = "otgtest0"


@pytest.fixture
def parent_iface() -> Any:
    import subprocess

    subprocess.run(["ip", "link", "del", PARENT], capture_output=True, check=False)
    subprocess.run(["ip", "link", "add", PARENT, "type", "dummy"], check=True)
    subprocess.run(["ip", "link", "set", PARENT, "up"], check=True)
    yield PARENT
    subprocess.run(["ip", "link", "del", PARENT], capture_output=True, check=False)


async def test_netns_run(parent_iface: str) -> None:
    from otgen.agent.runs import RunManager
    from otgen.agent.runtime import NetnsRuntime
    from otgen.core.messages import Deploy, DeployResult, Metrics, Msg
    from otgen.core.models import EndpointDeploy, FlowDeploy, OperationStep, RoleSpec, SafetyPolicy, TrafficPattern

    sent: list[Msg] = []

    async def send(msg: Msg) -> None:
        sent.append(msg)

    runtime = NetnsRuntime()
    runtime.cleanup_all()
    mgr = RunManager(runtime, send)
    mgr.start_pump()
    plc_mac, hmi_mac = "00:1b:1b:aa:00:01", "00:1b:1b:aa:00:02"
    plc = EndpointDeploy(device_id="plc", name="PLC", ip="10.99.0.10", prefix_len=24, mac=plc_mac, interface=parent_iface,
                         roles=[RoleSpec(protocol="modbus", role="server"),
                                RoleSpec(protocol="profinet_dcp", role="server", params={"station_name": "plc-1"}),
                                RoleSpec(protocol="goose", role="server")])
    hmi = EndpointDeploy(device_id="hmi", name="HMI", ip="10.99.0.20", prefix_len=24, mac=hmi_mac, interface=parent_iface)

    def flow(fid: str, proto: str, op: str, interval: int = 200) -> FlowDeploy:
        return FlowDeploy(flow_id=fid, name=fid, source_device_id="hmi", target_device_id="plc", target_ip="10.99.0.10",
                          target_port=502 if proto == "modbus" else None, protocol=proto,
                          pattern=TrafficPattern(interval_ms=interval, timeout_ms=1500, operations=[OperationStep(op=op)]))

    flows = [flow("mb", "modbus", "read_holding_registers"), flow("dcp", "profinet_dcp", "identify_all", 1000),
             flow("goose", "goose", "heartbeat", 100)]
    await mgr.deploy(Deploy(run_id="r1", endpoints=[plc, hmi], flows=flows,
                            safety=SafetyPolicy(allowed_cidrs=["10.99.0.0/24"])))
    result = next(m for m in sent if isinstance(m, DeployResult))
    assert result.ok, result
    await mgr.start("r1", None)
    await asyncio.sleep(4)
    await mgr.stop("r1")

    totals: dict[str, list[int]] = {}
    observed: dict[str, int] = {}
    for m in sent:
        if isinstance(m, Metrics):
            for f in m.flows:
                t = totals.setdefault(f.flow_id, [0, 0])
                t[0] += f.ok
                t[1] += f.failed
            for s in m.servers:
                for key, n in s.by_source_op.items():
                    observed[key] = observed.get(key, 0) + n
    assert totals["mb"][0] > 5 and totals["mb"][1] == 0, totals
    assert totals["dcp"][0] >= 2 and totals["dcp"][1] == 0, totals
    assert totals["goose"][0] > 20, totals
    # servers see the endpoint's own address: IP for TCP, vendor MAC for layer 2
    assert observed.get("10.99.0.20|modbus:read_holding_registers", 0) > 5, observed
    assert observed.get(f"{hmi_mac}|profinet_dcp:identify", 0) >= 2, observed
    assert observed.get(f"{hmi_mac}|goose:heartbeat", 0) > 20, observed
    runtime.cleanup_all()
