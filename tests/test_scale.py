"""Scale and soak test of the agent engine (run explicitly: OTGEN_PERF=1, Linux root).

N endpoints in their own network namespaces, N/2 Modbus clients polling N/2 servers. Checks the achieved
request rate, error count, memory growth over the soak period and how fast a stop takes effect.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time

import psutil
import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("OTGEN_PERF") != "1" or not sys.platform.startswith("linux") or os.geteuid() != 0,
    reason="perf test: set OTGEN_PERF=1 and run as root on Linux")

ENDPOINTS = int(os.environ.get("OTGEN_PERF_ENDPOINTS", "200"))
SOAK_S = int(os.environ.get("OTGEN_PERF_SECONDS", "60"))
INTERVAL_MS = 100


async def test_scale_and_soak() -> None:
    from otgen.agent.runs import RunManager
    from otgen.agent.runtime import NetnsRuntime
    from otgen.core.messages import Deploy, DeployResult, Metrics, Msg
    from otgen.core.models import EndpointDeploy, FlowDeploy, OperationStep, RoleSpec, SafetyPolicy, TrafficPattern

    parent = "otgperf0"
    subprocess.run(["ip", "link", "del", parent], capture_output=True, check=False)
    subprocess.run(["ip", "link", "add", parent, "type", "dummy"], check=True)
    subprocess.run(["ip", "link", "set", parent, "up"], check=True)

    totals = {"ok": 0, "failed": 0, "lat_sum": 0.0}
    deploy_results: list[DeployResult] = []

    async def send(msg: Msg) -> None:
        if isinstance(msg, Metrics):
            for f in msg.flows:
                totals["ok"] += f.ok
                totals["failed"] += f.failed
                totals["lat_sum"] += (f.lat_avg_ms or 0) * f.ok
        elif isinstance(msg, DeployResult):
            deploy_results.append(msg)

    runtime = NetnsRuntime()
    runtime.cleanup_all()
    mgr = RunManager(runtime, send)
    mgr.start_pump()
    pairs = ENDPOINTS // 2
    endpoints, flows = [], []
    for i in range(pairs):
        srv_ip, cli_ip = f"10.98.{i // 250}.{i % 250 + 1}", f"10.97.{i // 250}.{i % 250 + 1}"
        endpoints.append(EndpointDeploy(device_id=f"s{i}", name=f"S{i}", ip=srv_ip, prefix_len=8, interface=parent,
                                        roles=[RoleSpec(protocol="modbus", role="server")]))
        endpoints.append(EndpointDeploy(device_id=f"c{i}", name=f"C{i}", ip=cli_ip, prefix_len=8, interface=parent))
        flows.append(FlowDeploy(flow_id=f"f{i}", name=f"f{i}", source_device_id=f"c{i}", target_device_id=f"s{i}",
                                target_ip=srv_ip, target_port=502, protocol="modbus", seed=i,
                                pattern=TrafficPattern(interval_ms=INTERVAL_MS, jitter_ms=10, timeout_ms=2000,
                                                       operations=[OperationStep(op="read_holding_registers")])))
    proc = psutil.Process()
    t0 = time.monotonic()
    await mgr.deploy(Deploy(run_id="perf", endpoints=endpoints, flows=flows, safety=SafetyPolicy(allowed_cidrs=["10.0.0.0/8"])))
    deploy_s = time.monotonic() - t0
    assert deploy_results and deploy_results[0].ok, deploy_results
    await mgr.start("perf", None)

    await asyncio.sleep(10)  # warm-up
    rss_start = proc.memory_info().rss
    ok_start = totals["ok"]
    await asyncio.sleep(SOAK_S)
    rss_end = proc.memory_info().rss
    rate = (totals["ok"] - ok_start) / SOAK_S

    t1 = time.monotonic()
    await mgr.stop("perf")
    stop_s = time.monotonic() - t1
    await mgr.shutdown()
    runtime.cleanup_all()
    subprocess.run(["ip", "link", "del", parent], capture_output=True, check=False)

    expected = pairs * 1000 / INTERVAL_MS
    growth_mb = (rss_end - rss_start) / 1024 / 1024
    print(f"\nendpoints={ENDPOINTS} deploy={deploy_s:.1f}s rate={rate:.0f}/s (target {expected:.0f}/s) "
          f"failed={totals['failed']} lat_avg={totals['lat_sum'] / max(1, totals['ok']):.2f}ms cpu={psutil.cpu_percent(interval=None)}% rss={rss_end / 1024 / 1024:.0f}MB growth={growth_mb:.1f}MB stop={stop_s:.1f}s")
    assert rate >= expected * 0.9, f"rate {rate:.0f}/s below 90 % of {expected:.0f}/s"
    assert totals["failed"] == 0
    assert growth_mb < 50, f"memory grew by {growth_mb:.1f} MB during the soak"
    assert stop_s < 15
