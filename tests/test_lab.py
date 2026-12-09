"""Full-stack lab test on Linux: controller + two node agents as real processes, a router namespace as firewall.

    br-cell  10.10.10.0/24 ── fw (router, nftables) ── br-ops  10.20.0.0/24
       │                                                  │
    node-cell (test NIC n1-cell)                       node-ops (test NIC n2-ops)

The firewall forwards between the segments but drops S7comm (TCP 102). The test drives the controller only through
its REST API - exactly what the web UI does - and checks discovery, self-test, verdicts, packet capture and recovery
after restarting a node and the controller during a run.

Run as root on Linux with OTGEN_LAB=1 (needs iproute2, nftables, tcpdump), e.g. in `docker run --privileged`.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("OTGEN_LAB") != "1" or not sys.platform.startswith("linux") or os.geteuid() != 0,
    reason="lab test: set OTGEN_LAB=1 and run as root on Linux")

PORT = 18443
URL = f"http://127.0.0.1:{PORT}"


def sh(cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=check)  # noqa: S602


def build_network() -> None:
    teardown_network()
    for br in ("br-cell", "br-ops"):
        sh(f"ip link add {br} type bridge && ip link set {br} up")
    # node test NICs: veth pairs, the peer end plugged into the bridge
    for nic, br in (("n1-cell", "br-cell"), ("n2-ops", "br-ops")):
        sh(f"ip link add {nic} type veth peer name {nic}-br && ip link set {nic}-br master {br} "
           f"&& ip link set {nic}-br up && ip link set {nic} up")
    # router namespace acting as the firewall
    sh("ip netns add fw")
    for side, br, addr in (("cell", "br-cell", "10.10.10.1/24"), ("ops", "br-ops", "10.20.0.1/24")):
        sh(f"ip link add fw-{side} type veth peer name fw-{side}-br && ip link set fw-{side}-br master {br} "
           f"&& ip link set fw-{side}-br up && ip link set fw-{side} netns fw "
           f"&& ip -n fw addr add {addr} dev fw-{side} && ip -n fw link set fw-{side} up")
    sh("ip netns exec fw sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'")
    sh("ip netns exec fw nft add table inet filter")
    sh("ip netns exec fw nft 'add chain inet filter forward { type filter hook forward priority 0; policy accept; }'")
    sh("ip netns exec fw nft add rule inet filter forward tcp dport 102 drop")
    # bridges must not run netfilter on bridged frames
    sh("echo 0 > /proc/sys/net/bridge/bridge-nf-call-iptables", check=False)


def teardown_network() -> None:
    sh("ip netns del fw", check=False)
    for name in ("br-cell", "br-ops", "n1-cell", "n2-ops"):
        sh(f"ip link del {name}", check=False)


class Proc:
    def __init__(self, name: str, args: list[str], env: dict[str, str], log_dir: Path) -> None:
        self.name, self.args, self.env, self.log = name, args, env, log_dir / f"{name}.log"
        self.p: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        fh = self.log.open("ab")
        self.p = subprocess.Popen(self.args, env={**os.environ, **self.env}, stdout=fh, stderr=fh)

    def stop(self, sig: int = signal.SIGTERM) -> None:
        if self.p and self.p.poll() is None:
            self.p.send_signal(sig)
            try:
                self.p.wait(15)
            except subprocess.TimeoutExpired:
                self.p.kill()

    def tail(self, n: int = 40) -> str:
        return "\n".join(self.log.read_text(errors="replace").splitlines()[-n:]) if self.log.exists() else ""


def agent_for(lab: dict[str, Proc], node_id: str) -> Proc:
    import json

    for name in ("agent1", "agent2"):
        status = Path(lab[name].env["OTGEN_AGENT_DATA"]) / "status.json"
        if status.exists() and json.loads(status.read_text()).get("node_id") == node_id:
            return lab[name]
    raise AssertionError(f"no agent process for node {node_id}")


def wait(pred: Any, timeout: float = 30, interval: float = 0.5, what: str = "condition") -> Any:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            result = pred()
            if result:
                return result
        except httpx.HTTPError:
            pass
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {what}")


@pytest.fixture
def lab(tmp_path: Path) -> Any:
    build_network()
    common = {"OTGEN_LOG_FORMAT": "console", "OTGEN_LOG_LEVEL": "INFO", "PYTHONUNBUFFERED": "1"}
    controller = Proc("controller", [sys.executable, "-m", "otgen.controller.main", "--no-tls", "--port", str(PORT),
                                     "--host", "127.0.0.1"],
                      {**common, "OTGEN_DATA": str(tmp_path / "ctl"), "OTGEN_MDNS": "0", "OTGEN_SYSLOG_PORT": "15514"},
                      tmp_path)
    agents = [Proc(f"agent{i}", [sys.executable, "-m", "otgen.agent.main", "serve", "--controller", URL],
                   {**common, "OTGEN_AGENT_DATA": str(tmp_path / f"agent{i}"), "OTGEN_RUNTIME": "netns"}, tmp_path)
              for i in (1, 2)]
    controller.start()
    procs = {"controller": controller, "agent1": agents[0], "agent2": agents[1]}
    try:
        wait(lambda: httpx.get(f"{URL}/api/v1/health").status_code == 200, what="controller")
        yield procs
    except Exception:
        raise
    finally:
        for p in procs.values():
            p.stop()
        sh("for ns in $(ip netns list | awk '{print $1}' | grep '^otg'); do ip netns del $ns; done", check=False)
        teardown_network()


def test_lab(lab: dict[str, Proc]) -> None:
    try:
        _run_lab(lab)
    except Exception:
        for name, proc in lab.items():
            print(f"\n===== {name} log =====\n{proc.tail()}")
        raise


def _run_lab(lab: dict[str, Proc]) -> None:
    c = httpx.Client(base_url=f"{URL}/api/v1", timeout=60)
    assert c.post("/setup", json={"admin_username": "admin", "admin_password": "lab-admin-pw",
                                  "controller_address": URL}).status_code == 200
    lab["agent1"].start()
    lab["agent2"].start()

    # ---- discovery and adoption (one click each, pairing code shown) -----------------------------------
    pending = wait(lambda: (n := [x for x in c.get("/nodes").json() if x["status"] == "pending"]) and len(n) == 2 and n,
                   what="two discovered nodes")
    assert all(len(n["pairing_code"]) == 7 for n in pending)
    node_cell, node_ops = sorted(pending, key=lambda n: n["created_at"])
    for node, name, nic in ((node_cell, "node-cell", "n1-cell"), (node_ops, "node-ops", "n2-ops")):
        assert c.post(f"/nodes/{node['id']}/adopt", json={"name": name}).status_code == 200
        roles = {i["name"]: "unused" for i in node["interfaces"]} | {nic: "test"}
        assert c.patch(f"/nodes/{node['id']}", json={"interface_roles": roles}).status_code == 200
    wait(lambda: all(n["online"] for n in c.get("/nodes").json()), what="nodes online")

    # ---- passive network discovery: generate some ARP traffic on the cell segment ---------------------
    assert c.post(f"/nodes/{node_cell['id']}/discover", json={"interfaces": ["n1-cell"], "duration_s": 6}).status_code == 200
    time.sleep(1)
    sh("ip netns exec fw ping -c 3 -i 0.3 -W 1 10.10.10.77", check=False)
    suggestions = wait(lambda: c.get("/network-suggestions").json(), timeout=20, what="network suggestions")
    assert any(s["cidr"] == "10.10.10.0/24" for s in suggestions), suggestions

    # ---- zones, segments, attachments, self-test --------------------------------------------------------
    z_cell = c.post("/zones", json={"name": "Cell"}).json()
    z_ops = c.post("/zones", json={"name": "Operations"}).json()
    seg_cell = c.post("/segments", json={"name": "Cell", "zone_id": z_cell["id"], "cidr": "10.10.10.0/24",
                                         "gateway": "10.10.10.1", "pool_start": "10.10.10.100", "pool_end": "10.10.10.199"}).json()
    seg_ops = c.post("/segments", json={"name": "Operations", "zone_id": z_ops["id"], "cidr": "10.20.0.0/24",
                                        "gateway": "10.20.0.1"}).json()
    c.post(f"/segments/{seg_cell['id']}/attachments", json={"node_id": node_cell["id"], "interface": "n1-cell"}).raise_for_status()
    c.post(f"/segments/{seg_ops['id']}/attachments", json={"node_id": node_ops["id"], "interface": "n2-ops"}).raise_for_status()
    selftest = c.post("/selftest", json={}).json()
    assert len(selftest) == 2 and all(r["status"] == "ok" for r in selftest), selftest

    # ---- scenario: HMI in operations polls a PLC in the cell through the firewall -----------------------
    profiles = {p["id"]: p for p in c.get("/profiles").json()}
    plc_spec = profiles["siemens-s7-1500"]["spec"]
    spec = {
        "duration_s": 25, "warmup_s": 2,
        "devices": [
            {"id": "plc", "name": "PLC-1", "profile": "siemens-s7-1500", "segment_id": seg_cell["id"],
             "roles": plc_spec["roles"] + [{"protocol": "modbus", "role": "server", "params": {}}], "tags": plc_spec["tags"],
             "position": {"x": 500, "y": 100}},
            {"id": "hmi", "name": "HMI-1", "profile": "hmi-panel", "segment_id": seg_ops["id"], "roles": [], "tags": [],
             "position": {"x": 100, "y": 100}},
        ],
        "connections": [
            {"id": "mb", "source": "hmi", "target": "plc", "protocol": "modbus",
             "pattern": {"interval_ms": 200, "timeout_ms": 1000, "operations": [{"op": "read_holding_registers"}]},
             "expect": {"outcome": "allow", "assertions": [{"metric": "success_rate", "op": ">=", "value": 0.9}]}},
            {"id": "s7", "source": "hmi", "target": "plc", "protocol": "s7",
             "pattern": {"interval_ms": 1000, "timeout_ms": 800, "operations": [{"op": "read_var"}]},
             "expect": {"outcome": "block"}},
            {"id": "ping", "source": "hmi", "target": "plc", "protocol": "icmp",
             "pattern": {"interval_ms": 500, "operations": [{"op": "echo"}]}, "expect": {"outcome": "allow"}},
        ],
    }
    sc = c.post("/scenarios", json={"name": "Lab", "spec": spec}).json()
    validation = c.post("/scenarios/validate", json={"spec": spec}).json()
    assert validation["ok"], validation
    assert validation["placement"]["plc"]["ip"].startswith("10.10.10.1")  # from the pool
    assert validation["placement"]["plc"]["mac"].startswith(("00:1b:1b", "00:0e:8c", "28:63:36", "ac:64:17"))  # Siemens OUI

    run = c.post("/runs", json={"scenario_id": sc["id"]}).json()
    wait(lambda: c.get(f"/runs/{run['id']}").json()["status"] == "running", what="run running")

    # packet capture on the PLC while traffic flows
    time.sleep(3)
    cap = c.post("/captures", json={"run_id": run["id"], "device_id": "plc", "duration_s": 4}).json()

    # crash and restart the node hosting the HMI (clients) mid-run: the controller resumes it, verdicts stay green
    time.sleep(3)
    ops_agent = agent_for(lab, node_ops["id"])
    ops_agent.stop(signal.SIGKILL)
    time.sleep(1)
    ops_agent.start()
    wait(lambda: next(n for n in c.get("/nodes").json() if n["id"] == node_ops["id"])["online"], what="node-ops back")

    result = wait(lambda: (r := c.get(f"/runs/{run['id']}").json())["status"] in ("completed", "failed") and r,
                  timeout=90, what="run completed")
    assert result["status"] == "completed", result
    flows = {f["flow_id"]: f for f in result["verdicts"]["flows"]}
    assert flows["mb"]["actual"] == "allow" and flows["mb"]["status"] == "pass", flows["mb"]
    assert flows["s7"]["actual"] in ("block_drop", "block_reject") and flows["s7"]["status"] == "pass", flows["s7"]
    assert flows["ping"]["status"] == "pass", flows["ping"]
    assert flows["mb"]["metrics"]["server_seen"] > 20
    assert flows["s7"]["metrics"]["server_seen"] == 0  # nothing got through the firewall

    capture = wait(lambda: (x := next(k for k in c.get("/captures").json() if k["id"] == cap["id"]))["status"]
                   in ("done", "failed") and x, timeout=30, what="capture uploaded")
    assert capture["status"] == "done", capture
    assert capture["summary"]["packets"] > 10, capture["summary"]
    assert c.get(f"/captures/{cap['id']}/download").status_code == 200

    # ---- controller restart during a run: traffic continues, the run can still be stopped and evaluated --
    run2 = c.post("/runs", json={"scenario_id": sc["id"], "duration_s": 3600}).json()
    wait(lambda: c.get(f"/runs/{run2['id']}").json()["status"] == "running", what="run2 running")
    time.sleep(4)
    lab["controller"].stop()
    time.sleep(3)  # nodes keep generating traffic without the controller
    lab["controller"].start()
    wait(lambda: httpx.get(f"{URL}/api/v1/health").status_code == 200, what="controller back")
    c.post("/auth/login", json={"username": "admin", "password": "lab-admin-pw"}).raise_for_status()
    wait(lambda: all(n["online"] for n in c.get("/nodes").json()), what="nodes reconnected")
    before = c.get(f"/runs/{run2['id']}/live").json()["flows"]["mb"]["sent"]
    time.sleep(4)
    after = c.get(f"/runs/{run2['id']}/live").json()["flows"]["mb"]["sent"]
    assert after > before, (before, after)
    assert c.get(f"/runs/{run2['id']}").json()["status"] == "running"
    c.post(f"/runs/{run2['id']}/stop").raise_for_status()
    result2 = wait(lambda: (r := c.get(f"/runs/{run2['id']}").json())["status"] in ("completed", "failed") and r,
                   timeout=60, what="run2 completed")
    assert result2["status"] == "completed", result2
    assert {f["flow_id"]: f["status"] for f in result2["verdicts"]["flows"]}["mb"] == "pass"

    # ---- crash the node hosting the PLC: the outage is detected, the device is recreated, traffic recovers --
    run3 = c.post("/runs", json={"scenario_id": sc["id"], "duration_s": 3600}).json()
    wait(lambda: c.get(f"/runs/{run3['id']}").json()["status"] == "running", what="run3 running")
    time.sleep(4)
    cell_agent = agent_for(lab, node_cell["id"])
    cell_agent.stop(signal.SIGKILL)
    time.sleep(4)  # PLC is gone: the HMI's requests fail meanwhile
    cell_agent.start()
    wait(lambda: next(n for n in c.get("/nodes").json() if n["id"] == node_cell["id"])["online"], what="node-cell back")
    time.sleep(8)  # recreated and serving again

    def recent_ok() -> bool:
        series = c.get(f"/runs/{run3['id']}/timeseries?flow_id=mb").json()
        return any(row["ok"] > 0 for row in series[-3:])

    wait(recent_ok, timeout=20, what="modbus traffic recovered after the PLC node restart")
    c.post(f"/runs/{run3['id']}/stop").raise_for_status()
    result3 = wait(lambda: (r := c.get(f"/runs/{run3['id']}").json())["status"] in ("completed", "failed") and r,
                   timeout=60, what="run3 completed")
    mb3 = {f["flow_id"]: f for f in result3["verdicts"]["flows"]}["mb"]
    assert mb3["metrics"]["failed"] > 0, mb3  # the outage is visible in the results
    assert mb3["actual"] in ("intermittent", "allow"), mb3

    # nothing left behind on the nodes
    time.sleep(2)
    leftovers = sh("ip netns list | grep '^otg' || true").stdout.strip()
    assert not leftovers, leftovers
