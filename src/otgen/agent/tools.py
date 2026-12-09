"""Node-side tools: segment self-test and packet capture."""

from __future__ import annotations

import asyncio
import os
import signal
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx

from otgen.agent.runtime import EndpointHandle, EndpointRuntime
from otgen.core.identity import NodeIdentity
from otgen.core.logging import get_logger
from otgen.core.messages import CaptureStart, CaptureStatus, SelfTest, SelfTestResult
from otgen.core.models import EndpointDeploy, FlowDeploy, OperationStep, TrafficPattern

log = get_logger(__name__)


def _ping_in_endpoint(runtime: EndpointRuntime, handle: EndpointHandle, target: str, count: int) -> dict[str, Any]:
    """Join the endpoint namespace in a fresh thread and ping ``target``."""
    from otgen.plugins.icmp import IcmpClient

    result: dict[str, Any] = {}

    def worker() -> None:
        runtime.enter(handle)
        from otgen.core.generators import TagStore
        from otgen.core.plugin import EndpointContext

        ctx = EndpointContext(device_id="probe", name="probe", ip=handle.ip, tags=TagStore([]),
                              observe=lambda *_: None, log=lambda *_a, **_k: None, bind_ip=handle.bind_ip)
        flow = FlowDeploy(flow_id="probe", name="probe", source_device_id="probe", target_device_id="gw",
                          target_ip=target, protocol="icmp", pattern=TrafficPattern(timeout_ms=1000))
        client = IcmpClient(ctx, flow)

        async def go() -> None:
            oks, lats, errors = 0, [], []
            for _ in range(count):
                r = await client.execute(OperationStep(op="echo"))
                if r.ok:
                    oks += 1
                    lats.append(r.latency_ms)
                else:
                    errors.append(r.error.value if r.error else "other")
            result.update(ok=oks, sent=count, latency_ms=(sum(lats) / len(lats)) if lats else None, errors=errors)

        asyncio.run(go())

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(count * 2 + 5)
    return result


async def run_selftest(runtime: EndpointRuntime, msg: SelfTest) -> SelfTestResult:
    checks: list[dict[str, Any]] = []
    for seg in msg.segments:
        name = seg.get("name", seg.get("segment_id"))
        if runtime.kind != "netns":
            checks.append({"segment_id": seg.get("segment_id"), "status": "skipped",
                           "message": "Self-test needs the Linux node appliance (network namespaces)."})
            continue
        ep = EndpointDeploy(device_id=f"probe-{seg['segment_id']}", name=f"probe-{name}", ip=seg["probe_ip"],
                            prefix_len=seg.get("prefix_len", 24), gateway=seg.get("gateway"),
                            interface=seg["interface"], vlan_id=seg.get("vlan_id"), mode=seg.get("mode", "macvlan"))
        handle = None
        try:
            handle = await asyncio.to_thread(runtime.create, ep)
            if not seg.get("gateway"):
                checks.append({"segment_id": seg["segment_id"], "status": "warning",
                               "message": f"Interface ready on {seg['interface']}, but no gateway is configured."})
                continue
            res = await asyncio.to_thread(_ping_in_endpoint, runtime, handle, seg["gateway"], 3)
            if res.get("ok"):
                checks.append({"segment_id": seg["segment_id"], "status": "ok",
                               "message": f"Gateway {seg['gateway']} reachable "
                                          f"({res['ok']}/{res['sent']}, {res['latency_ms']:.1f} ms)."})
            else:
                vlan = f"VLAN {seg['vlan_id']}" if seg.get("vlan_id") else "untagged"
                checks.append({"segment_id": seg["segment_id"], "status": "error",
                               "message": f"No reply from gateway {seg['gateway']} on {seg['interface']} ({vlan}). "
                                          "Check the VLAN ID, the Proxmox bridge (VLAN aware, no tag on the test "
                                          "NIC) and that the firewall interface answers ping.",
                               "errors": res.get("errors")})
        except Exception as exc:
            checks.append({"segment_id": seg["segment_id"], "status": "error", "message": str(exc)})
        finally:
            if handle:
                await asyncio.to_thread(runtime.destroy, handle)
    return SelfTestResult(request_id=msg.request_id, checks=checks)


async def run_capture(runtime: EndpointRuntime, handle: EndpointHandle | None, msg: CaptureStart,
                      identity: NodeIdentity, send: Any, verify_tls: bool) -> None:
    from otgen.agent.runtime import has_tool

    if not has_tool("tcpdump"):
        await send(CaptureStatus(capture_id=msg.capture_id, state="failed", detail="tcpdump is not installed"))
        return
    path = Path(tempfile.gettempdir()) / f"otgen-{msg.capture_id}.pcap"
    iface = (handle.ifname if handle else None) or msg.interface or "any"
    prefix = runtime.exec_prefix(handle) if handle else []
    # `timeout` ends tcpdump on its own even if the agent dies mid-capture (an orphan would keep the endpoint's
    # namespace - and its MAC address - alive)
    limit = ["timeout", "--signal=INT", "--kill-after=5", str(msg.duration_s)] if has_tool("timeout") else []
    cmd = [*prefix, *limit, "tcpdump", "-i", iface, "-U", "-w", str(path)]
    if msg.bpf_filter:
        cmd += msg.bpf_filter.split()
    await send(CaptureStatus(capture_id=msg.capture_id, state="running"))
    try:
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.DEVNULL,
                                                    stderr=asyncio.subprocess.PIPE)
        try:
            await asyncio.wait_for(proc.wait(), msg.duration_s + 2)
        except TimeoutError:
            proc.send_signal(signal.SIGINT)
            await asyncio.wait_for(proc.wait(), 5)
        if not path.exists():
            err = (await proc.stderr.read()).decode() if proc.stderr else ""
            raise RuntimeError(f"tcpdump produced no file: {err[:200]}")
        await send(CaptureStatus(capture_id=msg.capture_id, state="uploading", size_bytes=path.stat().st_size))
        headers = {"X-Node-Id": identity.node_id, "X-Signature": identity.sign(msg.capture_id)}
        async with httpx.AsyncClient(verify=verify_tls, timeout=120) as client:
            with path.open("rb") as fh:
                resp = await client.post(msg.upload_url, headers=headers,
                                         files={"file": (path.name, fh, "application/vnd.tcpdump.pcap")})
            resp.raise_for_status()
        await send(CaptureStatus(capture_id=msg.capture_id, state="done", size_bytes=path.stat().st_size))
    except Exception as exc:
        log.warning("capture.failed", capture_id=msg.capture_id, error=str(exc))
        await send(CaptureStatus(capture_id=msg.capture_id, state="failed", detail=str(exc)[:300]))
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def uptime() -> float:
    return time.monotonic()
