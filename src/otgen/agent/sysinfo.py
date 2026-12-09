"""Local system inspection: interfaces and capabilities."""

from __future__ import annotations

import ipaddress
import os
import platform
import shutil
import socket
import sys

import psutil

from otgen.core import registry
from otgen.core.messages import Capabilities, InterfaceInfo


def runtime_kind() -> str:
    forced = os.environ.get("OTGEN_RUNTIME")
    if forced in ("netns", "local"):
        return forced
    if sys.platform.startswith("linux") and os.geteuid() == 0 and os.path.isdir("/proc/self/ns"):
        return "netns"
    return "local"


def interfaces(mgmt_ip: str | None = None) -> list[InterfaceInfo]:
    result: list[InterfaceInfo] = []
    stats = psutil.net_if_stats()
    for name, addrs in psutil.net_if_addrs().items():
        if name == "lo" or name.startswith(("veth", "docker", "br-", "og", "Loopback")):
            continue
        mac = None
        ipv4: list[str] = []
        for a in addrs:
            if a.family == psutil.AF_LINK:
                mac = a.address.replace("-", ":").lower()
            elif a.family == socket.AF_INET and a.netmask:
                prefix = ipaddress.ip_network(f"0.0.0.0/{a.netmask}").prefixlen
                ipv4.append(f"{a.address}/{prefix}")
        st = stats.get(name)
        result.append(
            InterfaceInfo(
                name=name,
                mac=mac,
                ipv4=ipv4,
                is_up=bool(st and st.isup),
                speed_mbps=(st.speed or None) if st else None,
                mtu=st.mtu if st else None,
                is_management=bool(mgmt_ip and any(i.split("/")[0] == mgmt_ip for i in ipv4)),
            )
        )
    return sorted(result, key=lambda i: (not i.is_management, i.name))


def capabilities() -> Capabilities:
    kind = runtime_kind()
    linux = sys.platform.startswith("linux")
    root = linux and os.geteuid() == 0
    return Capabilities(
        os=f"{platform.system()} {platform.release()}",
        arch=platform.machine(),
        runtime="netns" if kind == "netns" else "local",
        raw_sockets=bool(root),
        macvlan=kind == "netns",
        ipvlan=kind == "netns",
        tcpdump=shutil.which("tcpdump") is not None,
        cpu_count=os.cpu_count() or 1,
        memory_mb=int(psutil.virtual_memory().total / 1024 / 1024),
        protocols=sorted(registry.plugins().keys()),
    )


def primary_ip(target: str | None = None) -> str | None:
    """IP address of the interface that routes towards ``target`` (the controller)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target or "10.255.255.255", 9))
            return str(s.getsockname()[0])
    except OSError:
        return None
