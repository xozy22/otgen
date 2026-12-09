"""Network helpers: vendor OUIs, MAC generation, IP pool handling."""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterable

# A small, curated OUI table for vendors relevant to OT labs. Used for realistic MACs and for recognising
# gateways during network discovery.
VENDOR_OUIS: dict[str, list[str]] = {
    "Siemens": ["00:1B:1B", "00:0E:8C", "28:63:36", "AC:64:17"],
    "Rockwell Automation": ["00:00:BC", "00:1D:9C", "5C:88:16"],
    "Schneider Electric": ["00:80:F4", "00:00:54", "00:60:78"],
    "Phoenix Contact": ["00:A0:45"],
    "WAGO": ["00:30:DE"],
    "Beckhoff": ["00:01:05"],
    "Mitsubishi Electric": ["00:26:92"],
    "Omron": ["00:00:0A"],
    "ABB": ["00:02:6A"],
    "Moxa": ["00:90:E8"],
    "Hirschmann": ["00:80:63"],
    "Fortinet": ["00:09:0F", "04:D5:90", "08:5B:0E", "70:4C:A5", "90:6C:AC", "E8:1C:BA"],
    "Dell": ["00:14:22", "F8:BC:12"],
    "HP": ["00:1B:78", "3C:D9:2B"],
    "Proxmox/QEMU": ["BC:24:11", "52:54:00"],
    "otgen": ["02:07:6E"],  # locally administered fallback
}

_OUI_LOOKUP = {oui.upper(): vendor for vendor, ouis in VENDOR_OUIS.items() for oui in ouis}


def vendor_for_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    return _OUI_LOOKUP.get(mac.upper()[:8])


def generate_mac(vendor: str | None, seed: str) -> str:
    """Deterministic MAC for a device: vendor OUI + 3 bytes derived from ``seed``."""
    ouis = VENDOR_OUIS.get(vendor or "", VENDOR_OUIS["otgen"])
    oui = ouis[int(hashlib.sha256(seed.encode()).hexdigest(), 16) % len(ouis)]
    tail = hashlib.sha256(("mac:" + seed).encode()).digest()[:3]
    return oui.lower() + ":" + ":".join(f"{b:02x}" for b in tail)


def allocate_ip(cidr: str, used: Iterable[str], gateway: str | None = None, start: str | None = None,
                end: str | None = None) -> str | None:
    """Return the first free host address of ``cidr`` (optionally within [start, end])."""
    net = ipaddress.ip_network(cidr, strict=False)
    taken = {str(ip) for ip in used}
    if gateway:
        taken.add(gateway)
    lo = ipaddress.ip_address(start) if start else None
    hi = ipaddress.ip_address(end) if end else None
    for host in net.hosts():
        if lo and host < lo:
            continue
        if hi and host > hi:
            break
        if str(host) not in taken:
            return str(host)
    return None


def ip_in_cidrs(ip: str, cidrs: Iterable[str]) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in ipaddress.ip_network(c, strict=False) for c in cidrs)


def guess_subnet(ips: Iterable[str]) -> str | None:
    """Smallest common /24-or-larger network covering the observed addresses (heuristic, max /16)."""
    addrs = sorted({ipaddress.ip_address(i) for i in ips if not ipaddress.ip_address(i).is_link_local})
    if not addrs:
        return None
    for prefix in range(24, 15, -1):
        net = ipaddress.ip_network(f"{addrs[0]}/{prefix}", strict=False)
        if all(a in net for a in addrs):
            return str(net)
    return None
