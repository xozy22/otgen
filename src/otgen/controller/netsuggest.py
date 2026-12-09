"""Turns passive network discovery results of nodes into segment suggestions."""

from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Any

from otgen.core.net import guess_subnet, vendor_for_mac


def suggest_segments(nodes: list[dict[str, Any]], segments: list[dict[str, Any]],
                     attachments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[int | None, str], dict[str, Any]] = {}
    for node in nodes:
        for result in (node.get("discovery") or {}).get("results", []):
            iface = result.get("interface")
            for vlan in result.get("vlans", []):
                hosts: dict[str, str] = vlan.get("hosts", {})
                targets: dict[str, int] = vlan.get("arp_targets", {})
                ips = list(hosts) + list(targets)
                cidr = guess_subnet(ips) if ips else None
                if not cidr:
                    continue
                net = ipaddress.ip_network(cidr)
                gateway, reason = _guess_gateway(hosts, targets, net, vlan.get("dhcp_server"))
                key = (vlan.get("vlan_id"), cidr)
                entry = merged.setdefault(key, {
                    "vlan_id": vlan.get("vlan_id"), "cidr": cidr, "gateway": gateway, "gateway_reason": reason,
                    "gateway_vendor": vendor_for_mac(hosts.get(gateway or "")), "hosts_seen": 0,
                    "attach": [], "name": _name(vlan.get("vlan_id"), cidr),
                })
                entry["hosts_seen"] = max(entry["hosts_seen"], len(hosts))
                entry["attach"].append({"node_id": node["id"], "node_name": node["name"], "interface": iface})
    existing = []
    for seg in segments:
        existing.append((seg.get("vlan_id"), seg["cidr"], seg["id"]))
    attached = {(a["segment_id"], a["node_id"]) for a in attachments}
    out = []
    for entry in merged.values():
        match = next((sid for vlan, cidr, sid in existing if vlan == entry["vlan_id"] and cidr == entry["cidr"]), None)
        entry["existing_segment_id"] = match
        if match:
            entry["attach"] = [a for a in entry["attach"] if (match, a["node_id"]) not in attached]
            if not entry["attach"]:
                continue
        out.append(entry)
    return sorted(out, key=lambda e: (e["vlan_id"] is None, e["vlan_id"] or 0, e["cidr"]))


def _guess_gateway(hosts: dict[str, str], targets: dict[str, int], net: ipaddress.IPv4Network | Any,
                   dhcp_server: str | None) -> tuple[str | None, str]:
    for ip, mac in hosts.items():
        if vendor_for_mac(mac) == "Fortinet":
            return ip, "Fortinet device seen in this network"
    if dhcp_server and ipaddress.ip_address(dhcp_server) in net:
        return dhcp_server, "DHCP server"
    if targets:
        ip, _ = Counter(targets).most_common(1)[0]
        return ip, "Most frequently resolved address"
    first = str(next(net.hosts()))
    if first in hosts:
        return first, "First address of the subnet"
    return None, "Unknown"


def _name(vlan: int | None, cidr: str) -> str:
    return f"VLAN {vlan}" if vlan is not None else f"Net {cidr}"
