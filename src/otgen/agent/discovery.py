"""Locating the controller (mDNS/DNS-SD) and passive network discovery on test interfaces."""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import time
from collections import defaultdict
from typing import Any

from otgen.core.logging import get_logger
from otgen.core.messages import InterfaceDiscovery, LldpNeighbor, VlanObservation

log = get_logger(__name__)

SERVICE_TYPE = "_otgen._tcp.local."


async def find_controller(timeout: float = 5.0) -> str | None:
    """Browse for ``_otgen._tcp`` and return the controller base URL (e.g. ``https://10.0.0.5:8443``)."""
    try:
        from zeroconf import ServiceStateChange
        from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf
    except ImportError:
        return None
    found: list[str] = []
    azc = AsyncZeroconf()

    def on_change(zeroconf: Any, service_type: str, name: str, state_change: Any) -> None:
        if state_change is ServiceStateChange.Added:
            found.append(name)

    browser = AsyncServiceBrowser(azc.zeroconf, [SERVICE_TYPE], handlers=[on_change])
    try:
        deadline = time.monotonic() + timeout
        while not found and time.monotonic() < deadline:
            await asyncio.sleep(0.2)
        for name in found:
            info = AsyncServiceInfo(SERVICE_TYPE, name)
            if await info.async_request(azc.zeroconf, 3000):
                addresses = [socket.inet_ntoa(a) for a in info.addresses if len(a) == 4]
                if not addresses:
                    continue
                props = {k.decode(): (v.decode() if v else "") for k, v in info.properties.items()}
                scheme = props.get("scheme", "https")
                return f"{scheme}://{addresses[0]}:{info.port}"
        return None
    finally:
        await browser.async_cancel()
        await azc.async_close()


def _discover_interface(interface: str, duration: float) -> InterfaceDiscovery:
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return InterfaceDiscovery(interface=interface, duration_s=0,
                                  error="Network discovery requires the Linux node appliance (root).")
    from scapy.all import ARP, DHCP, Dot1Q, Ether, sniff  # type: ignore[attr-defined]
    from scapy.contrib.lldp import (
        LLDPDUChassisID,
        LLDPDUPortDescription,
        LLDPDUPortID,
        LLDPDUSystemName,
    )

    vlans: dict[int | None, VlanObservation] = defaultdict(lambda: VlanObservation(vlan_id=None))
    lldp: dict[str, LldpNeighbor] = {}

    def handle(pkt: Any) -> None:
        vid = int(pkt[Dot1Q].vlan) if Dot1Q in pkt else None
        obs = vlans[vid]
        obs.vlan_id = vid
        obs.frames += 1
        if ARP in pkt:
            arp = pkt[ARP]
            if arp.psrc and arp.psrc != "0.0.0.0":
                obs.hosts[arp.psrc] = arp.hwsrc
            if arp.op == 1 and arp.pdst:
                obs.arp_targets[arp.pdst] = obs.arp_targets.get(arp.pdst, 0) + 1
        if DHCP in pkt:
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == "server_id":
                    obs.dhcp_server = str(opt[1])
        if Ether in pkt and pkt[Ether].type == 0x88CC:
            n = LldpNeighbor()
            if LLDPDUChassisID in pkt:
                n.chassis_id = _text(pkt[LLDPDUChassisID].id)
            if LLDPDUPortID in pkt:
                n.port_id = _text(pkt[LLDPDUPortID].id)
            if LLDPDUSystemName in pkt:
                n.system_name = _text(pkt[LLDPDUSystemName].system_name)
            if LLDPDUPortDescription in pkt:
                n.port_description = _text(pkt[LLDPDUPortDescription].description)
            lldp[f"{n.chassis_id}/{n.port_id}"] = n

    started = time.monotonic()
    try:
        os.system(f"ip link set {interface} up")  # noqa: S605 - interface name comes from the node itself
        sniff(iface=interface, timeout=duration, prn=handle, store=False, promisc=True)
    except Exception as exc:
        return InterfaceDiscovery(interface=interface, duration_s=time.monotonic() - started, error=str(exc))
    return InterfaceDiscovery(interface=interface, duration_s=time.monotonic() - started, lldp=list(lldp.values()),
                              vlans=sorted(vlans.values(), key=lambda v: -1 if v.vlan_id is None else v.vlan_id))


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode()
        except UnicodeDecodeError:
            return value.hex(":")
    return str(value)


async def discover_interfaces(interfaces: list[str], duration: float) -> list[InterfaceDiscovery]:
    tasks = [asyncio.to_thread(_discover_interface, i, duration) for i in interfaces]
    return list(await asyncio.gather(*tasks))
