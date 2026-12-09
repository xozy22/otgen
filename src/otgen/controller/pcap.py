"""In-browser summary of packet captures (conversations and protocol mix)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

PORT_NAMES = {502: "Modbus", 102: "S7comm/ISO-TSAP", 4840: "OPC UA", 44818: "EtherNet/IP", 2222: "EtherNet/IP I/O",
              20000: "DNP3", 2404: "IEC 104", 47808: "BACnet", 1883: "MQTT", 8883: "MQTT/TLS", 161: "SNMP",
              80: "HTTP", 443: "HTTPS", 34964: "PROFINET CM", 5201: "Throughput"}


def summarize(path: Path, limit: int = 200_000) -> dict[str, Any]:
    from scapy.all import IP, TCP, UDP, Ether, PcapReader  # type: ignore[attr-defined]

    protocols: Counter[str] = Counter()
    convs: Counter[tuple[str, str, str]] = Counter()
    first = last = None
    count = 0
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            count += 1
            if count > limit:
                break
            t = float(pkt.time)
            first = t if first is None else first
            last = t
            if IP in pkt:
                ip = pkt[IP]
                proto = "IP"
                port = None
                if TCP in pkt:
                    port = min(pkt[TCP].sport, pkt[TCP].dport)
                    proto = PORT_NAMES.get(pkt[TCP].dport) or PORT_NAMES.get(pkt[TCP].sport) or "TCP"
                elif UDP in pkt:
                    port = min(pkt[UDP].sport, pkt[UDP].dport)
                    proto = PORT_NAMES.get(pkt[UDP].dport) or PORT_NAMES.get(pkt[UDP].sport) or "UDP"
                elif ip.proto == 1:
                    proto = "ICMP"
                protocols[proto] += 1
                a, b = sorted([ip.src, ip.dst])
                convs[(a, b, f"{proto}" + (f":{port}" if port else ""))] += 1
            elif Ether in pkt:
                et = pkt[Ether].type
                protocols[{0x0806: "ARP", 0x8892: "PROFINET", 0x88CC: "LLDP", 0x88B8: "GOOSE"}.get(et, hex(et))] += 1
    return {
        "packets": count, "duration_s": round((last or 0) - (first or 0), 3),
        "protocols": protocols.most_common(20),
        "conversations": [{"a": a, "b": b, "protocol": p, "packets": n} for (a, b, p), n in convs.most_common(25)],
    }
