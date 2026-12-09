"""PCAP import for the stateful replay engine.

Extracts TCP conversations from a capture and turns each into an ordered list of request/response exchanges.
The replay plugin then re-plays them over *real* TCP sockets, so the traffic passes stateful firewalls
(unlike raw packet replay with tcpreplay).
"""

from __future__ import annotations

import base64
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from otgen.controller.pcap import PORT_NAMES

MAX_EXCHANGES = 500
MAX_BYTES = 2_000_000


@dataclass
class _Conv:
    client: tuple[str, int]
    server: tuple[str, int]
    segments: list[tuple[str, bytes]] = field(default_factory=list)  # (direction "c"/"s", payload)
    seen: set[tuple[str, int]] = field(default_factory=set)  # (direction, seq) for retransmission filtering
    packets: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    syn_seen: bool = False


def _key(a: tuple[str, int], b: tuple[str, int]) -> tuple[tuple[str, int], tuple[str, int]]:
    return (a, b) if a <= b else (b, a)


def extract_conversations(path: Path, limit_packets: int = 500_000) -> list[dict[str, Any]]:
    from scapy.all import IP, TCP, PcapReader  # type: ignore[attr-defined]

    convs: dict[tuple[tuple[str, int], tuple[str, int]], _Conv] = {}
    count = 0
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            count += 1
            if count > limit_packets:
                break
            if IP not in pkt or TCP not in pkt:
                continue
            ip, tcp = pkt[IP], pkt[TCP]
            src, dst = (ip.src, int(tcp.sport)), (ip.dst, int(tcp.dport))
            key = _key(src, dst)
            conv = convs.get(key)
            flags = int(tcp.flags)
            if conv is None:
                # the SYN sender is the client; without a SYN guess the lower port is the server
                if flags & 0x02 and not flags & 0x10:
                    conv = _Conv(client=src, server=dst, syn_seen=True)
                elif src[1] < dst[1]:
                    conv = _Conv(client=dst, server=src)
                else:
                    conv = _Conv(client=src, server=dst)
                conv.first_ts = float(pkt.time)
                convs[key] = conv
            conv.packets += 1
            conv.last_ts = float(pkt.time)
            payload = bytes(tcp.payload)
            if not payload:
                continue
            direction = "c" if src == conv.client else "s"
            marker = (direction, int(tcp.seq))
            if marker in conv.seen:
                continue  # retransmission
            conv.seen.add(marker)
            if conv.segments and conv.segments[-1][0] == direction:
                conv.segments[-1] = (direction, conv.segments[-1][1] + payload)
            else:
                conv.segments.append((direction, payload))

    result = []
    for i, conv in enumerate(sorted(convs.values(), key=lambda c: c.first_ts)):
        exchanges = to_exchanges(conv.segments)
        if not exchanges:
            continue
        total = sum(len(base64.b64decode(e["c"])) + len(base64.b64decode(e["s"])) for e in exchanges)
        port = conv.server[1]
        result.append({
            "index": i, "client": f"{conv.client[0]}:{conv.client[1]}", "server": f"{conv.server[0]}:{port}",
            "port": port, "protocol": PORT_NAMES.get(port, f"TCP {port}"), "packets": conv.packets,
            "bytes": total, "exchanges": exchanges, "exchange_count": len(exchanges),
            "duration_s": round(conv.last_ts - conv.first_ts, 3), "complete": conv.syn_seen,
        })
    return result


def to_exchanges(segments: list[tuple[str, bytes]]) -> list[dict[str, str]]:
    """Pair client chunks with the following server chunk. Server-first data gets an empty client chunk."""
    exchanges: list[dict[str, str]] = []
    total = 0
    i = 0
    while i < len(segments) and len(exchanges) < MAX_EXCHANGES:
        direction, data = segments[i]
        if direction == "c":
            reply = segments[i + 1][1] if i + 1 < len(segments) and segments[i + 1][0] == "s" else b""
            i += 2 if reply else 1
            client_data = data
        else:
            client_data, reply = b"", data
            i += 1
        total += len(client_data) + len(reply)
        if total > MAX_BYTES:
            break
        exchanges.append({"c": base64.b64encode(client_data).decode(), "s": base64.b64encode(reply).decode()})
    return exchanges


def summarize_for_listing(convs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in c.items() if k != "exchanges"} for c in convs]


def group_by_port(convs: list[dict[str, Any]]) -> dict[int, int]:
    counts: dict[int, int] = defaultdict(int)
    for c in convs:
        counts[c["port"]] += 1
    return dict(counts)
