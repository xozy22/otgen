"""PCAP extraction and stateful replay."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from otgen.controller.replay import extract_conversations
from otgen.core.generators import TagStore
from otgen.core.models import FlowDeploy, OperationStep, TrafficPattern
from otgen.core.plugin import EndpointContext
from otgen.plugins.replay import ReplayPlugin


def _write_pcap(path: Path) -> None:
    from scapy.all import IP, TCP, Raw, wrpcap  # type: ignore[attr-defined]

    c, s = ("10.1.1.10", 40000), ("10.1.1.20", 102)
    pkts = [
        IP(src=c[0], dst=s[0]) / TCP(sport=c[1], dport=s[1], flags="S", seq=100),
        IP(src=s[0], dst=c[0]) / TCP(sport=s[1], dport=c[1], flags="SA", seq=500, ack=101),
        IP(src=c[0], dst=s[0]) / TCP(sport=c[1], dport=s[1], flags="A", seq=101, ack=501),
        IP(src=c[0], dst=s[0]) / TCP(sport=c[1], dport=s[1], flags="PA", seq=101) / Raw(b"REQUEST-ONE"),
        IP(src=c[0], dst=s[0]) / TCP(sport=c[1], dport=s[1], flags="PA", seq=101) / Raw(b"REQUEST-ONE"),  # retransmit
        IP(src=s[0], dst=c[0]) / TCP(sport=s[1], dport=c[1], flags="PA", seq=501) / Raw(b"RESPONSE-"),
        IP(src=s[0], dst=c[0]) / TCP(sport=s[1], dport=c[1], flags="PA", seq=510) / Raw(b"ONE"),
        IP(src=c[0], dst=s[0]) / TCP(sport=c[1], dport=s[1], flags="PA", seq=112) / Raw(b"REQ2"),
        IP(src=s[0], dst=c[0]) / TCP(sport=s[1], dport=c[1], flags="PA", seq=513) / Raw(b"RESP2"),
    ]
    for i, p in enumerate(pkts):
        p.time = 1_700_000_000 + i * 0.01
    wrpcap(str(path), pkts)


def test_extract(tmp_path: Path) -> None:
    pcap = tmp_path / "s7plus.pcap"
    _write_pcap(pcap)
    convs = extract_conversations(pcap)
    assert len(convs) == 1
    conv = convs[0]
    assert conv["server"] == "10.1.1.20:102" and conv["client"] == "10.1.1.10:40000"
    assert conv["complete"] is True
    assert conv["exchange_count"] == 2  # retransmission removed, split server segments merged


async def test_replay_loopback(tmp_path: Path) -> None:
    pcap = tmp_path / "s7plus.pcap"
    _write_pcap(pcap)
    exchanges = extract_conversations(pcap)[0]["exchanges"]
    observed: Counter[str] = Counter()

    def ctx(name: str, ip: str, obs: bool) -> EndpointContext:
        return EndpointContext(device_id=name, name=name, ip=ip, tags=TagStore([]), log=lambda *a, **k: None,
                               observe=(lambda op, src: observed.update([f"{src}|{op}"])) if obs else (lambda *a: None),
                               bind_ip=ip)

    plugin = ReplayPlugin()
    params = {"port": 15102, "exchanges": exchanges}
    server = plugin.create_server(ctx("srv", "127.0.90.10", True), params)
    await server.start()
    try:
        flow = FlowDeploy(flow_id="f", name="f", source_device_id="c", target_device_id="s", target_ip="127.0.90.10",
                          target_port=15102, protocol="replay", pattern=TrafficPattern(timeout_ms=2000),
                          target_params=params)
        client = plugin.create_client(ctx("cli", "127.0.90.20", False), flow)
        for _ in range(3):
            result = await client.execute(OperationStep(op="replay"))
            assert result.ok, result
            assert result.value == 2
    finally:
        await server.stop()
    assert observed["127.0.90.20|replay_session"] == 3
    assert observed["127.0.90.20|replay_step"] == 6
