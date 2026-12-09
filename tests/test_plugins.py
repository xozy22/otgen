"""Loopback tests: every protocol plugin's client against its own server."""

from __future__ import annotations

import itertools
from collections import Counter
from typing import Any

import pytest

from otgen.controller.library import PLC_TAGS
from otgen.core import registry
from otgen.core.generators import TagStore
from otgen.core.models import FlowDeploy, OperationStep, TagSpec, TrafficPattern
from otgen.core.plugin import EndpointContext

_ip = itertools.count(2)

CASES: dict[str, dict[str, Any]] = {
    "modbus": {"params": {"port": 15502}, "skip_ops": set()},
    "s7": {"params": {"port": 15102}, "skip_ops": set()},
    "opcua": {"params": {"port": 14840}, "skip_ops": set()},
    "http": {"params": {"port": 18080}, "skip_ops": set()},
    "enip": {"params": {"port": 14818, "io_port": 12222}, "skip_ops": set()},
    "dnp3": {"params": {"port": 12000}, "skip_ops": set()},
    "iec104": {"params": {"port": 12404}, "skip_ops": set()},
    "bacnet": {"params": {"port": 14780}, "skip_ops": set()},
    "mqtt": {"params": {"port": 11883}, "skip_ops": set()},
    "snmp": {"params": {"port": 11161}, "skip_ops": set()},
    "throughput": {"params": {"port": 15201}, "skip_ops": set()},
    "masquerade": {"params": {"ports": "15503 15103", "port": 15503}, "skip_ops": set()},
    "mms": {"params": {"port": 15104}, "skip_ops": set()},
    "fins": {"params": {"port": 19600}, "skip_ops": set()},
    "melsec": {"params": {"port": 15007}, "skip_ops": set()},
    "knx": {"params": {"port": 13671}, "skip_ops": set()},
    "fox": {"params": {"port": 11911}, "skip_ops": set()},
    "hartip": {"params": {"port": 15094}, "skip_ops": set()},
    "srtp": {"params": {"port": 18246}, "skip_ops": set()},
    "pcworx": {"params": {"port": 11962}, "skip_ops": set()},
}


def _ctx(name: str, ip: str, observed: Counter[str] | None = None) -> EndpointContext:
    tags = TagStore([TagSpec.model_validate(t) for t in PLC_TAGS], seed=1)
    tags.tick()

    def observe(op: str, src: str) -> None:
        if observed is not None:
            observed[f"{src}|{op}"] += 1

    return EndpointContext(device_id=name, name=name, ip=ip, tags=tags, observe=observe,
                           log=lambda *a, **k: None, bind_ip=ip)


@pytest.mark.parametrize("protocol", list(CASES))
async def test_loopback(protocol: str) -> None:
    plugin = registry.plugins().get(protocol)
    if plugin is None:
        pytest.skip(f"plugin {protocol} not available")
    case = CASES[protocol]
    n = next(_ip)
    server_ip, client_ip = f"127.0.{n}.10", f"127.0.{n}.20"
    observed: Counter[str] = Counter()
    server = plugin.create_server(_ctx("srv", server_ip, observed), case["params"])
    await server.start()
    try:
        ops = [o for o in plugin.operations if o.name not in case["skip_ops"] and o.category.value != "malformed"]
        flow = FlowDeploy(flow_id="f", name="f", source_device_id="cli", target_device_id="srv", target_ip=server_ip,
                          target_port=case["params"].get("port"), protocol=protocol,
                          pattern=TrafficPattern(timeout_ms=3000), target_params=case["params"],
                          target_tags=[TagSpec.model_validate(t) for t in PLC_TAGS], seed=3)
        client = plugin.create_client(_ctx("cli", client_ip), flow)
        failures = {}
        for op in ops:
            result = await client.execute(OperationStep(op=op.name))
            if not result.ok:
                failures[op.name] = result.detail or result.error
        await client.close()
        assert not failures, failures
        sources = {k.split("|")[0] for k in observed}
        if plugin.transport not in ("icmp",):
            assert observed, "server observed nothing"
            assert sources == {client_ip}, sources
            # the verdicts pair client and server per operation: every client operation must be recognisable on
            # the server side under its own name or via `observed_as`
            seen_cats = set()
            for k in observed:
                spec_op = plugin.operation(plugin.observed_as.get(k.split("|")[1], k.split("|")[1]))
                if spec_op:
                    seen_cats.add(spec_op.category)
            unpaired = [o.name for o in ops if o.category not in seen_cats]
            assert not unpaired, f"server observations cannot be matched to the category of {unpaired}"
    finally:
        await server.stop()


async def test_masquerading_counts_only_complete_exchanges() -> None:
    """With flow inspection the first packets pass before the firewall identifies HTTPS - the tunnel endpoint must
    not count a session that was cut off after the TLS ClientHello as "got through"."""
    import asyncio
    import ssl

    plugin = registry.plugins()["masquerade"]
    n = next(_ip)
    server_ip, client_ip = f"127.0.{n}.10", f"127.0.{n}.20"
    observed: Counter[str] = Counter()
    server = plugin.create_server(_ctx("srv", server_ip, observed), {"ports": "15504"})
    await server.start()
    try:
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ssl.create_default_context()
        tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
        obj = tls.wrap_bio(incoming, outgoing, server_hostname="x.test")
        with pytest.raises(ssl.SSLWantReadError):
            obj.do_handshake()
        reader, writer = await asyncio.open_connection(server_ip, 15504, local_addr=(client_ip, 0))
        writer.write(outgoing.read())  # ClientHello only, then the "firewall" cuts the session
        await writer.drain()
        await reader.read(1)
        writer.close()
        reader, writer = await asyncio.open_connection(server_ip, 15504, local_addr=(client_ip, 0))
        writer.write(bytes([0x99]) * 1024)  # all tunnel data, but the last echo is lost on the way back
        await writer.drain()
        await reader.readexactly(1024)
        writer.close()
        await asyncio.sleep(0.2)
        assert not observed
    finally:
        await server.stop()
