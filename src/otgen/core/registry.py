"""Discovery of protocol plugins through the ``otgen.protocols`` entry point group."""

from __future__ import annotations

import importlib
from functools import lru_cache
from importlib.metadata import entry_points

from otgen.core.logging import get_logger
from otgen.core.plugin import ProtocolPlugin

log = get_logger(__name__)

# Built-in plugins are always available, even when the package is not installed (e.g. running from source).
BUILTIN = {
    "icmp": "otgen.plugins.icmp:IcmpPlugin",
    "modbus": "otgen.plugins.modbus:ModbusPlugin",
    "s7": "otgen.plugins.s7:S7Plugin",
    "opcua": "otgen.plugins.opcua:OpcUaPlugin",
    "enip": "otgen.plugins.enip:EnipPlugin",
    "dnp3": "otgen.plugins.dnp3:Dnp3Plugin",
    "iec104": "otgen.plugins.iec104:Iec104Plugin",
    "bacnet": "otgen.plugins.bacnet:BacnetPlugin",
    "mqtt": "otgen.plugins.mqtt:MqttPlugin",
    "http": "otgen.plugins.http:HttpPlugin",
    "snmp": "otgen.plugins.snmp:SnmpPlugin",
    "throughput": "otgen.plugins.throughput:ThroughputPlugin",
    "replay": "otgen.plugins.replay:ReplayPlugin",
    "profinet_dcp": "otgen.plugins.profinet_dcp:ProfinetDcpPlugin",
    "goose": "otgen.plugins.goose:GoosePlugin",
    "masquerade": "otgen.plugins.masquerade:MasqueradePlugin",
    "mms": "otgen.plugins.mms:MmsPlugin",
    "fins": "otgen.plugins.fins:FinsPlugin",
    "melsec": "otgen.plugins.melsec:MelsecPlugin",
    "knx": "otgen.plugins.knx:KnxPlugin",
    "fox": "otgen.plugins.fox:FoxPlugin",
    "hartip": "otgen.plugins.hartip:HartIpPlugin",
    "srtp": "otgen.plugins.srtp:SrtpPlugin",
    "pcworx": "otgen.plugins.pcworx:PcworxPlugin",
}


def _load(path: str) -> type[ProtocolPlugin] | None:
    module_name, _, attr = path.partition(":")
    try:
        module = importlib.import_module(module_name)
        cls: type[ProtocolPlugin] = getattr(module, attr)
        return cls
    except Exception as exc:  # a broken plugin must never take down the agent or controller
        log.warning("plugin.load_failed", plugin=path, error=str(exc))
        return None


@lru_cache(maxsize=1)
def plugins() -> dict[str, ProtocolPlugin]:
    found: dict[str, str] = dict(BUILTIN)
    for ep in entry_points(group="otgen.protocols"):
        found.setdefault(ep.name, ep.value)
    result: dict[str, ProtocolPlugin] = {}
    for name, path in found.items():
        cls = _load(path)
        if cls is not None:
            result[name] = cls()
    return result


def get(name: str) -> ProtocolPlugin:
    plugin = plugins().get(name)
    if plugin is None:
        raise KeyError(f"Unknown protocol plugin '{name}'")
    return plugin
