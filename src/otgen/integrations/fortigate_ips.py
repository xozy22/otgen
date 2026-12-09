"""Virtual patching: which FortiGuard IPS signatures protect the simulated devices.

Industrial devices often run for years with known vulnerabilities because firmware updates need downtime, re-
certification or are simply not available. An IPS signature for the vulnerability blocks exploitation attempts in
the network instead - the device is "virtually patched".

otgen selects the vulnerability signatures (severity medium, high or critical) whose names refer to a vendor of the
simulated devices (e.g. "Siemens.SIMATIC...") or to an industrial protocol in use (e.g. "...S7comm...", "Modbus...")
and sets them to block. Signatures are resolved by name from the FortiGate's own IPS database at planning time.

Separately and optionally, a small set of behaviour signatures blocks suspicious but legitimate operations (restart
of the communication stack, listen-only mode, function code scans) everywhere - stricter than the otgen policy.
"""

from __future__ import annotations

import re
from typing import Any

VULNERABILITY_SEVERITIES = ("medium", "high", "critical")

# vendor as written in otgen device profiles (lower-case substring) -> name parts of FortiGuard signatures
VENDOR_TOKENS: dict[str, tuple[str, ...]] = {
    "siemens": ("Siemens",),
    "rockwell": ("Rockwell", "Allen-Bradley", "Allen.Bradley", "AllenBradley"),
    "abb": ("ABB",),
    "schneider": ("Schneider", "Modicon"),
    "hirschmann": ("Hirschmann", "Belden"),
    "moxa": ("Moxa",),
    "beckhoff": ("Beckhoff",),
    "wago": ("WAGO",),
    "phoenix": ("Phoenix",),
    "mitsubishi": ("Mitsubishi",),
    "omron": ("Omron",),
    "honeywell": ("Honeywell",),
    "emerson": ("Emerson",),
    "yokogawa": ("Yokogawa",),
    "ge": ("GE",),
    "tridium": ("Tridium", "Niagara"),
    "sel": ("SEL", "Schweitzer"),
    "hitachi": ("Hitachi",),
}

# otgen protocol -> name parts of FortiGuard signatures for that protocol
PROTOCOL_TOKENS: dict[str, tuple[str, ...]] = {
    "s7": ("S7comm", "S7"),
    "modbus": ("Modbus",),
    "dnp3": ("DNP3",),
    "iec104": ("IEC.104", "IEC104", "IEC.60870", "IEC-60870"),
    "opcua": ("OPC", "OPCUA"),
    "enip": ("CIP", "EtherNet.IP", "EtherNetIP", "ENIP"),
    "bacnet": ("BACnet",),
    "mqtt": ("MQTT",),
    "mms": ("MMS", "IEC.61850", "IEC61850", "IEC-61850"),
    "fins": ("FINS",),
    "melsec": ("MELSEC",),
    "knx": ("KNX", "KNXnet"),
    "fox": ("Niagara",),
    "hartip": ("HART",),
    "srtp": ("SRTP",),
    "pcworx": ("PCWorx", "ProConOS"),
}

# behaviour signatures for suspicious OT operations (not vulnerabilities): blocked only on request
ANOMALY_SIGNATURES = (
    "Modbus.TCP.Invalid.Packet.Length", "Modbus.TCP.Force.Listen.Only", "Modbus.TCP.Restart.Communications.Option",
    "Modbus.TCP.Function.Code.Scan", "Modbus.TCP.Points.List.Scan", "DNP3.Function.Code.Scan", "DNP3.Points.List.Scan",
)

# The same operations as application control signatures, per protocol. In the lab (FortiOS 8.0, 2015 IPS database)
# the IPS signatures for listen-only mode and invalid frames never fired, application control recognised both.
ANOMALY_APPS: dict[str, tuple[str, ...]] = {
    "modbus": ("Modbus_Diagnostics.Force.Listen.Only.Mode", "Modbus_Diagnostics.Restart.Communications.Option",
               "Modbus_Exception.Invalid.Packet.Length", "Modbus_Exception.Invalid.Protocol.Type",
               "Modbus_Function.Invalid.Code"),
    "iec104": ("IEC.60870.5.104_Exception.Invalid.Packet.Length", "IEC.60870.5.104_Exception.Invalid.Protocol.Type"),
}


def anomaly_apps(apps: list[dict[str, Any]], protocols: set[str] | list[str]) -> list[dict[str, Any]]:
    """Application control signatures of suspicious operations for the given protocols, by exact name."""
    wanted = {n for proto in protocols for n in ANOMALY_APPS.get(proto, ())}
    return [a for a in apps if a.get("name") in wanted]


def _token_rx(token: str) -> re.Pattern[str]:
    return re.compile(rf"(^|[.\-_ ]){re.escape(token)}($|[.\-_ 0-9])", re.IGNORECASE)


def vendor_tokens(vendors: list[str]) -> dict[str, tuple[str, ...]]:
    """Display name -> tokens for the vendors present in the scenarios (IT vendors are ignored)."""
    out: dict[str, tuple[str, ...]] = {}
    for vendor in vendors:
        for key, tokens in VENDOR_TOKENS.items():
            if re.search(r"\b" + re.escape(key) + r"\b", vendor.lower()):
                out[vendor] = tokens
    return out


def protocol_tokens(protocols: list[str]) -> dict[str, tuple[str, ...]]:
    return {p: PROTOCOL_TOKENS[p] for p in protocols if p in PROTOCOL_TOKENS}


def select_rules(rules: list[dict[str, Any]], vendors: list[str], protocols: list[str]
                 ) -> tuple[list[int], dict[str, int]]:
    """Vulnerability signatures for the given vendors and protocols: (rule ids, count per vendor/protocol)."""
    groups = {**vendor_tokens(vendors), **protocol_tokens(protocols)}
    compiled = {label: [_token_rx(t) for t in tokens] for label, tokens in groups.items()}
    ids: set[int] = set()
    coverage: dict[str, int] = {label: 0 for label in groups}
    for rule in rules:
        if str(rule.get("severity", "")).lower() not in VULNERABILITY_SEVERITIES:
            continue
        name = str(rule.get("name", ""))
        rid = rule.get("rule-id") or rule.get("id")
        if not rid:
            continue
        for label, rxs in compiled.items():
            if any(rx.search(name) for rx in rxs):
                coverage[label] += 1
                ids.add(int(rid))
    return sorted(ids), coverage


def anomaly_rules(rules: list[dict[str, Any]]) -> list[int]:
    wanted = set(ANOMALY_SIGNATURES)
    return sorted(int(r.get("rule-id") or r.get("id") or 0) for r in rules
                  if r.get("name") in wanted and (r.get("rule-id") or r.get("id")))


def is_vulnerability(severity: str | None) -> bool:
    """IPS events of these severities are attacks on known vulnerabilities; lower ones are suspicious operations."""
    return str(severity or "").lower() in VULNERABILITY_SEVERITIES
