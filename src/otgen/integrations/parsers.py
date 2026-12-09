"""Log parsers: FortiOS key=value (FortiGate, FortiAnalyzer forwarding) and CEF (FortiNDR and others)."""

from __future__ import annotations

import re
import shlex
from datetime import UTC, datetime
from typing import Any

_SYSLOG_PREFIX = re.compile(r"^<\d{1,3}>(?:1 )?(?:[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \S+ )?")
_KV = re.compile(r'(\w[\w-]*)=("(?:[^"\\]|\\.)*"|\S+)')


def strip_syslog_header(line: str) -> str:
    return _SYSLOG_PREFIX.sub("", line.strip(), count=1)


def parse_fortios(line: str) -> dict[str, str] | None:
    body = strip_syslog_header(line)
    if "logid=" not in body or ("devid=" not in body and "type=" not in body):
        return None
    result: dict[str, str] = {}
    for key, value in _KV.findall(body):
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1].replace('\\"', '"')
        result[key] = value
    return result


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def fortios_to_event(kv: dict[str, str], source: str = "fortigate") -> dict[str, Any]:
    log_type = kv.get("type", "")
    sub = kv.get("subtype", "")
    if log_type == "utm" and sub in ("app-ctrl", "ips", "webfilter", "virus", "anomaly"):
        normalized_type = sub
    elif log_type == "event" and sub == "vpn":
        normalized_type = "vpn"
    elif log_type == "traffic":
        normalized_type = "traffic"
    else:
        normalized_type = f"{log_type}:{sub}" if sub else log_type
    ts = datetime.now(UTC)
    if kv.get("eventtime"):
        raw = _int(kv["eventtime"]) or 0
        # FortiOS eventtime is in nanoseconds (or microseconds on some versions)
        for div in (1_000_000_000, 1_000_000, 1_000, 1):
            if raw / div < 4_102_444_800:
                ts = datetime.fromtimestamp(raw / div, UTC)
                break
    elif kv.get("date") and kv.get("time"):
        try:
            ts = datetime.fromisoformat(f"{kv['date']}T{kv['time']}").replace(tzinfo=UTC)
        except ValueError:
            pass
    return {
        "ts": ts, "source": source, "log_type": normalized_type, "src_ip": kv.get("srcip"),
        "src_port": _int(kv.get("srcport")), "dst_ip": kv.get("dstip"), "dst_port": _int(kv.get("dstport")),
        "proto": _int(kv.get("proto")), "action": kv.get("action") or kv.get("utmaction"),
        "policy_id": _int(kv.get("policyid")), "policy_name": kv.get("policyname"),
        "app": kv.get("app") or kv.get("appcat"), "attack": kv.get("attack"), "attack_id": _int(kv.get("attackid")),
        "severity": kv.get("severity") or kv.get("level"), "raw": kv,
    }


def parse_cef(line: str) -> dict[str, Any] | None:
    body = strip_syslog_header(line)
    idx = body.find("CEF:")
    if idx < 0:
        return None
    parts = body[idx:].split("|", 7)
    if len(parts) < 8:
        return None
    _ver, vendor, product, _pver, sig, name, severity, ext = parts
    fields: dict[str, str] = {}
    try:
        for token in shlex.split(ext.replace("\\=", "\x00")):
            if "=" in token:
                k, v = token.split("=", 1)
                fields[k] = v.replace("\x00", "=")
    except ValueError:
        for k, v in re.findall(r"(\w+)=(\S+)", ext):
            fields[k] = v
    return {
        "ts": datetime.now(UTC), "source": product.lower().replace(" ", "") or vendor.lower(),
        "log_type": "detection", "src_ip": fields.get("src"), "src_port": _int(fields.get("spt")),
        "dst_ip": fields.get("dst"), "dst_port": _int(fields.get("dpt")), "proto": None,
        "action": fields.get("act") or "detected", "policy_id": None, "policy_name": None,
        "app": fields.get("app"), "attack": name or sig, "attack_id": None, "severity": severity, "raw": {"vendor": vendor,
                                                                                       "product": product, **fields},
    }


def parse_any(line: str, source_hint: str | None = None) -> dict[str, Any] | None:
    if "CEF:" in line:
        return parse_cef(line)
    kv = parse_fortios(line)
    if kv is not None:
        # Logs forwarded by FortiAnalyzer keep the FortiGate format, so they count as FortiGate evidence.
        return fortios_to_event(kv, "fortigate" if source_hint in (None, "fortianalyzer") else source_hint)
    return None
