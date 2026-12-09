"""Plain-language explanations of verdicts, for reports that customers without networking background can read."""

from __future__ import annotations

from typing import Any

from otgen.integrations.fortigate_ips import is_vulnerability

# what an operation category means in everyday words ("HMI-1 could <phrase> on PLC-A1")
CATEGORY_PHRASE: dict[str, str] = {
    "read": "read process values",
    "write": "write values",
    "control": "send control commands",
    "engineering": "use engineering functions",
    "discovery": "identify the device",
    "diagnostic": "run diagnostics",
    "session": "open sessions",
    "subscribe": "subscribe to value changes",
    "cyclic_io": "exchange cyclic I/O data",
    "file_transfer": "transfer files",
    "malformed": "send malformed packets",
    "other": "communicate",
}

EXPECTED_PHRASE: dict[str, str] = {
    "allow": "Must be allowed",
    "modify": "Must be allowed (with address translation)",
    "block": "Must be blocked",
    "block_drop": "Must be blocked (silently)",
    "block_reject": "Must be blocked (actively rejected)",
    "any": "Observe only",
}

HEADLINE: dict[str, str] = {
    "allow": "Communication works",
    "allow_nat": "Communication works (address translated)",
    "block_drop": "Blocked by the firewall",
    "block_reject": "Rejected by the firewall",
    "block_protocol": "Partially blocked",
    "return_path_blocked": "Answers do not come back",
    "intermittent": "Unstable communication",
    "no_traffic": "No traffic generated",
    "mixed": "Mixed result",
}

BLOCKED = {"block_drop", "block_reject"}


def expected_kind(expected: str | None) -> str:
    """'allow', 'block' or 'observe' - the section a connection belongs to in the report."""
    if expected in ("allow", "modify"):
        return "allow"
    if expected in ("block", "block_drop", "block_reject"):
        return "block"
    return "observe"


def _join(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _label(op: dict[str, Any]) -> str:
    return str(op.get("label") or op.get("op"))


def operation_story(flow: dict[str, Any]) -> list[str]:
    """Which individual operations were stopped or got through, where that differs from the intent or matters.

    Only for connections that were meant to be partly blocked: there the customer needs to see command by command
    what the firewall stopped and what it let through.
    """
    ops = [o for o in flow.get("operations") or [] if o.get("expected")]
    if not any(expected_kind(o["expected"]) == "block" for o in ops):
        return []
    stopped = [_label(o) for o in ops if expected_kind(o["expected"]) == "block" and o.get("status") == "pass"]
    through = [_label(o) for o in ops if expected_kind(o["expected"]) == "block" and o.get("status") == "fail"]
    needed = [_label(o) for o in ops if expected_kind(o["expected"]) == "allow" and o.get("status") == "fail"]
    lines = []
    if stopped:
        lines.append(f"Stopped as intended: {'; '.join(stopped)}.")
    if through:
        lines.append(f"Got through although forbidden: {'; '.join(through)}.")
    if needed:
        lines.append(f"Blocked although needed: {'; '.join(needed)}.")
    return lines


def explain(flow: dict[str, Any], *, protocol_name: str, one_way: bool = False) -> str:
    """One or two sentences that describe what happened on a connection, using device names only."""
    m = flow.get("metrics", {})
    src, dst = flow.get("source", "the source"), flow.get("target", "the target")
    actual = flow.get("actual", "no_traffic")
    sent, ok = int(m.get("sent") or 0), int(m.get("ok") or 0)
    unit = "pings" if flow.get("protocol") == "icmp" else "messages" if one_way else "requests"
    lat = m.get("latency_avg_ms")
    lat_txt = f", on average within {lat:.1f} ms" if isinstance(lat, (int, float)) and not one_way else ""

    if actual in ("allow", "allow_nat"):
        if one_way:
            text = f"{dst} received {m.get('server_seen', 0)} of {sent} {protocol_name} {unit} from {src}."
        else:
            text = f"{dst} answered {ok} of {sent} {protocol_name} {unit} from {src}{lat_txt}."
        if actual == "allow_nat":
            text += f" The firewall replaced the sender address, so {dst} saw a different source (NAT)."
        return text
    if actual == "block_drop":
        return (f"None of the {sent} {protocol_name} {unit} from {src} reached {dst}. "
                f"The firewall discarded them without an answer.")
    if actual == "block_reject":
        return f"The firewall actively refused the {protocol_name} connection from {src} to {dst}."
    if actual == "block_protocol":
        cats = flow.get("categories", {})
        allowed = [CATEGORY_PHRASE.get(c, c) for c, v in cats.items() if v.get("actual") in ("allow", "allow_nat")]
        blocked = [CATEGORY_PHRASE.get(c, c) for c, v in cats.items()
                   if v.get("actual") in BLOCKED | {"return_path_blocked"}]
        return (f"{src} could {_join(allowed) or 'communicate'} on {dst} via {protocol_name}, "
                f"but attempts to {_join(blocked) or 'do more'} were stopped by the firewall's protocol inspection.")
    if actual == "return_path_blocked":
        return (f"{dst} received the {protocol_name} {unit} from {src}, but its answers never arrived back. "
                f"This points to a missing return rule or asymmetric routing.")
    if actual == "intermittent":
        rate = f"{ok / sent:.0%}" if sent else "some"
        return f"Only {rate} of the {protocol_name} {unit} from {src} to {dst} were answered."
    if actual == "no_traffic":
        return f"No {protocol_name} traffic was generated from {src} to {dst} during the measurement."
    story = operation_story(flow)
    if story:
        return f"{protocol_name} from {src} to {dst}: " + " ".join(story)
    return f"{protocol_name} from {src} to {dst} showed different results for different operations."


def recommendation(flow: dict[str, Any]) -> str:
    """What to check when a connection did not behave as intended."""
    kind = expected_kind(flow.get("expected"))
    actual = flow.get("actual")
    if kind == "block" and actual in ("allow", "allow_nat", "intermittent"):
        return ("This communication should not be possible. Check whether a broader rule above the intended "
                "deny rule permits it, and restrict that rule to the required zones and services.")
    if kind == "block" and actual == "block_protocol":
        return "Part of this communication is still possible. Extend the block to all operations of this protocol."
    if kind == "allow" and actual in BLOCKED:
        return ("This communication is required but blocked. Add or correct the allow rule for this zone pair "
                "and service, and check that the protocol inspection does not block legitimate operations.")
    ops = [o for o in flow.get("operations") or [] if o.get("expected")]
    through = [_label(o) for o in ops if expected_kind(o["expected"]) == "block" and o.get("status") == "fail"]
    needed = [_label(o) for o in ops if expected_kind(o["expected"]) == "allow" and o.get("status") == "fail"]
    if through and not needed:
        return (f"The firewall does not stop: {'; '.join(through)}. Block these operations for this zone pair, "
                "for example with an application control rule or an IPS signature set to block.")
    if kind == "allow" and actual == "block_protocol":
        return ("Some required operations are blocked by protocol inspection (application control or IPS). "
                "Review the signatures that match this traffic and add an exception where the operation is legitimate.")
    if actual == "return_path_blocked":
        return "Check the return route and that the firewall keeps the session state for both directions."
    if actual == "intermittent":
        return "Check for rate limits, session limits, an overloaded inspection engine or packet loss on the path."
    if actual == "no_traffic":
        return "The simulated device did not start. Repeat the test; if it persists, check the node's health page."
    return "Compare the firewall logs for this connection with the intended policy."


# ------------------------------------------------------------------------------------------- firewall evidence
_TRAFFIC_ALLOWED = {"accept", "close", "timeout", "server-rst", "client-rst", "start"}
_STOPPED = {"block", "blocked", "dropped", "drop", "reset", "deny", "reject", "clear_session"}


def _policy(item: dict[str, Any]) -> str:
    name, pid = item.get("policy_name"), item.get("policy_id")
    if name and pid is not None:
        return f"policy '{name}' (#{pid})"
    return f"policy #{pid}" if pid is not None else "a policy"


def _list(names: list[str], limit: int = 4) -> str:
    shown = names[:limit]
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(shown) + more


def firewall_story(items: list[dict[str, Any]], firewall: str = "The firewall") -> list[str]:
    """Plain-language lines about what the firewall logged for one connection (traffic, app control, IPS)."""
    lines: list[str] = []
    traffic = [i for i in items if i.get("log_type") == "traffic"]
    denied = [i for i in traffic if i.get("action") == "deny"]
    allowed = [i for i in traffic if i.get("action") in _TRAFFIC_ALLOWED]
    if denied:
        n = sum(i["count"] for i in denied)
        policies = sorted({_policy(i) for i in denied})
        lines.append(f"{firewall} denied {n} connection attempt{'s' if n != 1 else ''} by {' and '.join(policies)}.")
    if allowed:
        policies = sorted({_policy(i) for i in allowed})
        lines.append(f"{firewall} allowed the sessions by {' and '.join(policies)}.")
    apps = [i for i in items if i.get("log_type") == "app-ctrl"]
    app_blocked = sorted({i["app"] for i in apps if i.get("app") and i.get("action") in _STOPPED})
    app_seen = sorted({i["app"] for i in apps if i.get("app") and i.get("action") not in _STOPPED} - set(app_blocked))
    if app_seen:
        lines.append(f"Application control recognised {_list(app_seen)}.")
    if app_blocked:
        lines.append(f"Application control blocked {_list(app_blocked)}.")
    for i in (i for i in items if i.get("log_type") == "ips" and i.get("attack")):
        stopped = i.get("action") in _STOPPED
        sev = f" ({i['severity']})" if i.get("severity") else ""
        if is_vulnerability(i.get("severity")):
            if stopped:
                lines.append(f"IPS blocked an attack on a known vulnerability (virtual patch): {i['attack']}{sev}, "
                             f"{i['count']}x.")
            else:
                lines.append(f"IPS detected an attack on a known vulnerability but did NOT block it: "
                             f"{i['attack']}{sev}, {i['count']}x.")
        else:
            verb = "blocked" if stopped else "detected (not blocked)"
            lines.append(f"IPS {verb}: {i['attack']}{sev}, {i['count']}x.")
    return lines


def shared_evidence_line(names: list[str]) -> str:
    """Note for connections whose firewall log lines cannot be separated from other connections'."""
    joined = ", ".join(f"'{n}'" for n in names)
    return (f"These firewall records also cover {joined} (same devices and port); "
            "the firewall log cannot tell the connections apart.")
