"""FortiGate configuration push: desired state from the otgen model, preview, apply, takeover of a hand-built lab."""

from __future__ import annotations

import copy
from typing import Any
from urllib.parse import unquote

import httpx
import pytest

from otgen.integrations.fortigate import FortiGateApiError, FortiGateClient
from otgen.integrations.fortigate_apps import classify
from otgen.integrations.fortigate_config import (
    PATHS,
    FortiConfigError,
    ModelIn,
    Options,
    SegmentIn,
    ZoneIn,
    apply,
    build_desired,
    plan,
    read_current,
)

APPS = [{"id": i, "name": n} for i, n in enumerate([
    "S7_PLC.Stop", "S7_PLC.Control", "S7_Read.Variable", "S7_Setup.Communication", "S7_Download.Block",
    "DNP3_Direct.Operate", "DNP3_Read", "DNP3_Response", "IEC.60870.5.104_Information.Transfer.C.SC.NA.1",
    "IEC.60870.5.104_Information.Transfer.C.IC.NA.1", "Modbus_Read.Holding.Registers", "HTTP.BROWSER",
    "Modbus_Diagnostics.Force.Listen.Only.Mode", "Modbus_Exception.Invalid.Packet.Length", "Modbus", "Ping",
    "DNP.DNP3", "SSL", "SSH", "HTTPS.BROWSER"], start=1000)]
IPS_RULES = [
    {"name": "Siemens.S7-300.S7-400.S7comm.PLCs.DoS", "rule-id": 49359, "severity": "medium"},
    {"name": "Siemens.SIMATIC.WinCC.Buffer.Overflow", "rule-id": 40001, "severity": "high"},
    {"name": "Siemens.SIMATIC.Information.Disclosure", "rule-id": 40002, "severity": "low"},
    {"name": "Schneider.Modicon.Remote.Code.Execution", "rule-id": 40003, "severity": "critical"},
    {"name": "DNP3.Stack.Buffer.Overflow", "rule-id": 40004, "severity": "high"},
    {"name": "Apache.HTTP.Server.Path.Traversal", "rule-id": 40005, "severity": "high"},
    {"name": "Modbus.TCP.Restart.Communications.Option", "rule-id": 11522, "severity": "info"},
    {"name": "Modbus.TCP.Force.Listen.Only", "rule-id": 11521, "severity": "info"},
]


class FakeFortiGate:
    """Just enough FortiOS REST behaviour: unique VLAN per parent, references block deletes, policy order."""

    def __init__(self, interfaces: list[dict[str, Any]] | None = None, policies: list[dict[str, Any]] | None = None,
                 applists: list[dict[str, Any]] | None = None, syslog: dict[str, dict[str, Any]] | None = None) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {k: [] for k in PATHS}
        self.tables["interface"] = [{"name": "port1", "type": "physical"}, {"name": "port3", "type": "physical"},
                                    *(interfaces or [])]
        self.tables["policy"] = copy.deepcopy(policies or [])
        self.tables["applist"] = copy.deepcopy(applists or [])
        self.syslog = {f"log.syslogd{s}": {"status": "disable", "server": ""} for s in ("", "2", "3", "4")}
        self.syslog.update(syslog or {})
        self.fail_on: str | None = None
        self.ips_rules: list[dict[str, Any]] | None = copy.deepcopy(IPS_RULES)
        self.calls: list[str] = []

    def _table(self, path: str) -> tuple[str, str | None]:
        for kind, base in PATHS.items():
            if path == base:
                return kind, None
            if path.startswith(base + "/"):
                return kind, unquote(path[len(base) + 1:])
        raise AssertionError(path)

    def _key(self, kind: str, obj: dict[str, Any]) -> str:
        return str(obj["policyid"] if kind == "policy" else obj["name"])

    async def get(self, path: str, **_: Any) -> Any:
        if path == "/api/v2/cmdb/application/name":
            return copy.deepcopy(APPS)
        if path == "/api/v2/cmdb/ips/rule":
            if self.ips_rules is None:
                raise FortiGateApiError("GET ips/rule: The firewall answered 404")
            return copy.deepcopy(self.ips_rules)
        if path.endswith("/setting"):
            return copy.deepcopy(self.syslog[path.split("/")[4]])
        kind, _key = self._table(path)
        return copy.deepcopy(self.tables[kind])

    async def post(self, path: str, body: dict[str, Any], **_: Any) -> Any:
        kind, _key = self._table(path)
        self.calls.append(f"create {kind} {body.get('name')}")
        if self.fail_on == body.get("name"):
            raise FortiGateApiError("POST: The firewall answered 500 (error -1)")
        if kind == "service" and body.get("protocol") == "TCP/UDP/SCTP":
            # FortiOS 7.6+ calls it TCP/UDP/UDP-Lite/SCTP; the default is fine on every release
            raise FortiGateApiError("POST firewall.service/custom: The firewall answered 500 (error -651)")
        if any(o.get("name") == body.get("name") for o in self.tables[kind]):
            raise FortiGateApiError("POST: An object with this name already exists.")
        obj = copy.deepcopy(body)
        if kind == "interface":
            clash = [i for i in self.tables["interface"] if i.get("type") == "vlan"
                     and i.get("interface") == obj["interface"] and i.get("vlanid") == obj["vlanid"]]
            assert not clash, "FortiOS allows one interface per VLAN ID and parent"
        if kind == "ips":  # FortiOS 8.0 answers every entry with its filter fields
            for e in obj.get("entries", []):
                e.update({"application": "all", "protocol": "all", "os": "all", "location": "all"})
                e.setdefault("severity", "all")
        if kind == "policy":
            obj["policyid"] = max([int(p["policyid"]) for p in self.tables["policy"]] + [0]) + 1
        self.tables[kind].append(obj)
        return {"status": "success"}

    async def put(self, path: str, body: dict[str, Any], **params: Any) -> Any:
        if path.endswith("/setting"):
            self.calls.append(f"update syslog {path.split('/')[4]}")
            self.syslog[path.split("/")[4]].update(body)
            return {}
        kind, key = self._table(path)
        rows = self.tables[kind]
        obj = next(o for o in rows if self._key(kind, o) == key)
        if params.get("action") == "move":
            rows.remove(obj)
            after = next(i for i, o in enumerate(rows) if str(o["policyid"]) == str(params["after"]))
            rows.insert(after + 1, obj)
            return {}
        self.calls.append(f"update {kind} {key}")
        obj.update(copy.deepcopy(body))
        return {}

    async def delete(self, path: str, **_: Any) -> Any:
        kind, key = self._table(path)
        obj = next(o for o in self.tables[kind] if self._key(kind, o) == key)
        name = obj.get("name")
        for pol in self.tables["policy"]:
            refs = {x["name"] for f in ("srcintf", "dstintf", "srcaddr", "dstaddr", "service") for x in pol.get(f, [])}
            refs |= {pol.get("application-list"), pol.get("ips-sensor")}
            if kind != "policy" and name in refs:
                raise FortiGateApiError(f"DELETE {kind}/{name}: The object is still in use by another object.")
        for grp in self.tables["servicegrp"] + self.tables["addrgrp"]:
            if name in {x["name"] for x in grp.get("member", [])}:
                raise FortiGateApiError(f"DELETE {kind}/{name}: The object is still in use by another object.")
        self.calls.append(f"delete {kind} {key}")
        self.tables[kind].remove(obj)
        return {}

    async def backup(self, password: str | None = None) -> tuple[bytes, str | None]:
        # FortiOS 8.0.1+: only a protected backup
        return b"#config-version=FGVM64-8.0.2\n#private-encryption-key=...", password

    async def close(self) -> None:
        return None

    def names(self, kind: str) -> list[str]:
        return [str(o.get("name")) for o in self.tables[kind]]


Z = {"sc": "SCADA / HMI", "ca": "Cell A - PLCs", "cb": "Cell B - PLCs", "pr": "Protection / IEDs", "en": "Engineering"}
VLAN = {"sc": 101, "ca": 102, "cb": 103, "pr": 104, "en": 105}
CATS = {"s7": ["read", "write", "discovery", "engineering", "diagnostic", "session", "control"],
        "modbus": ["read", "write", "diagnostic", "control", "discovery", "malformed"],
        "dnp3": ["read", "control", "write"], "iec104": ["read", "diagnostic", "control", "write"],
        "http": ["read", "write"], "icmp": ["diagnostic"], "goose": ["cyclic_io", "control"]}


def lab_model() -> ModelIn:
    rules: list[dict[str, Any]] = []

    def rule(src: str, dst: str, proto: str = "*", cat: str = "*", out: str = "allow") -> None:
        rules.append({"source_zone": src, "target_zone": dst, "protocol": proto, "category": cat, "outcome": out})

    for cell in ("ca", "cb"):
        for proto in ("s7", "modbus", "icmp"):
            rule("sc", cell, proto)
        rule("sc", cell, "s7", "control", "block")
        rule("sc", cell, "s7", "engineering", "block")
    for proto in ("dnp3", "iec104", "icmp"):
        rule("sc", "pr", proto)
    rule("sc", "pr", "dnp3", "control", "block")
    rule("sc", "pr", "iec104", "control", "block")
    rule("sc", "pr", "http", "*", "allow")
    rule("sc", "pr", "http", "write", "block")  # http has no app control categories -> warning
    for z in Z:
        if z != "en":
            rule("en", z)  # engineering may do everything ...
    rule("en", "pr", "modbus", "*", "block")  # ... except Modbus to the protection relays
    return ModelIn(
        zones=[ZoneIn(z, n) for z, n in Z.items()],
        segments=[SegmentIn(f"s{z}", f"VLAN {VLAN[z]} {n}", z, VLAN[z], f"10.100.{VLAN[z]}.0/24",
                            f"10.100.{VLAN[z]}.1") for z, n in Z.items()]
        + [SegmentIn("old", "VLAN 500", None, 500, "192.168.5.0/24", "192.168.5.1")],
        default_outcome="block", rules=rules, categories=CATS, ports={"modbus": [("tcp", 1502)]})


OPTS = Options(trunk_interface="port3", syslog_server="192.168.10.210")


async def _plan(fgt: FakeFortiGate, model: ModelIn | None = None) -> Any:
    return plan(build_desired(model or lab_model(), OPTS), await read_current(fgt, OPTS), OPTS)


async def test_fresh_firewall_gets_the_whole_lab_and_a_second_run_changes_nothing() -> None:
    fgt = FakeFortiGate()
    p = await _plan(fgt)
    assert p.summary()["delete"] == 0
    log = await apply(fgt, p)
    assert all(step["ok"] for step in log), log
    assert sorted(fgt.names("interface")) == ["otgen-v101", "otgen-v102", "otgen-v103", "otgen-v104", "otgen-v105",
                                              "port1", "port3"]
    v101 = next(i for i in fgt.tables["interface"] if i["name"] == "otgen-v101")
    assert v101["ip"] == "10.100.101.1 255.255.255.0" and v101["vlanid"] == 101 and v101["interface"] == "port3"
    svc = next(s for s in fgt.tables["service"] if s["name"] == "otgen-svc-modbus")
    assert svc["tcp-portrange"] == "502 1502"  # default port + the port a scenario device listens on
    assert "otgen-svc-goose" not in fgt.names("service")  # layer 2 never reaches the firewall
    assert fgt.syslog["log.syslogd"]["server"] == "192.168.10.210"

    again = await _plan(fgt)
    assert again.summary() == {"create": 0, "update": 0, "delete": 0, "keep": len(again.actions)}, [
        a.as_dict() for a in again.actions if a.op != "keep"]


async def test_policies_follow_the_otgen_policy_in_first_match_order() -> None:
    fgt = FakeFortiGate()
    await apply(fgt, await _plan(fgt))
    pols = {p["name"]: p for p in fgt.tables["policy"]}
    order = [p["name"] for p in fgt.tables["policy"]]
    assert order[-1] == "otgen-default-deny" and pols["otgen-default-deny"]["action"] == "deny"
    assert all(len(n) <= 35 for n in order)

    cell = pols["otgen-scada-hmi-to-cell-a-plcs"]
    assert {x["name"] for x in cell["service"]} == {"otgen-svc-s7", "otgen-svc-modbus", "PING"}
    blocked = next(a for a in fgt.tables["applist"] if a["name"] == cell["application-list"])["entries"][0]
    names = {next(x["name"] for x in APPS if x["id"] == a["id"]) for a in blocked["application"]}
    assert names == {"S7_PLC.Stop", "S7_PLC.Control", "S7_Download.Block"}  # control + engineering; reads pass
    assert cell["ips-sensor"] == "otgen-ips" and cell["logtraffic"] == "all"

    # engineering may do everything except Modbus to protection: the deny must come before the accept
    deny = "otgen-engineering-protection-deny"
    accept = "otgen-engineering-to-protection"
    assert order.index(deny) < order.index(accept)
    assert [x["name"] for x in pols[accept]["service"]] == ["ALL"]
    assert [x["name"] for x in pols[deny]["service"]] == ["otgen-svc-modbus"]
    # traffic inside a zone with one VLAN never reaches the firewall
    assert not any(n.startswith("otgen-scada-hmi-to-scada") for n in order)


async def test_plan_explains_what_cannot_be_enforced_and_skips_unzoned_segments() -> None:
    p = await _plan(FakeFortiGate())
    text = " ".join(p.warnings)
    assert "http is allowed but its operations write cannot be told apart" in text
    assert "Segment 'VLAN 500' is not assigned to a zone" in text


async def test_hand_built_lab_is_taken_over_without_touching_foreign_objects() -> None:
    # what the FortiGate looked like after the CLI blocks of the lab: VLAN interfaces with other names,
    # otgen-* policies and application lists, plus an unrelated policy of the customer
    hand_vlans = [{"name": f"ot-{z}", "type": "vlan", "interface": "port3", "vlanid": v,
                   "ip": f"10.100.{v}.1 255.255.255.0", "allowaccess": "ping https", "role": "lan", "alias": ""}
                  for z, v in VLAN.items()]
    old = [{"policyid": 3, "name": "otgen-scada-to-cells", "srcintf": [{"name": "ot-sc"}],
            "dstintf": [{"name": "ot-ca"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}],
            "service": [{"name": "ALL"}], "action": "accept", "application-list": "otgen-ot-appctrl"},
           {"policyid": 9, "name": "lan-to-wan", "srcintf": [{"name": "any"}], "dstintf": [{"name": "port1"}],
            "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}],
            "action": "accept"}]
    fgt = FakeFortiGate(interfaces=hand_vlans, policies=old,
                        applists=[{"name": "otgen-ot-appctrl", "entries": []}, {"name": "customer-apps", "entries": []}],
                        syslog={"log.syslogd": {"status": "enable", "server": "10.0.0.5"}})  # the customer's SIEM
    p = await _plan(fgt)
    ops = {(a.kind, a.name): a.op for a in p.actions}
    assert ops[("interface", "ot-sc")] == "adopt" and ("interface", "otgen-v101") not in ops
    assert ops[("policy", "otgen-scada-to-cells")] == "delete" and ops[("applist", "otgen-ot-appctrl")] == "delete"
    assert ("policy", "lan-to-wan") not in ops and ("applist", "customer-apps") not in ops
    assert any("Policy #9 'lan-to-wan' is not managed by otgen" in w for w in p.warnings)
    assert ops[("syslog", "log.syslogd2")] == "update" and ("syslog", "log.syslogd") not in ops

    log = await apply(fgt, p)
    assert all(step["ok"] for step in log), log
    assert "lan-to-wan" in fgt.names("policy") and "customer-apps" in fgt.names("applist")
    assert fgt.syslog["log.syslogd"]["server"] == "10.0.0.5"  # untouched
    assert fgt.syslog["log.syslogd2"]["server"] == "192.168.10.210"
    assert sorted(n for n in fgt.names("interface") if n.startswith("ot")) == [f"ot-{z}" for z in sorted(VLAN)]
    pol = next(x for x in fgt.tables["policy"] if x["name"] == "otgen-scada-hmi-to-cell-a-plcs")
    assert [x["name"] for x in pol["srcintf"]] == ["ot-sc"]  # the policies use the taken-over interfaces
    assert (await _plan(fgt)).summary()["create"] == 0


async def test_leftover_otgen_groups_are_removed_before_their_members() -> None:
    # the lab on FortiOS 8.0: hand-built service groups kept otgen-DNP3 in use ("used by other 2 entries")
    fgt = FakeFortiGate()
    fgt.tables["service"] = [{"name": "otgen-DNP3", "tcp-portrange": "20000"}, {"name": "DNS"}]
    fgt.tables["servicegrp"] = [{"name": "otgen-telecontrol", "member": [{"name": "otgen-DNP3"}, {"name": "PING"}]},
                                {"name": "Web Access", "member": [{"name": "DNS"}]}]
    fgt.tables["addrgrp"] = [{"name": "otgen-cells", "member": [{"name": "otgen-net-102"}]}]
    p = await _plan(fgt)
    ops = {(a.kind, a.name): a.op for a in p.actions}
    assert ops[("servicegrp", "otgen-telecontrol")] == "delete" and ops[("addrgrp", "otgen-cells")] == "delete"
    assert ("servicegrp", "Web Access") not in ops
    log = await apply(fgt, p)
    assert all(st["ok"] for st in log), log
    assert fgt.names("servicegrp") == ["Web Access"] and "otgen-DNP3" not in fgt.names("service")
    assert (await _plan(fgt)).summary() == {"create": 0, "update": 0, "delete": 0,
                                            "keep": len((await _plan(fgt)).actions)}


async def test_all_syslog_slots_in_use_is_a_warning_not_a_change() -> None:
    busy = {s: {"status": "enable", "server": f"10.0.0.{i}"}
            for i, s in enumerate(("log.syslogd", "log.syslogd2", "log.syslogd3", "log.syslogd4"))}
    p = await _plan(FakeFortiGate(syslog=busy))
    assert not [a for a in p.actions if a.kind == "syslog"]
    assert any("All four syslog slots" in w for w in p.warnings)


async def test_apply_stops_at_the_first_error_and_reports_it() -> None:
    fgt = FakeFortiGate()
    fgt.fail_on = "otgen-net-103"
    log = await apply(fgt, await _plan(fgt))
    assert log[-1]["ok"] is False and log[-1]["name"] == "otgen-net-103"
    assert not fgt.tables["policy"]  # nothing after the failing step


async def test_failure_after_takeover_keeps_the_previous_policies() -> None:
    # the lab run on FortiOS 8.0: deleting the old policies first left the zones without any rule
    old = [{"policyid": 3, "name": "otgen-scada-to-cells", "srcintf": [{"name": "port3"}],
            "dstintf": [{"name": "port3"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}],
            "service": [{"name": "ALL"}], "action": "accept"}]
    fgt = FakeFortiGate(policies=old)
    fgt.fail_on = "otgen-scada-hmi-to-cell-a-plcs"
    log = await apply(fgt, await _plan(fgt))
    assert log[-1]["ok"] is False and log[-1]["kind"] == "policy"
    assert "otgen-scada-to-cells" in fgt.names("policy")
    fgt.fail_on = None  # cause fixed: preview again and apply continues where it stopped
    log = await apply(fgt, await _plan(fgt))
    assert all(st["ok"] for st in log), log
    assert "otgen-scada-to-cells" not in fgt.names("policy")
    assert (await _plan(fgt)).summary()["create"] == 0


def _fortios(handler: Any) -> FortiGateClient:
    client = FortiGateClient("192.0.2.1", "token")
    client._client = httpx.AsyncClient(base_url=client.base, transport=httpx.MockTransport(handler))
    return client


RESTORE_KEY = "s3cret-for-restore"
CONFIG = b"#config-version=FGVM64-8.0.2-FW-build0251:opmode=0:vdom=0\n" + b"config system global\nend\n" * 20


async def test_backup_on_fortios_8_is_protected_with_a_password() -> None:
    seen: list[tuple[str, dict[str, str]]] = []

    def fortios8(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        seen.append((request.method, params))
        if request.method == "GET":
            return httpx.Response(405)
        if "password" not in params:  # what VM 1011 answered, with status 200
            return httpx.Response(200, json={"http_method": "POST", "status": "success",
                                             "results": {"error": "config_backup_protection_required"}})
        return httpx.Response(200, content=CONFIG)

    config, password = await _fortios(fortios8).backup(password=RESTORE_KEY)
    assert config == CONFIG and password == RESTORE_KEY
    assert seen[-1] == ("POST", {"scope": "global", "password": RESTORE_KEY, "encrypt_mode": "sensitive"})

    old = _fortios(lambda r: httpx.Response(200, content=CONFIG))  # FortiOS 7.4: plain GET
    assert await old.backup(password=RESTORE_KEY) == (CONFIG, None)


async def test_a_backup_error_is_never_saved_as_a_backup() -> None:
    refused = _fortios(lambda r: httpx.Response(200, json={"status": "success",
                                                           "results": {"error": "permission_denied"}}))
    with pytest.raises(FortiGateApiError, match="permission_denied"):
        await refused.backup(password=RESTORE_KEY)
    empty = _fortios(lambda r: httpx.Response(200, content=b""))
    with pytest.raises(FortiGateApiError, match="empty configuration"):
        await empty.backup()


async def test_preview_digest_changes_when_the_firewall_changes() -> None:
    fgt = FakeFortiGate()
    first, same = await _plan(fgt), await _plan(fgt)
    assert first.digest == same.digest
    fgt.tables["address"].append({"name": "otgen-net-101", "subnet": "10.9.9.0 255.255.255.0"})
    assert (await _plan(fgt)).digest != first.digest


async def test_missing_trunk_interface_is_explained() -> None:
    with pytest.raises(FortiConfigError, match="no interface 'port9'"):
        await read_current(FakeFortiGate(), Options(trunk_interface="port9"))


@pytest.mark.parametrize("name, expected", [
    ("S7_PLC.Stop", ("s7", "control")), ("S7_Setup.Communication", None), ("DNP3_Response", None),
    ("IEC.60870.5.104_Information.Transfer.C.SC.NA.1", ("iec104", "control")),
    ("IEC.60870.5.104_Control.Functions.STARTDT.ACT", None), ("Modbus_Exception.Invalid.Packet.Length", ("modbus", "malformed")),
    ("Modbus_Func03.Read.Holding.Validation", None), ("BACnet_Error.Write.Property", None),
    ("OPC.UA_Call.Request", ("opcua", "control")), ("SNMP_SetRequest", ("snmp", "write")),
])
def test_signature_classification(name: str, expected: tuple[str, str] | None) -> None:
    assert classify(name) == expected


async def test_preview_and_apply_through_the_api(controller: Any) -> None:
    await controller.setup_admin()
    c = controller.client
    fgt = FakeFortiGate()
    controller.ctx.extras["integrations"].client_for = lambda integ: fgt
    integ = (await c.post("/api/v1/integrations", json={"kind": "fortigate", "name": "Lab FortiGate",
                                                        "config": {"host": "192.0.2.1"}, "secret": "test-token"})).json()
    zones = {n: (await c.post("/api/v1/zones", json={"name": n})).json()["id"] for n in ("SCADA", "Cells")}
    for n, vlan in (("SCADA", 101), ("Cells", 102)):
        r = await c.post("/api/v1/segments", json={"name": f"VLAN {vlan}", "zone_id": zones[n], "vlan_id": vlan,
                                                   "cidr": f"10.100.{vlan}.0/24", "gateway": f"10.100.{vlan}.1"})
        assert r.status_code == 200, r.text
    await c.put("/api/v1/policy", json={"default_outcome": "block", "rules": [
        {"source_zone": zones["SCADA"], "target_zone": zones["Cells"], "protocol": "s7"},
        {"source_zone": zones["SCADA"], "target_zone": zones["Cells"], "protocol": "s7", "category": "control",
         "outcome": "block"}]})
    url = f"/api/v1/integrations/{integ['id']}/fortigate"

    assert (await c.post(f"{url}/plan", json={"trunk_interface": ""})).status_code == 400  # asks for the trunk
    ports = (await c.get(f"{url}/push")).json()["ports"]
    assert [x["name"] for x in ports] == ["port1", "port3"]
    preview = (await c.post(f"{url}/plan", json={"trunk_interface": "port3"})).json()
    kinds = {g["kind"]: [a["op"] for a in g["actions"]] for g in preview["groups"]}
    assert kinds["interface"] == ["create", "create"] and "applist" in kinds and preview["changes"] > 5

    stale = await c.post(f"{url}/apply", json={"digest": "0000"})
    assert stale.status_code == 409 and "changed since the preview" in stale.json()["detail"]
    assert not fgt.tables["policy"]

    done = (await c.post(f"{url}/apply", json={"digest": preview["digest"]})).json()
    assert done["ok"], done["log"]
    assert "otgen-scada-to-cells" in fgt.names("policy")
    backups = (await c.get(f"{url}/backups")).json()
    assert [b["name"] for b in backups] == [done["backup"]]
    assert backups[0]["password"]  # needed to restore a FortiOS 8 backup
    got = await c.get(f"{url}/backups/{done['backup']}")
    assert got.content.startswith(b"#config-version")
    assert (await c.get(f"{url}/backups/..%2Fsecret")).status_code == 404
    assert (await c.post(f"{url}/plan", json={"trunk_interface": "port3"})).json()["changes"] == 0


def _ips_entries(fgt_plan: Any) -> tuple[list[dict[str, Any]], str]:
    ips = next(a for a in fgt_plan.actions if a.kind == "ips")
    return ips.body["entries"], ips.label


async def test_virtual_patching_blocks_known_vulnerabilities_of_the_devices_vendors_and_protocols() -> None:
    model = lab_model()
    model.vendors, model.protocols_in_use = ["Siemens", "HP"], ["s7", "dnp3", "modbus"]
    entries, label = _ips_entries(await _plan(FakeFortiGate(), model))
    first = entries[0]
    assert first["action"] == "block" and first["status"] == "enable"
    # Siemens (vendor) and DNP3 (protocol) vulnerabilities - not the low-severity notice, not Schneider (no such
    # device), not Apache (unrelated), not the behaviour signatures (not vulnerabilities)
    assert sorted(r["id"] for r in first["rule"]) == [40001, 40004, 49359]
    assert entries[-1]["severity"] == "medium high critical" and entries[-1]["action"] == "default"
    assert "3 vulnerability signatures set to block" in label and "Siemens 2" in label


async def test_suspicious_operations_are_blocked_only_when_asked_for() -> None:
    model = lab_model()
    model.vendors, model.protocols_in_use = ["Siemens"], ["modbus"]
    entries, _ = _ips_entries(await _plan(FakeFortiGate(), model))
    assert not any(set(r["id"] for r in e.get("rule", [])) & {11521, 11522} for e in entries)
    strict = Options(trunk_interface="port3", ips_anomalies=True)
    fgt = FakeFortiGate()
    p = plan(build_desired(model, strict), await read_current(fgt, strict), strict)
    entries, label = _ips_entries(p)
    assert sorted(r["id"] for r in entries[1]["rule"]) == [11521, 11522] and entries[1]["action"] == "block"
    assert "2 suspicious OT operations blocked everywhere" in label

    # the lab on FortiOS 8.0: the IPS never saw listen-only mode and invalid frames, application control did.
    # Engineering may use Modbus to the cells - the suspicious operations are blocked there too.
    pols = {a.name: a.body for a in p.actions if a.kind == "policy"}
    eng = pols["otgen-engineering-to-cell-b-plcs"]
    lists = {a.name: a.body for a in p.actions if a.kind == "applist"}
    blocked = {next(x["name"] for x in APPS if x["id"] == a["id"])
               for a in lists[eng["application-list"]]["entries"][0]["application"]}
    assert {"Modbus_Diagnostics.Force.Listen.Only.Mode", "Modbus_Exception.Invalid.Packet.Length"} <= blocked
    assert "suspicious OT operations blocked" in eng["comments"]
    await apply(fgt, p)
    again = plan(build_desired(model, strict), await read_current(fgt, strict), strict)
    assert again.summary()["create"] == 0 and again.summary()["update"] == 0
    # without the switch the engineering policy has no application list
    plain = {a.name: a.body for a in (await _plan(FakeFortiGate(), model)).actions if a.kind == "policy"}
    assert plain["otgen-engineering-to-cell-b-plcs"]["application-list"] == ""


async def test_without_the_signature_list_only_default_signatures_are_used_and_that_is_said() -> None:
    fgt = FakeFortiGate()
    fgt.ips_rules = None
    p = await _plan(fgt)
    entries, _ = _ips_entries(p)
    assert len(entries) == 1 and entries[0]["action"] == "default"
    assert any("did not list its IPS signatures" in w for w in p.warnings)


async def test_virtual_patching_is_stable_on_a_second_run() -> None:
    model = lab_model()
    model.vendors, model.protocols_in_use = ["Siemens"], ["s7", "dnp3"]
    fgt = FakeFortiGate()
    await apply(fgt, plan(build_desired(model, OPTS), await read_current(fgt, OPTS), OPTS))
    again = plan(build_desired(model, OPTS), await read_current(fgt, OPTS), OPTS)
    assert again.summary()["update"] == 0 and again.summary()["create"] == 0


def _app_names(ids: list[dict[str, Any]]) -> set[str]:
    return {next(x["name"] for x in APPS if x["id"] == a["id"]) for a in ids}


async def test_only_the_expected_protocols_may_use_the_allowed_ports() -> None:
    strict = Options(trunk_interface="port3", strict_apps=True)
    fgt = FakeFortiGate()
    p = plan(build_desired(lab_model(), strict), await read_current(fgt, strict), strict)
    pols = {a.name: a.body for a in p.actions if a.kind == "policy"}
    lists = {a.name: a.body for a in p.actions if a.kind == "applist"}
    cell = lists[pols["otgen-scada-hmi-to-cell-a-plcs"]["application-list"]]
    block, allow = cell["entries"]
    # forbidden S7 operations first, then everything that is S7, Modbus or ping - and nothing else
    assert block["action"] == "block" and _app_names(block["application"]) == {
        "S7_PLC.Stop", "S7_PLC.Control", "S7_Download.Block"}
    assert allow["action"] == "pass" and _app_names(allow["application"]) == {
        "S7_Read.Variable", "S7_Setup.Communication", "Modbus_Read.Holding.Registers", "Modbus",
        "Modbus_Diagnostics.Force.Listen.Only.Mode", "Modbus_Exception.Invalid.Packet.Length", "Ping"}
    assert cell["other-application-action"] == "block" and cell["unknown-application-action"] == "block"
    # a device listens for Modbus on 1502: the firewall would block it if protocols were bound to standard ports
    assert cell["enforce-default-app-port"] == "disable"
    assert any("modbus TCP/1502 is not the standard port" in w for w in p.warnings)
    assert "other protocols on these ports blocked" in pols["otgen-scada-hmi-to-cell-a-plcs"]["comments"]
    # a policy without restricted operations gets an allow list too: DNP3, IEC 104, HTTP and ping only
    prot = lists[pols["otgen-scada-hmi-to-protection"]["application-list"]]
    assert "HTTPS.BROWSER" not in _app_names(prot["entries"][-1]["application"])
    assert {"DNP.DNP3", "HTTP.BROWSER"} <= _app_names(prot["entries"][-1]["application"])
    assert prot["enforce-default-app-port"] == "enable"  # HTTP only on 80, not on the DNP3 or IEC 104 port
    # "everything allowed" stays everything: no allow list there
    assert pols["otgen-engineering-to-cell-a-plcs"]["application-list"] == ""

    await apply(fgt, p)
    again = plan(build_desired(lab_model(), strict), await read_current(fgt, strict), strict)
    assert again.summary()["create"] == 0 and again.summary()["update"] == 0, [
        a.as_dict() for a in again.actions if a.op != "keep"]
    # switching it off again lets other applications pass and drops the allow list
    off = await _plan(fgt)
    lst = next(a for a in off.actions if a.kind == "applist" and a.name == pols["otgen-scada-hmi-to-cell-a-plcs"][
        "application-list"])
    assert lst.op == "update" and lst.body["other-application-action"] == "pass"
    assert lst.body["enforce-default-app-port"] == "disable"
    assert lst.body["entries"][-1] == {"id": 2, "action": "pass", "log": "enable"}


async def test_a_protocol_without_signatures_keeps_unidentified_traffic_allowed_and_says_so() -> None:
    model = lab_model()
    model.categories = {**CATS, "throughput": ["read"]}
    model.ports = {"throughput": [("tcp", 5201)]}
    model.rules.append({"source_zone": "sc", "target_zone": "ca", "protocol": "throughput", "category": "*",
                        "outcome": "allow"})
    strict = Options(trunk_interface="port3", strict_apps=True)
    p = plan(build_desired(model, strict), await read_current(FakeFortiGate(), strict), strict)
    pols = {a.name: a.body for a in p.actions if a.kind == "policy"}
    cell = next(a.body for a in p.actions if a.name == pols["otgen-scada-hmi-to-cell-a-plcs"]["application-list"])
    assert cell["other-application-action"] == "block" and cell["unknown-application-action"] == "pass"
    assert any("cannot recognise throughput" in w for w in p.warnings)


async def test_masquerading_test_traffic_never_gets_a_firewall_rule() -> None:
    model = lab_model()
    model.categories = {**CATS, "masquerade": ["session"]}
    model.ports = {"masquerade": [("tcp", 502)]}
    model.rules.append({"source_zone": "sc", "target_zone": "ca", "protocol": "masquerade", "category": "*",
                        "outcome": "allow"})
    p = await _plan(FakeFortiGate(), model)
    assert not any("masquerade" in a.name for a in p.actions)
    assert not any("masquerade" in str(a.body.get("comments", "")) for a in p.actions if a.kind == "policy")


async def test_masquerading_template_targets_the_modbus_port_and_expects_a_block(controller: Any) -> None:
    await controller.setup_admin()
    c = controller.client
    r = await c.post("/api/v1/scenarios/from-template", json={"template_id": "protocol-masquerading"})
    assert r.status_code == 200, r.text
    spec = r.json()["spec"]
    tunnel = next(d for d in spec["devices"] if d["profile"] == "tunnel-endpoint")
    assert tunnel["roles"][0]["protocol"] == "masquerade"
    conns = {x["protocol"]: x for x in spec["connections"]}
    assert conns["masquerade"]["target_port"] == 502 and conns["masquerade"]["expect"]["outcome"] == "block"
    assert {o["op"] for o in conns["masquerade"]["pattern"]["operations"]} == {
        "tls_session", "ssh_session", "http_request", "raw_tunnel"}
    assert conns["modbus"]["expect"]["outcome"] == "allow"
