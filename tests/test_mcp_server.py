"""otgen MCP server: the tools work against a real controller, never leak the API token and offer no firewall apply."""

from __future__ import annotations

import json
from typing import Any

import pytest

pytest.importorskip("mcp")

from mcp.server.mcpserver.exceptions import ToolError

from otgen.cli import mcp_server
from otgen.cli.mcp_server import Api, build_server


def _text(result: Any) -> str:
    return "\n".join(getattr(c, "text", "") for c in result.content)


def _data(result: Any) -> Any:
    assert not result.is_error, _text(result)
    if result.structured_content is not None:
        sc = result.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(_text(result))


async def _call(server: Any, tool: str, **args: Any) -> Any:
    return _data(await server.call_tool(tool, args))


async def _lab(controller: Any) -> dict[str, str]:
    await controller.setup_admin()
    c = controller.client
    zones = {n: (await c.post("/api/v1/zones", json={"name": n})).json()["id"] for n in ("OT cell", "Engineering")}
    segs = {}
    for n, vlan in (("OT cell", 102), ("Engineering", 105)):
        r = await c.post("/api/v1/segments", json={"name": f"VLAN {vlan}", "zone_id": zones[n], "vlan_id": vlan,
                                                   "cidr": f"10.100.{vlan}.0/24", "gateway": f"10.100.{vlan}.1"})
        segs[n] = r.json()["id"]
    return segs


async def test_tools_cover_the_workflow_but_never_apply_firewall_changes(controller: Any) -> None:
    server = build_server(lambda: Api(controller.client), poll_s=0.01)
    names = {t.name for t in await server.list_tools()}
    assert {"otgen_overview", "list_protocols", "create_scenario", "start_run", "wait_for_run", "get_run_result",
            "firewall_preview", "network_selftest", "emergency_stop"} <= names
    assert not any("apply" in n or "token" in n or "user" in n or "backup" in n for n in names)
    tools = {t.name: t for t in await server.list_tools()}
    assert tools["get_run_result"].annotations.read_only_hint is True
    assert tools["delete_scenario"].annotations.destructive_hint is True


async def test_scenarios_can_be_created_from_templates_and_changed(controller: Any) -> None:
    segs = await _lab(controller)
    server = build_server(lambda: Api(controller.client), poll_s=0.01)
    overview = await _call(server, "otgen_overview")
    assert {s["name"] for s in overview["segments"]} == {"VLAN 102", "VLAN 105"}
    assert {s["zone"] for s in overview["segments"]} == {"OT cell", "Engineering"}

    made = await _call(server, "create_scenario_from_template", template_id="protocol-masquerading",
                       segment_map=segs, name="Masquerading")
    spec = (await _call(server, "get_scenario", scenario_id=made["id"]))["spec"]
    assert all(d["segment_id"] in segs.values() for d in spec["devices"])
    spec["connections"] = spec["connections"][:1]
    changed = await _call(server, "update_scenario", scenario_id=made["id"], spec=spec)
    assert changed["connections"] == 1 and changed["version"] == 2

    protocols = {p["name"]: p for p in await _call(server, "list_protocols")}
    assert "tls_session (session)" in protocols["masquerade"]["operations"]
    assert "hmi_polling" in protocols["modbus"]["presets"]
    policy = await _call(server, "get_policy")
    assert policy["default_outcome"] in ("allow", "block")


async def test_errors_are_explained_not_raised_as_crashes(controller: Any) -> None:
    await controller.setup_admin()
    server = build_server(lambda: Api(controller.client), poll_s=0.01)
    with pytest.raises(ToolError, match="otgen answered 404: Scenario not found"):
        await server.call_tool("get_scenario", {"scenario_id": "nope"})


def test_without_cli_login_the_server_says_what_to_do(monkeypatch: pytest.MonkeyPatch) -> None:
    from otgen.cli import main

    monkeypatch.setattr(main, "_load", lambda: {})
    with pytest.raises(ToolError, match="otgen login"):
        mcp_server.cli_api()


def test_a_changed_controller_certificate_keeps_the_token_at_home(monkeypatch: pytest.MonkeyPatch,
                                                                    tmp_path: Any) -> None:
    from otgen.cli import main
    from otgen.controller.tls import TlsManager

    tls = TlsManager(tmp_path)
    tls.prepare()
    monkeypatch.setattr(main, "_load", lambda: {"url": "https://otgen.test:8443", "token": "otg_secret",
                                                "fingerprint": "AA:BB"})
    monkeypatch.setattr(main.ssl, "get_server_certificate", lambda addr, timeout=None: tls.served_pem().decode())
    with pytest.raises(ToolError, match="token is not sent") as err:
        mcp_server.cli_api()
    assert "otg_secret" not in str(err.value)


async def test_the_api_token_never_appears_in_tool_output(controller: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    await _lab(controller)
    token = (await controller.client.post("/api/v1/tokens", json={"name": "mcp", "role": "admin"})).json()["token"]
    await controller.client.patch("/api/v1/settings", json={"mcp_enabled": True})
    from otgen.cli import main

    monkeypatch.setattr(main, "_load", lambda: {"url": controller.base, "token": token})
    server = build_server(poll_s=0.01)  # the real CLI login path
    outputs = [await server.call_tool(name, {}) for name in ("otgen_overview", "list_runs", "audit_log",
                                                             "firewall_preview", "list_profiles_and_templates")]
    for out in outputs:
        assert not out.is_error, _text(out)
        assert token not in _text(out) and token not in json.dumps(out.structured_content or {})


async def test_a_run_result_reads_per_connection() -> None:
    run = {"id": "r1", "name": "x", "status": "completed", "summary": {"result": "pass", "verdict_counts": {"pass": 1}},
           "placement": {"a": {"node_name": "otgen-node-1", "ip": "10.0.0.1"}},
           "verdicts": {"flows": [{"name": "A -> B Modbus", "protocol": "modbus", "expected": "block",
                                   "actual": "block_drop", "status": "pass",
                                   "metrics": {"sent": 5, "ok": 0, "server_seen": 0, "errors": {"timeout": 5}},
                                   "operations": [{"op": "read_coils", "ok": 0, "failed": 5, "actual": "block_drop",
                                                   "status": "pass"}],
                                   "evidence": {"items": [{"log_type": "traffic", "action": "deny", "policy_id": 12,
                                                           "app": None, "attack": None, "count": 5}]}}]}}
    out = mcp_server.run_result(run)
    assert out["placement"] == {"a": "otgen-node-1 10.0.0.1"}
    conn = out["connections"][0]
    assert conn["operations"] == ["read_coils: 0 ok / 5 failed -> block_drop (pass)"]
    assert conn["firewall"] == ["traffic deny policy 12 x5"]


async def test_firewall_preview_shows_the_plan_and_changes_nothing(controller: Any) -> None:
    from test_fortigate_config import FakeFortiGate

    await _lab(controller)
    c = controller.client
    fgt = FakeFortiGate()
    controller.ctx.extras["integrations"].client_for = lambda integ: fgt
    integ = (await c.post("/api/v1/integrations", json={"kind": "fortigate", "name": "Lab FortiGate",
                                                        "config": {"host": "192.0.2.1", "push": {
                                                            "trunk_interface": "port3"}},
                                                        "secret": "test-token"})).json()
    assert integ["id"]
    server = build_server(lambda: Api(controller.client), poll_s=0.01)
    previews = await _call(server, "firewall_preview")
    assert previews[0]["integration"] == "Lab FortiGate" and previews[0]["changes"] > 0
    assert any(a.startswith("create interface otgen-v102") for a in previews[0]["actions"])
    assert not fgt.tables["policy"] and "otgen-v102" not in fgt.names("interface")  # nothing was applied


async def test_the_local_server_honours_the_switch_in_the_web_ui(controller: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    await controller.setup_admin()
    token = (await controller.client.post("/api/v1/tokens", json={"name": "mcp", "role": "admin"})).json()["token"]
    from otgen.cli import main

    monkeypatch.setattr(main, "_load", lambda: {"url": controller.base, "token": token})
    server = build_server(poll_s=0.01)
    with pytest.raises(ToolError, match="turned off"):
        await server.call_tool("list_runs", {})
