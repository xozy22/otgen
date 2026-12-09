"""The MCP server hosted by the controller at /mcp: off by default, secured as chosen in Settings, acts as the caller."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

PASSWORD = "secret123"  # noqa: S105 - the test admin's password (conftest)


def _basic(user: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def _client(controller: Any, headers: dict[str, str] | None = None) -> Client:
    http = httpx2.AsyncClient(headers=headers or {}, timeout=30)
    return Client(streamable_http_client(controller.base + "/mcp", http_client=http))


def _data(result: Any) -> Any:
    text = "\n".join(getattr(c, "text", "") for c in result.content)
    assert not result.is_error, text
    sc = result.structured_content
    if sc is not None:
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(text)


async def _settings(controller: Any, **values: Any) -> None:
    r = await controller.client.patch("/api/v1/settings", json=values)
    assert r.status_code == 200, r.text


async def _raw_post(controller: Any, headers: dict[str, str] | None = None) -> Any:
    body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    return await controller.client.post("/mcp", json=body, headers={
        "accept": "application/json, text/event-stream", **(headers or {})})


async def test_mcp_is_off_until_an_admin_turns_it_on(controller: Any) -> None:
    await controller.setup_admin()
    assert (await controller.client.get("/api/v1/settings")).json()["mcp_enabled"] is False
    r = await _raw_post(controller, _basic("admin", PASSWORD))
    assert r.status_code == 404 and "turned off" in r.json()["detail"]
    await _settings(controller, mcp_enabled=True)
    async with _client(controller, _basic("admin", PASSWORD)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert "otgen_overview" in names
    # only valid values are stored
    assert (await controller.client.patch("/api/v1/settings", json={"mcp_auth": "oauth"})).status_code == 400
    assert (await controller.client.patch("/api/v1/settings", json={"mcp_anonymous_role": "admin"})).status_code == 400


async def test_password_mode_needs_a_valid_user_and_acts_with_the_users_role(controller: Any) -> None:
    await controller.setup_admin()
    await _settings(controller, mcp_enabled=True, mcp_auth="password")
    r = await controller.client.post("/api/v1/users", json={"username": "viewer1", "password": PASSWORD,
                                                             "role": "viewer"})
    assert r.status_code == 200, r.text
    assert (await _raw_post(controller)).status_code == 401
    wrong = await _raw_post(controller, _basic("admin", "wrong-password"))
    assert wrong.status_code == 401 and wrong.headers["www-authenticate"].startswith("Basic")
    async with _client(controller, _basic("viewer1", PASSWORD)) as c:
        overview = _data(await c.call_tool("otgen_overview", {}))
        assert overview["nodes"] == []
        denied = await c.call_tool("create_scenario", {"name": "x", "spec": {"devices": [], "connections": []}})
        assert denied.is_error and "403" in denied.content[0].text  # a viewer may only read
    async with _client(controller, _basic("admin", PASSWORD)) as c:
        made = _data(await c.call_tool("create_scenario", {"name": "From the assistant",
                                                           "spec": {"devices": [], "connections": []}}))
        assert made["name"] == "From the assistant"
    audit = (await controller.client.get("/api/v1/audit")).json()
    assert any(a["action"] == "scenario.created" and a["username"] == "admin" for a in audit)


async def test_token_mode_takes_api_tokens_but_no_passwords(controller: Any) -> None:
    await controller.setup_admin()
    await _settings(controller, mcp_enabled=True, mcp_auth="token")
    token = (await controller.client.post("/api/v1/tokens", json={"name": "assistant", "role": "operator"})).json()[
        "token"]
    r = await _raw_post(controller, _basic("admin", PASSWORD))
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer")
    assert (await _raw_post(controller, {"Authorization": "Bearer otg_not_a_token"})).status_code == 401
    async with _client(controller, {"Authorization": f"Bearer {token}"}) as c:
        assert isinstance(_data(await c.call_tool("list_runs", {})), list)


async def test_without_authentication_the_chosen_role_applies(controller: Any) -> None:
    await controller.setup_admin()
    await _settings(controller, mcp_enabled=True, mcp_auth="none", mcp_anonymous_role="viewer")
    async with _client(controller) as c:
        assert isinstance(_data(await c.call_tool("list_runs", {})), list)
        denied = await c.call_tool("create_scenario", {"name": "x", "spec": {"devices": [], "connections": []}})
        assert denied.is_error and "403" in denied.content[0].text
    await _settings(controller, mcp_anonymous_role="engineer")
    async with _client(controller) as c:
        made = _data(await c.call_tool("create_scenario", {"name": "Anonymous",
                                                           "spec": {"devices": [], "connections": []}}))
        assert made["name"] == "Anonymous"


async def test_web_pages_and_forged_identities_are_turned_away(controller: Any) -> None:
    await controller.setup_admin()
    await _settings(controller, mcp_enabled=True, mcp_auth="none")
    r = await _raw_post(controller, {"Origin": "http://evil.example"})
    assert r.status_code == 403
    # the internal identity header is only accepted when signed by this controller
    forged = await controller.client.get("/api/v1/users",
                                         headers={"x-otgen-mcp-principal": "W10.deadbeef"})
    assert forged.status_code == 401
    assert (await controller.client.get("/.well-known/oauth-protected-resource")).status_code == 404
