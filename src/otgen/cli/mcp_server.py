"""otgen MCP server: lets an AI assistant (e.g. Claude Code) manage otgen through the controller's REST API.

Two ways to reach it, both switched on and off in the web UI (Settings - AI assistant):

* hosted by the controller at ``/mcp`` (Streamable HTTP), secured as chosen there - see
  ``otgen.controller.mcp_http``;
* locally over stdio with the login of the ``otgen`` CLI (``otgen login <url>``): the API token stays in
  ``~/.otgen/cli.json`` and is never returned by a tool, and it is only sent to a controller whose certificate comes
  from the controller's CA (or, for older controllers, matches the certificate confirmed at login).

What the tools can do: read nodes, segments, policy, scenarios, protocols and results; create and change scenarios;
start, wait for and stop runs; run the network self-test; preview the firewall configuration. Deliberately not
offered: applying a configuration to the firewall (a person does that in the web UI after reading the preview),
user, token and backup management, and system settings.

Local start: ``uv run otgen-mcp``.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

INSTRUCTIONS = """otgen generates simulated OT/ICS traffic between devices placed on node VMs and checks it against
expectations (allow / block) - typically to verify firewall segmentation, application control and IPS.

Model: zones contain segments (VLAN + subnet); nodes are attached to segments; a scenario has devices (each in a
segment, optionally pinned to a node via node_id) with protocol roles, and connections (source -> target, protocol,
traffic pattern, expected outcome). A run deploys a scenario to the nodes; afterwards every connection gets a verdict,
with the firewall's own log lines as evidence.

Good practice: call otgen_overview first; use the protocol list for valid operations and presets; validate a spec
before saving it; never start a second run while one is active on the same nodes; after a run, wait_for_run returns
the verdicts. Ask the user before deleting anything or stopping runs you did not start. Firewall changes are only
previewed here - the user applies them in the otgen web UI."""

READ = ToolAnnotations(read_only_hint=True, open_world_hint=False)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)
DONE = ("completed", "failed", "aborted")
MCP_OFF = ("The otgen MCP server is turned off. An administrator can turn it on in the otgen web UI: "
           "Settings - AI assistant.")


class Api:
    """Thin async wrapper around the controller REST API (paths relative to /api/v1)."""

    def __init__(self, client: httpx.AsyncClient, prefix: str = "/api/v1", headers: dict[str, str] | None = None,
                 check_enabled: bool = False) -> None:
        self.client = client
        self.prefix = prefix
        self.headers = headers or {}
        self.check_enabled = check_enabled  # stdio: honour the on/off switch in the web UI
        self._enabled_at = 0.0

    async def _ensure_enabled(self) -> None:
        if not self.check_enabled or time.monotonic() - self._enabled_at < 30:
            return
        settings = await self._request("GET", "/settings")
        if not settings.get("mcp_enabled"):
            raise ToolError(MCP_OFF)
        self._enabled_at = time.monotonic()

    async def call(self, method: str, path: str, **kw: Any) -> Any:
        await self._ensure_enabled()
        return await self._request(method, path, **kw)

    async def _request(self, method: str, path: str, **kw: Any) -> Any:
        try:
            resp = await self.client.request(method, self.prefix + path, headers=self.headers, **kw)
        except httpx.HTTPError as exc:
            raise ToolError(f"The otgen controller is not reachable: {exc}") from exc
        if resp.is_error:
            detail: Any = resp.text
            if "json" in resp.headers.get("content-type", ""):
                detail = resp.json().get("detail", detail)
            raise ToolError(f"otgen answered {resp.status_code}: {detail}")
        return resp.json() if "json" in resp.headers.get("content-type", "") else resp.text

    async def get(self, path: str, **params: Any) -> Any:
        return await self.call("GET", path, params={k: v for k, v in params.items() if v is not None})

    async def post(self, path: str, body: Any = None, **kw: Any) -> Any:
        return await self.call("POST", path, json=body, **kw)

    async def put(self, path: str, body: Any) -> Any:
        return await self.call("PUT", path, json=body)

    async def delete(self, path: str) -> Any:
        return await self.call("DELETE", path)


def cli_api() -> Api:
    """API client from the CLI login, refusing to send the token if the controller certificate changed."""
    from otgen.cli.main import TrustError, _load, controller_trust

    cfg = _load()
    if not cfg.get("url") or not cfg.get("token"):
        raise ToolError("Not logged in to otgen. Run 'otgen login <controller-url>' in a terminal first.")
    try:
        verify = controller_trust(cfg)  # the controller's CA, or the certificate pinned at login
    except TrustError as exc:
        raise ToolError(str(exc)) from None
    client = httpx.AsyncClient(base_url=cfg["url"].rstrip("/"), headers={"Authorization": f"Bearer {cfg['token']}"},
                               verify=verify, timeout=120)
    return Api(client, check_enabled=True)


# ------------------------------------------------------------------------------------------- result formatting
def run_result(run: dict[str, Any], details: bool = True) -> dict[str, Any]:
    """A run in a compact, readable form: status, counts and one entry per connection."""
    summary = run.get("summary") or {}
    out: dict[str, Any] = {
        "id": run.get("id"), "name": run.get("name"), "scenario_id": run.get("scenario_id"),
        "status": run.get("status"), "result": summary.get("result"), "verdicts": summary.get("verdict_counts"),
        "started_at": run.get("started_at"), "ended_at": run.get("ended_at"),
    }
    if run.get("error"):
        out["error"] = run["error"]
    placement = run.get("placement") or {}
    if placement:
        out["placement"] = {d: f"{p.get('node_name')} {p.get('ip')}" for d, p in placement.items()}
    flows = []
    for f in (run.get("verdicts") or {}).get("flows", []):
        m = f.get("metrics") or {}
        item: dict[str, Any] = {
            "name": f.get("name"), "protocol": f.get("protocol"), "expected": f.get("expected"),
            "actual": f.get("actual"), "status": f.get("status"),
            "sent": m.get("sent"), "ok": m.get("ok"), "server_seen": m.get("server_seen"), "errors": m.get("errors"),
        }
        if details:
            item["operations"] = [f"{o['op']}: {o['ok']} ok / {o['failed']} failed -> {o['actual']}"
                                  + (f" ({o['status']})" if o.get("status") else "") for o in f.get("operations", [])]
            item["firewall"] = [" ".join(str(x) for x in (e["log_type"], e["action"], f"policy {e.get('policy_id')}",
                                                          e.get("app") or e.get("attack"), f"x{e['count']}") if x)
                                for e in (f.get("evidence") or {}).get("items", [])[:8]]
            if f.get("explanation"):
                item["explanation"] = f["explanation"]
            if f.get("recommendation"):
                item["recommendation"] = f["recommendation"]
        flows.append(item)
    if flows:
        out["connections"] = flows
    return out


# ------------------------------------------------------------------------------------------- server
def build_server(api_factory: Callable[[], Api] = cli_api, poll_s: float = 5.0, *,
                 api_for_call: Callable[[Context], Api] | None = None) -> MCPServer:
    """The MCP server. ``api_factory`` gives one shared client (stdio); ``api_for_call`` instead gives a client per
    tool call that acts as the caller (hosted by the controller)."""
    server = MCPServer(name="otgen", instructions=INSTRUCTIONS, log_level="WARNING")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # request lines would only clutter the client's log
    holder: dict[str, Api] = {}

    def api(ctx: Context) -> Api:
        """The API client for this tool call: one shared CLI login (stdio), or the caller's identity (hosted)."""
        if api_for_call is not None:
            return api_for_call(ctx)
        if "api" not in holder:
            holder["api"] = api_factory()
        return holder["api"]

    async def names(ctx: Context) -> tuple[dict[str, str], dict[str, str]]:
        zones = {z["id"]: z["name"] for z in await api(ctx).get("/zones")}
        segs = {s["id"]: s["name"] for s in await api(ctx).get("/segments")}
        return zones, segs

    # ---------------------------------------------------------------- read
    @server.tool(annotations=READ)
    async def otgen_overview(ctx: Context) -> dict[str, Any]:
        """Nodes (online, attached segments), zones, segments, scenarios and active/recent runs - start here."""
        zones, segs = await names(ctx)
        nodes = []
        for n in await api(ctx).get("/nodes"):
            detail = await api(ctx).get(f"/nodes/{n['id']}")
            nodes.append({"id": n["id"], "name": n.get("name"), "status": n.get("status"), "online": n.get("online"),
                          "segments": [f"{segs.get(a['segment_id'], a['segment_id'])} on {a.get('interface')}"
                                       for a in detail.get("attachments", [])]})
        segments = [{"id": s["id"], "name": s["name"], "zone": zones.get(s.get("zone_id") or "", None),
                     "vlan_id": s.get("vlan_id"), "cidr": s.get("cidr"), "gateway": s.get("gateway")}
                    for s in await api(ctx).get("/segments")]
        runs = await api(ctx).get("/runs", limit=8)
        return {"nodes": nodes, "zones": [{"id": k, "name": v} for k, v in zones.items()], "segments": segments,
                "scenarios": [{"id": s["id"], "name": s["name"], "devices": s.get("devices"),
                               "connections": s.get("connections")} for s in await api(ctx).get("/scenarios")],
                "recent_runs": [{"id": r["id"], "name": r.get("name"), "status": r.get("status"),
                                 "result": (r.get("summary") or {}).get("result"),
                                 "verdicts": (r.get("summary") or {}).get("verdict_counts")} for r in runs]}

    @server.tool(annotations=READ)
    async def list_protocols(ctx: Context) -> list[dict[str, Any]]:
        """Protocols with their operations (name, category) and traffic presets - valid values for scenario specs."""
        return [{"name": p["name"], "display_name": p["display_name"], "default_port": p.get("default_port"),
                 "transport": p.get("transport"), "roles": p.get("roles"),
                 "operations": [f"{o['name']} ({o['category']}){' - dangerous' if o.get('dangerous') else ''}"
                                for o in p.get("operations", [])],
                 "presets": [p2["key"] for p2 in p.get("presets", [])],
                 "server_params": list((p.get("server_params_schema") or {}).get("properties", {}))}
                for p in await api(ctx).get("/protocols")]

    @server.tool(annotations=READ)
    async def list_profiles_and_templates(ctx: Context) -> dict[str, Any]:
        """Device profiles (roles a device gets) and scenario templates."""
        profiles = [{"id": p["id"], "name": p["name"], "vendor": p.get("vendor"),
                     "roles": [f"{r['protocol']}/{r.get('role', 'server')}" for r in (p.get("spec") or {}).get(
                         "roles", [])]} for p in await api(ctx).get("/profiles")]
        return {"profiles": profiles, "templates": await api(ctx).get("/templates")}

    @server.tool(annotations=READ)
    async def get_policy(ctx: Context) -> dict[str, Any]:
        """The communication policy (zone -> zone, protocol, operation category: allow/block), with zone names."""
        zones, _ = await names(ctx)
        policy = await api(ctx).get("/policy")
        def name(z: str) -> str:
            return "*" if z == "*" else zones.get(z, z)

        return {"default_outcome": policy.get("default_outcome"),
                "rules": [f"{name(r['source_zone'])} -> {name(r['target_zone'])}: {r.get('protocol', '*')}"
                          f"/{r.get('category', '*')} = {r.get('outcome', 'allow')}" for r in policy.get("rules", [])]}

    @server.tool(annotations=READ)
    async def get_scenario(ctx: Context, scenario_id: str) -> Any:
        """A scenario with its full spec (devices, connections, patterns, expectations)."""
        return await api(ctx).get(f"/scenarios/{scenario_id}")

    @server.tool(annotations=READ)
    async def list_runs(ctx: Context, limit: int = 15) -> list[dict[str, Any]]:
        """Recent runs, newest first."""
        return [{"id": r["id"], "name": r.get("name"), "scenario_id": r.get("scenario_id"), "status": r.get("status"),
                 "result": (r.get("summary") or {}).get("result"),
                 "verdicts": (r.get("summary") or {}).get("verdict_counts"), "started_at": r.get("started_at")}
                for r in await api(ctx).get("/runs", limit=limit)]

    @server.tool(annotations=READ)
    async def get_run_result(ctx: Context, run_id: str, details: bool = True) -> dict[str, Any]:
        """Verdicts of a run: per connection expected vs. actual, per operation, and what the firewall logged."""
        return run_result(await api(ctx).get(f"/runs/{run_id}"), details)

    @server.tool(annotations=READ)
    async def audit_log(ctx: Context, limit: int = 20) -> Any:
        """Who changed what in otgen (scenario edits, runs, firewall configuration applied, ...)."""
        return await api(ctx).get("/audit", limit=limit)

    @server.tool(annotations=READ)
    async def firewall_preview(ctx: Context) -> list[dict[str, Any]]:
        """What otgen would change on each connected FortiGate (with the options saved in the web UI). Read-only:
        applying is done by the user in the web UI (Integrations - Configure firewall...)."""
        out = []
        for integ in (await api(ctx).get("/integrations")).get("items", []):
            if integ.get("kind") != "fortigate":
                continue
            base = f"/integrations/{integ['id']}/fortigate"
            opts = (await api(ctx).get(f"{base}/push")).get("options") or {}
            plan = await api(ctx).post(f"{base}/plan", opts)
            out.append({"integration": integ.get("name"), "options": opts, "summary": plan.get("summary"),
                        "changes": plan.get("changes"), "warnings": plan.get("warnings"),
                        "actions": [f"{a['op']} {g['kind']} {a['name']}: {a['label']}"
                                    + (f" ({'; '.join(a['changes'][:4])})" if a.get("changes") else "")
                                    for g in plan.get("groups", []) for a in g["actions"] if a["op"] != "keep"]})
        return out

    # ---------------------------------------------------------------- scenarios
    @server.tool(annotations=READ)
    async def validate_scenario(ctx: Context, spec: dict[str, Any]) -> Any:
        """Check a scenario spec (devices, connections) without saving it."""
        return await api(ctx).post("/scenarios/validate", spec)

    @server.tool(annotations=WRITE)
    async def create_scenario(ctx: Context, name: str, spec: dict[str, Any], description: str = "") -> dict[str, Any]:
        """Create a scenario. spec = {duration_s, warmup_s, devices: [{id, name, profile?, segment_id, node_id?,
        roles: [{protocol, role, params}]}], connections: [{id, name, source, target, protocol, target_port?,
        pattern: {interval_ms, timeout_ms, operations: [{op, params}]}, expect: {outcome, per_category}}]}."""
        row = await api(ctx).post("/scenarios", {"name": name, "description": description, "spec": spec})
        return {"id": row["id"], "name": row["name"], "devices": row.get("devices"),
                "connections": row.get("connections")}

    @server.tool(annotations=WRITE)
    async def update_scenario(ctx: Context, scenario_id: str, spec: dict[str, Any] | None = None, name: str | None = None,
                              description: str | None = None) -> dict[str, Any]:
        """Change a scenario (a new version is kept; older versions can be restored in the web UI)."""
        row = await api(ctx).get(f"/scenarios/{scenario_id}")
        new = await api(ctx).put(f"/scenarios/{scenario_id}", {
            "name": name or row["name"], "description": row.get("description", "") if description is None
            else description, "spec": spec if spec is not None else row["spec"]})
        return {"id": new["id"], "name": new["name"], "version": new.get("version"), "devices": new.get("devices"),
                "connections": new.get("connections")}

    @server.tool(annotations=WRITE)
    async def create_scenario_from_template(ctx: Context, template_id: str, segment_map: dict[str, str],
                                            name: str | None = None) -> dict[str, Any]:
        """Create a scenario from a template; segment_map maps the template's segment names to segment ids."""
        row = await api(ctx).post("/scenarios/from-template",
                               {"template_id": template_id, "segment_map": segment_map, "name": name})
        return {"id": row["id"], "name": row["name"], "devices": row.get("devices"),
                "connections": row.get("connections")}

    @server.tool(annotations=DESTRUCTIVE)
    async def delete_scenario(ctx: Context, scenario_id: str) -> Any:
        """Delete a scenario (its runs stay). Ask the user first."""
        return await api(ctx).delete(f"/scenarios/{scenario_id}")

    # ---------------------------------------------------------------- runs and network
    @server.tool(annotations=WRITE)
    async def start_run(ctx: Context, scenario_id: str, name: str | None = None, duration_s: int | None = None) -> dict[str, Any]:
        """Start a run of a scenario on the nodes. Returns at once; use wait_for_run for the verdicts."""
        run = await api(ctx).post("/runs", {"scenario_id": scenario_id, "name": name, "duration_s": duration_s})
        return {"id": run["id"], "name": run.get("name"), "status": run.get("status")}

    @server.tool(annotations=READ)
    async def wait_for_run(ctx: Context, run_id: str, timeout_s: int = 300, firewall_evidence_wait_s: int = 40) -> dict[str, Any]:
        """Wait until a run has finished, then (by default) 40 s more for the firewall's late log lines, which the
        controller adds 30 s after the end; returns the verdicts."""
        deadline = time.monotonic() + timeout_s
        run = await api(ctx).get(f"/runs/{run_id}")
        while run.get("status") not in DONE:
            if time.monotonic() > deadline:
                return {"id": run_id, "status": run.get("status"), "note": "Still running - call wait_for_run again."}
            await asyncio.sleep(poll_s)
            run = await api(ctx).get(f"/runs/{run_id}")
        if firewall_evidence_wait_s > 0:
            await asyncio.sleep(firewall_evidence_wait_s)
            run = await api(ctx).get(f"/runs/{run_id}")
        return run_result(run)

    @server.tool(annotations=DESTRUCTIVE)
    async def stop_run(ctx: Context, run_id: str) -> Any:
        """Stop a running run (its results so far are kept)."""
        return await api(ctx).post(f"/runs/{run_id}/stop")

    @server.tool(annotations=WRITE)
    async def reevaluate_run(ctx: Context, run_id: str) -> dict[str, Any]:
        """Compute the verdicts of a finished run again (e.g. after late firewall logs arrived)."""
        await api(ctx).post(f"/runs/{run_id}/reevaluate")
        return run_result(await api(ctx).get(f"/runs/{run_id}"), details=False)

    @server.tool(annotations=WRITE)
    async def network_selftest(ctx: Context, segment_ids: list[str] | None = None) -> Any:
        """From every attached node, place a probe in each segment and ping its gateway."""
        return await api(ctx).post("/selftest", {"segment_ids": segment_ids}, timeout=180)

    @server.tool(annotations=DESTRUCTIVE)
    async def emergency_stop(ctx: Context) -> Any:
        """Stop all traffic on all nodes immediately. Only when the user asks for it or traffic must stop now."""
        return await api(ctx).post("/emergency-stop")

    return server


def main() -> None:
    build_server().run("stdio")


if __name__ == "__main__":
    main()
