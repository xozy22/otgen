"""Node gateway: WebSocket endpoint for agents (discovery, adoption, authentication, telemetry)."""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect
from pydantic import ValidationError

from otgen.controller.context import AppContext
from otgen.controller.db import Capture, Node, utcnow
from otgen.controller.hub import AgentLink
from otgen.core.identity import pairing_code, verify_signature
from otgen.core.logging import get_logger
from otgen.core.messages import (
    AuthChallenge,
    AuthResponse,
    CaptureStatus,
    CommandResult,
    ConfigUpdate,
    DeployResult,
    DiscoveryResult,
    Heartbeat,
    Hello,
    LogRecord,
    Metrics,
    NodeConfig,
    Pending,
    Rejected,
    RunStatus,
    SelfTestResult,
    Welcome,
    agent_message_adapter,
)

log = get_logger(__name__)


def node_to_dict(node: Node, ctx: AppContext) -> dict[str, Any]:
    return {
        "id": node.id, "name": node.name, "hostname": node.hostname, "status": node.status,
        "online": ctx.hub.online(node.id), "connected": ctx.hub.connected(node.id),
        "pairing_code": pairing_code(node.public_key), "mgmt_ip": node.mgmt_ip,
        "agent_version": node.agent_version, "capabilities": node.capabilities, "interfaces": node.interfaces,
        "interface_roles": node.interface_roles, "labels": node.labels, "discovery": node.discovery,
        "stats": node.stats, "log_level": node.log_level, "last_seen": node.last_seen, "adopted_at": node.adopted_at,
        "created_at": node.created_at,
    }


def node_config(node: Node, ctx: AppContext) -> NodeConfig:
    test_ifaces = [i for i, role in node.interface_roles.items() if role == "test"]
    return NodeConfig(log_level=node.log_level, test_interfaces=test_ifaces, safety=ctx.settings.safety,
                      controller_ca=ctx.tls.ca_pem() if ctx.tls else None)


def default_interface_roles(interfaces: list[dict[str, Any]]) -> dict[str, str]:
    roles: dict[str, str] = {}
    for i in interfaces:
        if i.get("is_management"):
            roles[i["name"]] = "management"
        elif not i.get("ipv4"):
            roles[i["name"]] = "test"  # interfaces without an address are typically the test trunk
        else:
            roles[i["name"]] = "unused"
    return roles


def _trusted(ctx: AppContext, ip: str | None) -> bool:
    if not ctx.settings.get("trusted_lab_mode") or not ip:
        return False
    subnet = ctx.settings.get("trusted_subnet")
    if not subnet:
        return True
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return False


async def adopt_node(ctx: AppContext, node_id: str, name: str | None = None) -> Node | None:
    async with ctx.db.sessionmaker() as s:
        node = await s.get(Node, node_id)
        if node is None:
            return None
        node.status = "adopted"
        node.adopted_at = utcnow()
        if name:
            node.name = name
        await s.commit()
    link = ctx.hub.links.get(node_id)
    if link:
        link.adopted = True
        await link.send(Welcome(node_name=node.name, config=node_config(node, ctx)))
        await ctx.orchestrator.reconcile_node(node_id, [])
    ctx.bus.publish("node", node_to_dict(node, ctx))
    log.info("node.adopted", node_id=node_id, name=node.name)
    return node


async def push_config(ctx: AppContext, node: Node) -> None:
    await ctx.hub.send(node.id, ConfigUpdate(node_name=node.name, config=node_config(node, ctx)))


async def agent_endpoint(ws: WebSocket) -> None:
    ctx: AppContext = ws.app.state.ctx
    await ws.accept()
    try:
        raw = await asyncio.wait_for(ws.receive_text(), 15)
        hello = Hello.model_validate_json(raw)
    except (TimeoutError, ValidationError, WebSocketDisconnect) as exc:
        log.warning("gateway.bad_hello", error=str(exc)[:200])
        await ws.close(code=4400)
        return

    nonce = secrets.token_urlsafe(24)
    await ws.send_text(AuthChallenge(nonce=nonce).model_dump_json())
    try:
        resp = AuthResponse.model_validate_json(await asyncio.wait_for(ws.receive_text(), 15))
    except (TimeoutError, ValidationError, WebSocketDisconnect):
        await ws.close(code=4401)
        return
    if not verify_signature(hello.public_key, nonce, resp.signature):
        log.warning("gateway.bad_signature", node_id=hello.node_id)
        await ws.close(code=4401)
        return

    interfaces = [i.model_dump() for i in hello.interfaces]
    async with ctx.db.sessionmaker() as s:
        node = await s.get(Node, hello.node_id)
        if node and node.public_key != hello.public_key:
            await ws.send_text(Rejected(reason="Node identity changed. Remove the node in the web UI to re-adopt it."
                                        ).model_dump_json())
            await ws.close(code=4403)
            return
        is_new = node is None
        if node is None:
            node = Node(id=hello.node_id, name=hello.hostname[:100] or f"node-{hello.node_id[:6]}",
                        public_key=hello.public_key, status="pending",
                        interface_roles=default_interface_roles(interfaces))
            s.add(node)
        node.hostname = hello.hostname
        node.mgmt_ip = hello.mgmt_ip
        node.agent_version = hello.agent_version
        node.capabilities = hello.capabilities.model_dump()
        node.interfaces = interfaces
        for i in interfaces:
            node.interface_roles = {**default_interface_roles([i]), **node.interface_roles}
        node.last_seen = utcnow()
        if node.status == "pending" and _trusted(ctx, hello.mgmt_ip):
            node.status = "adopted"
            node.adopted_at = utcnow()
        await s.commit()
        await s.refresh(node)

    link = AgentLink(node_id=node.id, ws=ws, adopted=node.status == "adopted")
    ctx.hub.register(link)
    if is_new:
        ctx.bus.publish("node_discovered", node_to_dict(node, ctx))
        log.info("node.discovered", node_id=node.id, hostname=node.hostname, mgmt_ip=node.mgmt_ip)

    try:
        if node.status == "rejected":
            await link.send(Rejected(reason="This node was rejected by an administrator."))
            await asyncio.sleep(1)
            return
        if node.status == "adopted":
            await link.send(Welcome(node_name=node.name, config=node_config(node, ctx)))
            await ctx.orchestrator.reconcile_node(node.id, hello.active_runs)
        else:
            await link.send(Pending(pairing_code=pairing_code(node.public_key)))
        ctx.bus.publish("node", node_to_dict(node, ctx))
        log.info("node.connected", node_id=node.id, name=node.name, status=node.status)
        while True:
            raw = await ws.receive_text()
            try:
                msg = agent_message_adapter.validate_json(raw)
            except ValidationError as exc:
                log.warning("gateway.invalid_message", node_id=node.id, error=str(exc)[:300])
                continue
            if not link.adopted:
                continue  # pending nodes may not send telemetry
            await _dispatch(ctx, node.id, msg)
    except WebSocketDisconnect:
        pass
    except Exception:
        log.exception("gateway.session_error", node_id=node.id)
    finally:
        ctx.hub.unregister(link)
        async with ctx.db.sessionmaker() as s:
            fresh = await s.get(Node, node.id)
            if fresh:
                fresh.last_seen = utcnow()
                await s.commit()
                ctx.bus.publish("node", node_to_dict(fresh, ctx))
        log.info("node.disconnected", node_id=node.id)


async def _dispatch(ctx: AppContext, node_id: str, msg: Any) -> None:
    orch = ctx.orchestrator
    match msg:
        case Heartbeat():
            ctx.extras.setdefault("node_ca", {})[node_id] = msg.controller_ca_fingerprint
            async with ctx.db.sessionmaker() as s:
                node = await s.get(Node, node_id)
                if node:
                    node.last_seen = utcnow()
                    node.stats = {"cpu_percent": msg.cpu_percent, "memory_percent": msg.memory_percent,
                                  "endpoints": msg.endpoints, "active_runs": msg.active_runs}
                    await s.commit()
                    ctx.bus.publish("node_stats", {"id": node_id, "stats": node.stats})
        case Metrics():
            await orch.on_metrics(node_id, msg)
        case LogRecord():
            await orch.on_log(node_id, msg)
        case DeployResult():
            await orch.on_deploy_result(node_id, msg)
        case RunStatus():
            await orch.on_run_status(node_id, msg)
        case DiscoveryResult():
            async with ctx.db.sessionmaker() as s:
                node = await s.get(Node, node_id)
                if node:
                    node.discovery = {"at": utcnow().isoformat(), "results": [r.model_dump() for r in msg.results]}
                    await s.commit()
                    ctx.bus.publish("node", node_to_dict(node, ctx))
            ctx.bus.publish("discovery", {"node_id": node_id})
        case SelfTestResult():
            ctx.hub.resolve(msg.request_id, msg)
        case CommandResult():
            ctx.hub.resolve(msg.request_id, msg)
        case CaptureStatus():
            async with ctx.db.sessionmaker() as s:
                cap = await s.get(Capture, msg.capture_id)
                if cap and cap.status != "done":
                    cap.status = msg.state if msg.state != "done" or cap.path else "uploading"
                    cap.detail = msg.detail
                    if msg.size_bytes:
                        cap.size_bytes = msg.size_bytes
                    await s.commit()
                    ctx.bus.publish("capture", {"id": cap.id, "status": cap.status, "detail": cap.detail})
