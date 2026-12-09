"""OPC UA server and client (asyncua), incl. security policies, subscriptions and method calls."""

from __future__ import annotations

import asyncio
import logging
import random
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from otgen.core.models import FlowDeploy, OperationCategory, OperationResult, OperationStep, TagType, TrafficPattern
from otgen.core.plugin import (
    ClientSession,
    EndpointContext,
    OperationSpec,
    PresetSpec,
    ProtocolPlugin,
    ServerRole,
)
from otgen.plugins.common import timed

logging.getLogger("asyncua").setLevel(logging.ERROR)

NAMESPACE = "urn:otgen:device"
_OBSERVERS: dict[int, Callable[[str, str], None]] = {}
_HOOKED = False


def _install_hook() -> None:
    """Report every incoming OPC UA service request to the owning endpoint (all servers share one hook)."""
    global _HOOKED
    if _HOOKED:
        return
    from asyncua import ua
    from asyncua.server.uaprocessor import UaProcessor

    ids = ua.ObjectIds
    ops = {
        ids.ReadRequest_Encoding_DefaultBinary: "read",
        ids.WriteRequest_Encoding_DefaultBinary: "write",
        ids.BrowseRequest_Encoding_DefaultBinary: "browse",
        ids.BrowseNextRequest_Encoding_DefaultBinary: "browse",
        ids.CreateSubscriptionRequest_Encoding_DefaultBinary: "subscribe",
        ids.CreateMonitoredItemsRequest_Encoding_DefaultBinary: "subscribe",
        ids.CallRequest_Encoding_DefaultBinary: "call",
        ids.CreateSessionRequest_Encoding_DefaultBinary: "create_session",
        ids.GetEndpointsRequest_Encoding_DefaultBinary: "get_endpoints",
        ids.FindServersRequest_Encoding_DefaultBinary: "get_endpoints",
        ids.HistoryReadRequest_Encoding_DefaultBinary: "history_read",
        ids.TranslateBrowsePathsToNodeIdsRequest_Encoding_DefaultBinary: "browse",
    }
    original = UaProcessor._process_message

    async def wrapped(self: Any, typeid: Any, requesthdr: Any, seqhdr: Any, body: Any) -> Any:
        observer = _OBSERVERS.get(id(self.iserver))
        if observer is not None and typeid.NamespaceIndex == 0:
            op = ops.get(typeid.Identifier)
            if op:
                observer(op, str(self.name[0]) if self.name else "unknown")
        return await original(self, typeid, requesthdr, seqhdr, body)

    UaProcessor._process_message = wrapped  # type: ignore[method-assign]
    _HOOKED = True


async def _make_cert(directory: Path, name: str, app_uri: str, host: str, server: bool) -> tuple[Path, Path]:
    from asyncua.crypto.cert_gen import setup_self_signed_certificate
    from cryptography.x509.oid import ExtendedKeyUsageOID

    key, cert = directory / f"{name}.key.pem", directory / f"{name}.cert.der"
    use = [ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]
    await setup_self_signed_certificate(key, cert, app_uri, host, use, {"organizationName": "otgen"})
    return cert, key


def _variant(tag_type: TagType) -> Any:
    from asyncua import ua

    return {TagType.BOOL: ua.VariantType.Boolean, TagType.INT16: ua.VariantType.Int16,
            TagType.UINT16: ua.VariantType.UInt16, TagType.INT32: ua.VariantType.Int32,
            TagType.FLOAT32: ua.VariantType.Float}[tag_type]


class OpcUaServer(ServerRole):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        super().__init__(ctx, params)
        self.port = int(params.get("port", 4840))
        self.security = str(params.get("security", "none"))
        self._server: Any = None
        self._vars: dict[str, Any] = {}
        self._pushed: dict[str, Any] = {}
        self._task: asyncio.Task[None] | None = None
        self._tmp: tempfile.TemporaryDirectory[str] | None = None

    async def start(self) -> None:
        from asyncua import Server, ua

        _install_hook()
        server = Server()
        await server.init()
        host = self.ctx.bind_ip or "0.0.0.0"
        server.set_endpoint(f"opc.tcp://{host}:{self.port}/otgen/")
        server.set_server_name(f"{self.ctx.name} (otgen OPC UA)")
        await server.set_application_uri(f"urn:otgen:{self.ctx.name}")
        if self.security != "none":
            self._tmp = tempfile.TemporaryDirectory(prefix="otgen-opcua-")
            cert, key = await _make_cert(Path(self._tmp.name), "server", f"urn:otgen:{self.ctx.name}",
                                         self.ctx.ip, server=True)
            await server.load_certificate(str(cert))
            await server.load_private_key(str(key))
            policies = [ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt, ua.SecurityPolicyType.Basic256Sha256_Sign]
            if self.security == "all":
                policies.append(ua.SecurityPolicyType.NoSecurity)
            server.set_security_policy(policies)
        else:
            server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
        ns = await server.register_namespace(NAMESPACE)
        device = await server.nodes.objects.add_folder(ns, self.ctx.name)
        folders: dict[str, Any] = {}
        for address, tag in self.ctx.tags.by_address("opcua").items():
            parent = device
            parts = address.split(".")
            for i, part in enumerate(parts[:-1]):
                key = ".".join(parts[: i + 1])
                if key not in folders:
                    folders[key] = await parent.add_folder(ns, part)
                parent = folders[key]
            var = await parent.add_variable(ns, parts[-1], ua.Variant(self.ctx.tags.get(tag.name), _variant(tag.type)))
            if tag.writable:
                await var.set_writable()
            self._vars[tag.name] = var

        async def reset(parent: Any) -> list[Any]:
            self.ctx.log("info", "opcua.method_called", f"Reset method called on '{self.ctx.name}'")
            return [ua.Variant(True, ua.VariantType.Boolean)]

        await device.add_method(ns, "Reset", reset, [], [ua.VariantType.Boolean])
        await server.start()
        from datetime import timedelta

        for var in list(self._vars.values())[:20]:
            await server.historize_node_data_change(var, period=timedelta(hours=1), count=2000)
        _OBSERVERS[id(server.iserver)] = self.ctx.observe
        self._server = server
        self._task = asyncio.create_task(self._sync())

    async def _sync(self) -> None:
        from asyncua import ua

        while True:
            await asyncio.sleep(0.5)
            for name, var in self._vars.items():
                try:
                    current = await var.read_value()
                    if name in self._pushed and current != self._pushed[name]:
                        self.ctx.tags.set(name, current)  # a client wrote a new value
                    value = self.ctx.tags.get(name)
                    tag = self.ctx.tags.specs[name]
                    await var.write_value(ua.Variant(value, _variant(tag.type)))
                    self._pushed[name] = await var.read_value()
                except Exception:  # noqa: S112 - keep syncing other values
                    continue

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
        if self._server:
            _OBSERVERS.pop(id(self._server.iserver), None)
            await self._server.stop()
        if self._tmp:
            self._tmp.cleanup()


class OpcUaClient(ClientSession):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        super().__init__(ctx, flow)
        port = flow.target_port or int(flow.target_params.get("port", 4840))
        path = str(flow.target_params.get("path", "/otgen/"))
        self.url = str(flow.target_params.get("url") or f"opc.tcp://{flow.target_ip}:{port}{path}")
        self.security = str(flow.target_params.get("client_security") or
                            ("SignAndEncrypt" if flow.target_params.get("security", "none") not in ("none", "all")
                             else "none"))
        self._client: Any = None
        self._vars: list[Any] = []
        self._writable: list[Any] = []
        self._device: Any = None
        self._subscription: Any = None
        self._notifications = 0
        self._rng = random.Random(flow.seed)
        self._tmp: tempfile.TemporaryDirectory[str] | None = None

    @property
    def connected(self) -> bool:
        return self._client is not None

    async def connect(self) -> None:
        from asyncua import Client

        client = Client(self.url, timeout=self.timeout)
        client.application_uri = f"urn:otgen:{self.ctx.name}:client"
        self._bind(client)
        if self.security != "none":
            self._tmp = tempfile.TemporaryDirectory(prefix="otgen-opcua-c-")
            cert, key = await _make_cert(Path(self._tmp.name), "client", client.application_uri, self.ctx.ip, False)
            await client.set_security_string(f"Basic256Sha256,{self.security},{cert},{key}")
        await client.connect()
        self._client = client
        await self._discover()

    def _bind(self, client: Any) -> None:
        """Make asyncua connect from the endpoint's own address (needed in the local runtime)."""
        if not self.ctx.bind_ip:
            return
        from asyncua.client.ua_client import UaClientState

        uac = client.uaclient
        bind = self.ctx.bind_ip

        async def connect_socket(host: str, port: int) -> None:
            uac._set_state(UaClientState.CONNECTING)
            try:
                await asyncio.wait_for(asyncio.get_running_loop().create_connection(
                    uac._make_protocol, host, port, local_addr=(bind, 0)), uac._timeout)
            except BaseException:
                uac._set_state(UaClientState.DISCONNECTED)
                raise
            uac._set_state(UaClientState.SOCKET_OPEN)

        uac.connect_socket = connect_socket

    async def _discover(self) -> None:
        assert self._client
        self._vars, self._writable = [], []
        nodes = self.flow.target_params.get("nodes")
        if nodes:
            self._vars = [self._client.get_node(n) for n in nodes]
            self._writable = list(self._vars)
            return
        try:
            ns = await self._client.get_namespace_index(NAMESPACE)
        except Exception:
            ns = None
        objects = self._client.nodes.objects
        for child in await objects.get_children():
            bname = await child.read_browse_name()
            if ns is not None and bname.NamespaceIndex == ns:
                self._device = child
                break
        if self._device is None:
            return
        from asyncua import ua

        async def walk(node: Any, depth: int = 0) -> None:
            for child in await node.get_children():
                cls = await child.read_node_class()
                if cls == ua.NodeClass.Variable:
                    self._vars.append(child)
                    access = await child.read_attribute(ua.AttributeIds.UserAccessLevel)
                    if access.Value.Value & 0x02:
                        self._writable.append(child)
                elif cls == ua.NodeClass.Object and depth < 4:
                    await walk(child, depth + 1)

        await walk(self._device)

    async def close(self) -> None:
        if self._client:
            try:
                await asyncio.wait_for(self._client.disconnect(), 3)
            except Exception:  # noqa: S110
                pass
        self._client = None
        self._subscription = None
        if self._tmp:
            self._tmp.cleanup()
            self._tmp = None

    async def _run(self, step: OperationStep) -> Any:
        from asyncua import ua

        if step.op == "get_endpoints":
            from asyncua import Client

            probe = Client(self.url, timeout=self.timeout)
            self._bind(probe)
            return len(await probe.connect_and_get_server_endpoints())
        if step.op == "create_session" and self._client:
            await self.close()
        if self._client is None:
            await self.connect()
        assert self._client
        match step.op:
            case "create_session":
                return True
            case "read":
                if not self._vars:
                    return await self._client.nodes.server_state.read_value()
                return await self._client.read_values(self._vars)
            case "write":
                if not self._writable:
                    raise ValueError("No writable variables found on the server")
                node = self._writable[self._rng.randrange(len(self._writable))]
                vtype = await node.read_data_type_as_variant_type()
                value = step.params.get("value")
                if value is None:
                    value = self._rng.random() > 0.5 if vtype == ua.VariantType.Boolean else self._rng.randint(0, 100)
                await node.write_value(ua.DataValue(ua.Variant(value, vtype)))
                return value
            case "browse":
                return len(await (self._device or self._client.nodes.objects).get_children())
            case "subscribe":
                if self._subscription is None:
                    client_self = self

                    class Handler:
                        def datachange_notification(self, node: Any, val: Any, data: Any) -> None:
                            client_self._notifications += 1

                    self._subscription = await self._client.create_subscription(
                        int(step.params.get("publishing_interval_ms", 500)), Handler())
                    await self._subscription.subscribe_data_change(self._vars or [self._client.nodes.server_state])
                count, self._notifications = self._notifications, 0
                return count
            case "call":
                if self._device is None:
                    raise ValueError("Device object not found")
                method = await self._device.get_child([f"{(await self._device.read_browse_name()).NamespaceIndex}:Reset"])
                return await self._device.call_method(method)
            case "history_read":
                node = self._vars[0] if self._vars else self._client.nodes.server_state
                return len(await node.read_raw_history())
        raise ValueError(f"Unsupported OPC UA operation '{step.op}'")

    async def execute(self, step: OperationStep) -> OperationResult:
        result = await timed(lambda: self._run(step), self.timeout)
        if not result.ok and result.error and result.error.value in ("timeout", "reset", "refused", "unreachable"):
            await self.close()
        return result


class OpcUaPlugin(ProtocolPlugin):
    name = "opcua"
    display_name = "OPC UA"
    description = "OPC UA binary protocol (opc.tcp), port 4840."
    default_port = 4840
    server_params_schema = {"type": "object", "properties": {
        "port": {"type": "integer", "default": 4840, "title": "TCP port"},
        "security": {"type": "string", "enum": ["none", "sign_encrypt", "all"], "default": "none",
                     "title": "Security (none, Basic256Sha256 sign & encrypt, or both)"}}}
    operations = [
        OperationSpec("read", OperationCategory.READ, "Read all process variables"),
        OperationSpec("write", OperationCategory.WRITE, "Write a writable variable",
                      {"properties": {"value": {"type": "number", "title": "Value (empty = random)"}}}),
        OperationSpec("browse", OperationCategory.DISCOVERY, "Browse the device folder"),
        OperationSpec("get_endpoints", OperationCategory.DISCOVERY, "GetEndpoints (discovery without session)"),
        OperationSpec("subscribe", OperationCategory.SUBSCRIBE, "Keep a subscription on all variables",
                      {"properties": {"publishing_interval_ms": {"type": "integer", "default": 500}}}),
        OperationSpec("call", OperationCategory.CONTROL, "Call the Reset method of the device", dangerous=True),
        OperationSpec("history_read", OperationCategory.READ, "Historical read of the first variable"),
        OperationSpec("create_session", OperationCategory.SESSION, "Open a new session"),
    ]
    presets = [
        PresetSpec("scada_subscription", "SCADA subscription", "Subscription on all values plus a slow read cycle.",
                   TrafficPattern(interval_ms=5000, operations=[OperationStep(op="subscribe"),
                                                                OperationStep(op="read")])),
        PresetSpec("hmi_polling", "HMI polling (1 s)", "Cyclic reads of all variables.",
                   TrafficPattern(interval_ms=1000, operations=[OperationStep(op="read")])),
        PresetSpec("mes_integration", "MES integration", "Reads plus occasional writes.",
                   TrafficPattern(interval_ms=3000, order="random", operations=[
                       OperationStep(op="read", weight=5), OperationStep(op="write", weight=1)])),
        PresetSpec("discovery_scan", "Discovery scan", "Endpoint discovery and browsing every 30 s.",
                   TrafficPattern(interval_ms=30000, operations=[OperationStep(op="get_endpoints"),
                                                                 OperationStep(op="browse")])),
    ]

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        return OpcUaServer(ctx, params)

    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession:
        return OpcUaClient(ctx, flow)
