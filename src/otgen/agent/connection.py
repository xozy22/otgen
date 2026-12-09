"""Control-channel client: connects to the controller, authenticates and dispatches commands."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import ssl
import sys
import time
from typing import Any
from urllib.parse import urlparse

import psutil
import websockets

from otgen import __version__
from otgen.agent import sysinfo
from otgen.agent.discovery import discover_interfaces, find_controller
from otgen.agent.runs import RunManager
from otgen.agent.runtime import EndpointRuntime
from otgen.agent.state import AgentState
from otgen.agent.tools import run_capture, run_selftest
from otgen.core.identity import NodeIdentity
from otgen.core.logging import get_logger, set_level
from otgen.core.messages import (
    AuthChallenge,
    AuthResponse,
    CaptureStart,
    CommandResult,
    ConfigUpdate,
    Deploy,
    Discover,
    DiscoveryResult,
    Heartbeat,
    Hello,
    KillAll,
    Msg,
    NodeAction,
    NodeConfig,
    Pending,
    Rejected,
    SelfTest,
    Start,
    Stop,
    Welcome,
    controller_message_adapter,
)
from otgen.core.trust import UntrustedController, check_controller, der_fingerprint, issued_by, pem_fingerprint

log = get_logger(__name__)


class ControllerFingerprintMismatch(Exception):
    pass


class _Peer:
    """The certificate the controller presented on this connection and how it is trusted."""

    def __init__(self, der: bytes | None = None, how: str = "plain") -> None:
        self.der = der
        self.how = how  # ca | pinned | first_contact | plain (http)


class AgentConnection:
    def __init__(self, identity: NodeIdentity, state: AgentState, runtime: EndpointRuntime) -> None:
        self.identity = identity
        self.state = state
        self.runtime = runtime
        self.outbox: asyncio.Queue[Msg] = asyncio.Queue(maxsize=20000)
        self.runs = RunManager(runtime, self.send)
        self.status = "starting"
        self.status_detail = ""
        self.controller_url: str | None = None
        self.adopted = False
        self.config = NodeConfig()
        self._ca_fp: tuple[str, str] | None = None
        self._tasks: set[asyncio.Task[Any]] = set()

    # ------------------------------------------------------------------ outbound
    async def send(self, msg: Msg) -> None:
        if self.outbox.full():
            try:
                self.outbox.get_nowait()  # drop the oldest message rather than blocking endpoints
            except asyncio.QueueEmpty:
                pass
        self.outbox.put_nowait(msg)

    def _spawn(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    # ------------------------------------------------------------------ main loop
    async def run_forever(self) -> None:
        self.runs.start_pump()
        self._spawn(self._write_status_file())
        backoff = 1.0
        while True:
            url = self.state.controller_url
            if not url:
                self.status, self.status_detail = "searching", "Looking for the controller (mDNS)..."
                url = await find_controller(timeout=5)
                if not url:
                    await asyncio.sleep(3)
                    continue
                log.info("controller.discovered", url=url)
            self.controller_url = url
            try:
                self.status, self.status_detail = "connecting", f"Connecting to {url}"
                await self._session(url)
                backoff = 1.0
            except ControllerFingerprintMismatch as exc:
                self.status, self.status_detail = "error", str(exc)
                log.error("controller.fingerprint_mismatch", url=url, message=str(exc))
                await asyncio.sleep(30)
            except (OSError, websockets.WebSocketException, TimeoutError) as exc:
                self.status, self.status_detail = "disconnected", f"{type(exc).__name__}: {exc}"
                log.warning("controller.connection_lost", url=url, error=str(exc))
            self.adopted = False
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 15)

    def _ws_url(self, url: str) -> tuple[str, ssl.SSLContext | None]:
        parsed = urlparse(url)
        scheme = "wss" if parsed.scheme == "https" else "ws"
        ctx = None
        if scheme == "wss":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # trust: the controller's CA or a pinned certificate, checked below
        return f"{scheme}://{parsed.netloc}/api/v1/agent/ws", ctx

    def _check_trust(self, ws: Any) -> _Peer:
        ssl_obj = ws.transport.get_extra_info("ssl_object") if ws.transport else None
        if ssl_obj is None:
            return _Peer()
        der = ssl_obj.getpeercert(binary_form=True)
        try:
            how = check_controller(der, self.state.controller_ca, self.state.controller_fingerprint)
        except UntrustedController:
            raise ControllerFingerprintMismatch(
                "The controller certificate changed. Reset the controller trust on the node console if this "
                "is expected."
            ) from None
        if how == "ca" and self.state.controller_fingerprint:
            # the controller now serves its CA-issued certificate: the old self-signed one is no longer accepted
            self.state.controller_fingerprint = None
            self.state.save()
        return _Peer(der, how)

    def _learn_trust(self, config: NodeConfig, peer: _Peer) -> None:
        """Remember the controller's CA it sent over this connection (and, if none, pin its certificate)."""
        if peer.der is None:
            return
        ca = config.controller_ca
        if ca and ca != self.state.controller_ca:
            # trusted connection (CA or pinned certificate) - or first contact, where the certificate must be the CA's
            if peer.how in ("ca", "pinned") or issued_by(peer.der, ca):
                self.state.controller_ca = ca
                log.info("controller.ca_trusted", fingerprint=pem_fingerprint(ca))
        if not self.state.controller_ca and not self.state.controller_fingerprint:
            self.state.controller_fingerprint = der_fingerprint(peer.der)

    @property
    def ca_fingerprint(self) -> str | None:
        ca = self.state.controller_ca
        if not ca:
            return None
        if self._ca_fp is None or self._ca_fp[0] != ca:
            self._ca_fp = (ca, pem_fingerprint(ca))
        return self._ca_fp[1]

    async def _session(self, url: str) -> None:
        ws_url, ctx = self._ws_url(url)
        host = urlparse(url).hostname
        mgmt_ip = sysinfo.primary_ip(host)
        async with websockets.connect(ws_url, ssl=ctx, max_size=32 * 1024 * 1024, ping_interval=15,
                                      ping_timeout=20, open_timeout=10) as ws:
            peer = self._check_trust(ws)
            hello = Hello(node_id=self.identity.node_id, public_key=self.identity.public_key_b64,
                          hostname=socket.gethostname(), agent_version=__version__, mgmt_ip=mgmt_ip,
                          capabilities=sysinfo.capabilities(), interfaces=sysinfo.interfaces(mgmt_ip),
                          active_runs=list(self.runs.runs))
            await ws.send(hello.model_dump_json())
            sender = asyncio.create_task(self._sender(ws))
            heartbeat = asyncio.create_task(self._heartbeat())
            try:
                async for raw in ws:
                    msg = controller_message_adapter.validate_json(raw)
                    await self._handle(ws, msg, url, peer)
            finally:
                sender.cancel()
                heartbeat.cancel()

    async def _sender(self, ws: Any) -> None:
        while True:
            if not self.adopted:
                await asyncio.sleep(0.2)
                continue
            msg = await self.outbox.get()
            try:
                await ws.send(msg.model_dump_json())
            except Exception:
                self.outbox.put_nowait(msg)  # keep it for the next connection
                raise

    async def _heartbeat(self) -> None:
        while True:
            await asyncio.sleep(5)
            if self.adopted:
                await self.send(Heartbeat(cpu_percent=psutil.cpu_percent(), memory_percent=psutil.virtual_memory().percent,
                                          endpoints=self.runs.endpoint_count, active_runs=list(self.runs.runs),
                                          controller_ca_fingerprint=self.ca_fingerprint))

    # ------------------------------------------------------------------ inbound
    async def _handle(self, ws: Any, msg: Msg, url: str, peer: _Peer) -> None:
        match msg:
            case AuthChallenge():
                await ws.send(AuthResponse(signature=self.identity.sign(msg.nonce)).model_dump_json())
            case Pending():
                self.status = "pending"
                self.status_detail = f"Waiting for adoption. Pairing code: {msg.pairing_code}"
                log.info("node.awaiting_adoption", pairing_code=msg.pairing_code)
            case Welcome():
                self.adopted = True
                self.status, self.status_detail = "connected", f"Adopted as '{msg.node_name}'"
                self.state.node_name = msg.node_name
                self.state.controller_url = url
                self._learn_trust(msg.config, peer)
                self._apply_config(msg.config)
                self.state.save()
                log.info("node.connected", node_name=msg.node_name, controller=url)
            case Rejected():
                self.status, self.status_detail = "rejected", msg.reason
                log.warning("node.rejected", reason=msg.reason)
                await asyncio.sleep(60)
                await ws.close()
            case ConfigUpdate():
                if msg.node_name:
                    self.state.node_name = msg.node_name
                self._learn_trust(msg.config, peer)
                self._apply_config(msg.config)
                self.state.save()
            case Discover():
                self._spawn(self._discover(msg))
            case Deploy():
                await self.runs.deploy(msg)
            case Start():
                self._spawn(self.runs.start(msg.run_id, msg.start_at))
            case Stop():
                await self.runs.stop(msg.run_id, msg.teardown)
            case KillAll():
                log.warning("node.kill_all", reason=msg.reason)
                await self.runs.stop_all()
            case SelfTest():
                self._spawn(self._selftest(msg))
            case CaptureStart():
                handle = self.runs.handle_for(msg.run_id, msg.device_id) if msg.device_id else None
                verify = False
                self._spawn(run_capture(self.runtime, handle, msg, self.identity, self.send, verify))
            case NodeAction():
                await self._node_action(msg)

    def _apply_config(self, config: NodeConfig) -> None:
        self.config = config
        self.state.log_level = config.log_level
        self.state.test_interfaces = config.test_interfaces
        set_level(config.log_level)

    async def _discover(self, msg: Discover) -> None:
        results = await discover_interfaces(msg.interfaces, msg.duration_s)
        await self.send(DiscoveryResult(results=results))

    async def _selftest(self, msg: SelfTest) -> None:
        await self.send(await run_selftest(self.runtime, msg))

    async def _node_action(self, msg: NodeAction) -> None:
        await self.send(CommandResult(request_id=msg.request_id, ok=True, detail=f"{msg.action} scheduled"))
        await asyncio.sleep(1)
        if msg.action == "restart_agent":
            log.info("node.restarting_agent")
            await self.runs.stop_all()
            os._exit(75)  # the service manager restarts the agent
        elif msg.action == "reboot" and sys.platform.startswith("linux"):
            await self.runs.stop_all()
            os.system("systemctl reboot")  # noqa: S605
        elif msg.action == "update":
            wheel_url = msg.payload.get("url")
            if wheel_url:
                proc = await asyncio.create_subprocess_exec(sys.executable, "-m", "pip", "install", "--upgrade",
                                                            wheel_url)
                await proc.wait()
                await self.runs.stop_all()
                os._exit(75)

    async def _write_status_file(self) -> None:
        """Expose state for the console TUI (separate process on the VM console)."""
        path = (self.state.path.parent if self.state.path else None)
        while True:
            if path:
                data = {
                    "status": self.status, "detail": self.status_detail, "node_id": self.identity.node_id,
                    "pairing_code": self.identity.pairing_code, "node_name": self.state.node_name,
                    "controller": self.controller_url, "endpoints": self.runs.endpoint_count,
                    "runs": list(self.runs.runs), "runtime": self.runtime.kind, "updated": time.time(),
                    "version": __version__,
                }
                try:
                    path.mkdir(parents=True, exist_ok=True)
                    (path / "status.json").write_text(json.dumps(data))
                except OSError:
                    pass
            await asyncio.sleep(2)
