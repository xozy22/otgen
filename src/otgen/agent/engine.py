"""Endpoint execution engine.

Each endpoint runs in its own thread with its own asyncio event loop. In the netns runtime the thread joins
the endpoint's network namespace first, so all sockets created by protocol roles live there.
"""

from __future__ import annotations

import asyncio
import gc
import ipaddress
import random
import threading
import time
from collections.abc import Callable
from typing import Any

from otgen.agent.metrics import MetricsCollector
from otgen.agent.runtime import EndpointHandle, EndpointRuntime
from otgen.core import registry
from otgen.core.generators import TagStore
from otgen.core.logging import get_logger
from otgen.core.models import EndpointDeploy, FlowDeploy, OperationResult, OperationStep, SafetyPolicy
from otgen.core.net import ip_in_cidrs
from otgen.core.plugin import ClientSession, EndpointContext, ServerRole

log = get_logger(__name__)

LogFn = Callable[..., None]


class FlowRunner:
    """Executes one flow (connection) according to its traffic pattern."""

    def __init__(self, flow: FlowDeploy, session: ClientSession, metrics: MetricsCollector,
                 safety: SafetyPolicy, emit_log: LogFn) -> None:
        self.flow = flow
        self.session = session
        self.metrics = metrics
        self.rng = random.Random(flow.seed)
        self.min_gap = 1.0 / max(1, safety.max_pps_per_flow)
        self.emit_log = emit_log
        self._last_send = 0.0
        self._consecutive_failures = 0

    def _steps(self) -> list[OperationStep]:
        ops = self.flow.pattern.operations
        if not ops:
            plugin = registry.get(self.flow.protocol)
            default = next((o for o in plugin.operations if o.category.value == "read"), plugin.operations[0])
            ops = [OperationStep(op=default.name)]
        if self.flow.pattern.order == "random":
            return [self.rng.choices(ops, weights=[max(o.weight, 0.0001) for o in ops])[0]]
        return list(ops)

    def _next_delay(self) -> float:
        p = self.flow.pattern
        if p.type == "poisson":
            return self.rng.expovariate(p.rate_per_min / 60.0)
        jitter = self.rng.gauss(0, p.jitter_ms) / 1000 if p.jitter_ms else 0.0
        return max(0.0, p.interval_ms / 1000 + jitter)

    def _active(self, elapsed: float) -> bool:
        windows = self.flow.active_windows
        return not windows or any(start <= elapsed < end for start, end in windows)

    async def _execute(self, step: OperationStep) -> None:
        gap = self._last_send + self.min_gap - time.monotonic()
        if gap > 0:
            await asyncio.sleep(gap)
        self._last_send = time.monotonic()
        if self.flow.pattern.reconnect_each:
            await self.session.close()
        try:
            result = await asyncio.wait_for(self.session.execute(step), self.flow.pattern.timeout_ms / 1000 + 2)
        except Exception as exc:  # defensive: plugins should return results instead of raising
            from otgen.core.plugin import classify_error

            result = OperationResult(ok=False, error=classify_error(exc), detail=str(exc)[:300])
        self.metrics.record(self.flow.flow_id, step.op, result)
        if result.ok:
            if self._consecutive_failures >= 3:
                self.emit_log("info", "flow.recovered", f"Flow '{self.flow.name}' is working again",
                              flow_id=self.flow.flow_id)
            self._consecutive_failures = 0
        else:
            self._consecutive_failures += 1
            if self._consecutive_failures == 3:
                self.emit_log("warning", "flow.failing",
                              f"Flow '{self.flow.name}' fails repeatedly: {result.error} {result.detail or ''}",
                              flow_id=self.flow.flow_id, error=result.error)

    async def run(self, stop: asyncio.Event, started_at: float) -> None:
        p = self.flow.pattern
        if p.start_delay_ms:
            if await _wait(stop, p.start_delay_ms / 1000):
                return
        loop = asyncio.get_running_loop()
        next_at = loop.time()
        try:
            while not stop.is_set():
                if not self._active(time.time() - started_at):
                    if await _wait(stop, 0.25):
                        break
                    next_at = loop.time()
                    continue
                count = p.burst_size if p.type == "burst" else 1
                for _ in range(count):
                    for step in self._steps():
                        if stop.is_set():
                            break
                        await self._execute(step)
                if p.type == "once":
                    break
                if p.type == "cyclic" or p.type == "burst":
                    next_at += self._next_delay()
                    delay = next_at - loop.time()
                    if delay < -1.0:  # fell behind: do not try to catch up with a storm of requests
                        next_at = loop.time()
                        delay = 0
                else:
                    delay = self._next_delay()
                if await _wait(stop, max(0.0, delay)):
                    break
        finally:
            await self.session.close()


async def _wait(event: asyncio.Event, timeout: float) -> bool:
    """Sleep up to ``timeout``; returns True when ``event`` was set."""
    try:
        await asyncio.wait_for(event.wait(), timeout)
        return True
    except TimeoutError:
        return False


class EndpointWorker(threading.Thread):
    """Runs the servers and outgoing flows of one endpoint."""

    def __init__(self, runtime: EndpointRuntime, handle: EndpointHandle, ep: EndpointDeploy,
                 flows: list[FlowDeploy], metrics: MetricsCollector, safety: SafetyPolicy,
                 emit_log: LogFn, seed: int) -> None:
        super().__init__(name=f"endpoint-{ep.name}", daemon=True)
        self.runtime = runtime
        self.handle = handle
        self.ep = ep
        self.flows = flows
        self.metrics = metrics
        self.safety = safety
        self.emit_log = emit_log
        self.seed = seed
        self.loop: asyncio.AbstractEventLoop | None = None
        self.ready = threading.Event()
        self.error: str | None = None
        self._halt_evt: asyncio.Event | None = None
        self._go_evt: asyncio.Event | None = None
        self.started_at = time.time()

    # -- called from the agent's main thread ---------------------------------------------------------
    def start_flows(self, start_at: float | None) -> None:
        if self.loop and self._go_evt:
            self.started_at = start_at or time.time()
            self.loop.call_soon_threadsafe(self._go_evt.set)

    def stop_worker(self) -> None:
        if self.loop and self._halt_evt:
            self.loop.call_soon_threadsafe(self._halt_evt.set)

    # -- endpoint thread ------------------------------------------------------------------------------
    def run(self) -> None:
        try:
            self.runtime.enter(self.handle)
        except Exception as exc:
            self.error = f"Cannot enter endpoint namespace: {exc}"
            self.ready.set()
            return
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._main())
        except Exception as exc:
            self.error = str(exc)
            log.exception("endpoint.crashed", device=self.ep.name)
        finally:
            self.ready.set()
            self._close_loop()

    def _close_loop(self) -> None:
        """Cancel what is left (e.g. handlers of client connections) so their sockets close now, inside this
        thread, instead of whenever the garbage collector finds them - they would keep the namespace alive."""
        assert self.loop
        try:
            pending = [t for t in asyncio.all_tasks(self.loop) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                self.loop.run_until_complete(asyncio.wait(pending, timeout=2))
            self.loop.run_until_complete(self.loop.shutdown_asyncgens())
        except Exception as exc:
            log.warning("endpoint.close_failed", device=self.ep.name, error=str(exc))
        finally:
            self.loop.close()
            gc.collect()

    def _ctx(self, tags: TagStore, protocol: str | None = None) -> EndpointContext:
        # server observations carry the protocol ("modbus:read_holding_registers"), so a device offering several
        # services never mixes them up in the verdicts (operation names like "get" or "read" repeat across protocols)
        def observe(op: str, src: str) -> None:
            self.metrics.observe(self.ep.device_id, f"{protocol}:{op}" if protocol else op, src)

        def ctx_log(level: str, event: str, message: str, **fields: Any) -> None:
            self.emit_log(level, event, message, device_id=self.ep.device_id, **fields)

        return EndpointContext(device_id=self.ep.device_id, name=self.ep.name, ip=self.ep.ip, tags=tags,
                               observe=observe, log=ctx_log, bind_ip=self.handle.bind_ip, mac=self.handle.mac,
                               interface=self.handle.ifname)

    async def _tick_tags(self, tags: TagStore, stop: asyncio.Event) -> None:
        while not stop.is_set():
            tags.tick()
            if await _wait(stop, 0.2):
                return

    async def _main(self) -> None:
        self._halt_evt = asyncio.Event()
        self._go_evt = asyncio.Event()
        tags = TagStore(self.ep.tags, seed=self.seed)
        ctx = self._ctx(tags)
        servers: list[ServerRole] = []
        tick = asyncio.create_task(self._tick_tags(tags, self._halt_evt))
        try:
            for role in self.ep.roles:
                if role.role != "server":
                    continue
                plugin = registry.get(role.protocol)
                server = plugin.create_server(self._ctx(tags, role.protocol), role.params)
                await server.start()
                servers.append(server)
        except Exception as exc:
            self.error = f"Failed to start {role.protocol} server: {exc}"
            self.ready.set()
            self._halt_evt.set()
            await tick
            for s in servers:
                await s.stop()
            return
        self.ready.set()

        runners: list[FlowRunner] = []
        for flow in self.flows:
            if not ip_in_cidrs(flow.target_ip, self.safety.allowed_cidrs):
                self.emit_log("error", "flow.blocked_by_safety",
                              f"Flow '{flow.name}' targets {flow.target_ip}, which is outside the allowed ranges",
                              flow_id=flow.flow_id)
                continue
            try:
                plugin = registry.get(flow.protocol)
                runners.append(FlowRunner(flow, plugin.create_client(ctx, flow), self.metrics, self.safety,
                                          self.emit_log))
            except Exception as exc:
                self.emit_log("error", "flow.create_failed", f"Cannot create flow '{flow.name}': {exc}",
                              flow_id=flow.flow_id)

        go = asyncio.create_task(self._go_evt.wait())
        halt = asyncio.create_task(self._halt_evt.wait())
        await asyncio.wait({go, halt}, return_when=asyncio.FIRST_COMPLETED)
        go.cancel()
        tasks = []
        if not self._halt_evt.is_set():
            tasks = [asyncio.create_task(r.run(self._halt_evt, self.started_at)) for r in runners]
        await halt
        if tasks:
            await asyncio.wait(tasks, timeout=5)
        for s in servers:
            # Python 3.12+ Server.wait_closed() waits for every open client connection: drop them first
            srv = getattr(s, "_server", None)
            if srv is not None and hasattr(srv, "close_clients"):
                srv.close_clients()
            try:
                await asyncio.wait_for(s.stop(), 5)
            except Exception as exc:
                log.warning("server.stop_failed", device=self.ep.name, error=str(exc))
        await tick


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
