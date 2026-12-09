"""Run management on the node: deploy endpoints, start/stop flows, stream metrics.

Small runs execute inside the agent process (one thread + event loop per endpoint). Large runs are split
across worker processes (``otgen.agent.worker``, one per CPU core) so the Python GIL does not cap the
request rate: a single interpreter saturates at roughly one CPU core.
"""

from __future__ import annotations

import asyncio
import math
import os
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from otgen.agent.engine import EndpointWorker
from otgen.agent.metrics import MetricsCollector
from otgen.agent.runtime import EndpointHandle, EndpointRuntime, _ns_name
from otgen.core.logging import get_logger
from otgen.core.messages import (
    Deploy,
    DeployResult,
    KillAll,
    LogRecord,
    Metrics,
    Msg,
    RunStatus,
    Start,
    Stop,
    agent_message_adapter,
)

log = get_logger(__name__)

Send = Callable[[Msg], Awaitable[None]]

SHARD_THRESHOLD = int(os.environ.get("OTGEN_SHARD_THRESHOLD", "40"))
ENDPOINTS_PER_SHARD = int(os.environ.get("OTGEN_ENDPOINTS_PER_SHARD", "25"))
CREATE_CONCURRENCY = 8


@dataclass
class ActiveRun:
    run_id: str
    deploy: Deploy
    metrics: MetricsCollector = field(default_factory=MetricsCollector)
    handles: list[EndpointHandle] = field(default_factory=list)
    workers: list[EndpointWorker] = field(default_factory=list)
    started: bool = False
    shards: list[int] = field(default_factory=list)  # worker processes hosting this run (sharded mode)
    endpoint_total: int = 0


class Shard:
    """A worker process speaking the agent message protocol as JSON lines over stdin/stdout."""

    def __init__(self, index: int, forward: Send, runtime_kind: str) -> None:
        self.index = index
        self.runtime_kind = runtime_kind
        self.forward = forward
        self.proc: asyncio.subprocess.Process | None = None
        self.waiters: dict[tuple[str, str], asyncio.Future[Msg]] = {}
        self._reader: asyncio.Task[None] | None = None
        self._closing = False

    async def ensure_started(self) -> None:
        if self.proc and self.proc.returncode is None:
            return
        env = {**os.environ, "OTGEN_SHARDING": "off", "OTGEN_WORKER_INDEX": str(self.index),
               "OTGEN_RUNTIME": self.runtime_kind}
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "otgen.agent.worker", stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, env=env, limit=256 * 1024 * 1024)
        self._reader = asyncio.create_task(self._read())

    async def _read(self) -> None:
        assert self.proc and self.proc.stdout
        while line := await self.proc.stdout.readline():
            try:
                msg = agent_message_adapter.validate_json(line)
            except ValueError:
                continue
            key: tuple[str, str] | None = None
            if isinstance(msg, DeployResult):
                key = ("deploy", msg.run_id)
            elif isinstance(msg, RunStatus) and msg.state in ("stopped", "failed"):
                key = ("stop", msg.run_id)
            if key and key in self.waiters:
                fut = self.waiters.pop(key)
                if not fut.done():
                    fut.set_result(msg)
                continue
            if not isinstance(msg, RunStatus):  # run status is aggregated by the parent
                await self.forward(msg)
        if self._closing:
            log.debug("shard.stopped", index=self.index)
        else:
            log.warning("shard.exited", index=self.index, code=self.proc.returncode,
                        message="Worker process ended unexpectedly")

    async def request(self, msg: Msg, key: tuple[str, str] | None, timeout: float) -> Msg | None:
        assert self.proc and self.proc.stdin
        fut: asyncio.Future[Msg] | None = None
        if key:
            fut = asyncio.get_running_loop().create_future()
            self.waiters[key] = fut
        self.proc.stdin.write(msg.model_dump_json().encode() + b"\n")
        await self.proc.stdin.drain()
        if fut is None:
            return None
        try:
            return await asyncio.wait_for(fut, timeout)
        except TimeoutError:
            self.waiters.pop(key, None)  # type: ignore[arg-type]
            return None

    async def close(self) -> None:
        self._closing = True
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 10)
            except TimeoutError:
                self.proc.kill()


class RunManager:
    def __init__(self, runtime: EndpointRuntime, send: Send) -> None:
        self.runtime = runtime
        self.send = send
        self.runs: dict[str, ActiveRun] = {}
        self.shards: list[Shard] = []
        self.sharding = os.environ.get("OTGEN_SHARDING", "auto") != "off" and runtime.kind == "netns"
        self._loop: asyncio.AbstractEventLoop | None = None
        self._pump: asyncio.Task[None] | None = None
        # Every endpoint runs its own thread + event loop. A short GIL switch interval keeps hop latency low.
        sys.setswitchinterval(float(os.environ.get("OTGEN_SWITCH_INTERVAL", "0.0005")))

    @property
    def endpoint_count(self) -> int:
        return sum(r.endpoint_total or len(r.workers) for r in self.runs.values())

    def start_pump(self) -> None:
        self._loop = asyncio.get_running_loop()
        if self._pump is None or self._pump.done():
            self._pump = asyncio.create_task(self._metrics_pump())

    def emit_log(self, run_id: str | None) -> Callable[..., None]:
        def _emit(level: str, event: str, message: str, **fields: Any) -> None:
            getattr(log, level if level in ("info", "warning", "error", "debug") else "info")(
                event, message=message, run_id=run_id, **fields
            )
            record = LogRecord(run_id=run_id, level=level, event=event, message=message,
                               fields={k: str(v) for k, v in fields.items()})
            if self._loop:
                self._loop.call_soon_threadsafe(lambda: asyncio.ensure_future(self.send(record)))

        return _emit

    # ------------------------------------------------------------------------------------------ deploy
    async def deploy(self, msg: Deploy) -> None:
        existing = self.runs.get(msg.run_id)
        if existing:  # idempotent: re-deploy after reconnect
            await self.send(DeployResult(run_id=msg.run_id, ok=True,
                                         endpoints={e.device_id: "running" for e in existing.deploy.endpoints}))
            return
        if self.sharding and len(msg.endpoints) >= SHARD_THRESHOLD:
            await self._deploy_sharded(msg)
            return
        run = ActiveRun(run_id=msg.run_id, deploy=msg)
        self.runs[msg.run_id] = run
        statuses: dict[str, str] = {}
        emit = self.emit_log(msg.run_id)
        flows_by_source: dict[str, list[Any]] = {}
        for flow in msg.flows:
            flows_by_source.setdefault(flow.source_device_id, []).append(flow)
        sem = asyncio.Semaphore(CREATE_CONCURRENCY)

        async def create(i: int, ep: Any) -> None:
            async with sem:
                try:
                    handle = await asyncio.to_thread(self.runtime.create, ep, msg.run_id)
                except Exception as exc:
                    statuses[ep.device_id] = f"error: {exc}"
                    emit("error", "endpoint.create_failed", f"Cannot create endpoint '{ep.name}': {exc}",
                         device_id=ep.device_id)
                    return
            run.handles.append(handle)
            worker = EndpointWorker(self.runtime, handle, ep, flows_by_source.get(ep.device_id, []), run.metrics,
                                    msg.safety, emit, seed=i)
            worker.start()
            run.workers.append(worker)

        await asyncio.gather(*(create(i, ep) for i, ep in enumerate(msg.endpoints)))
        for worker in run.workers:
            await asyncio.to_thread(worker.ready.wait, 15)
            statuses[worker.ep.device_id] = f"error: {worker.error}" if worker.error else "running"
            if worker.error:
                emit("error", "endpoint.start_failed", f"Endpoint '{worker.ep.name}' failed: {worker.error}",
                     device_id=worker.ep.device_id)
        ok = all(s == "running" for s in statuses.values())
        log.info("run.deployed", run_id=msg.run_id, endpoints=len(run.workers), ok=ok)
        await self.send(DeployResult(run_id=msg.run_id, ok=ok, endpoints=statuses,
                                     error=None if ok else "Some endpoints failed to start"))

    async def _deploy_sharded(self, msg: Deploy) -> None:
        cores = os.cpu_count() or 1
        count = max(2, min(cores, math.ceil(len(msg.endpoints) / ENDPOINTS_PER_SHARD)))
        while len(self.shards) < count:
            self.shards.append(Shard(len(self.shards), self.send, self.runtime.kind))
        parts: list[list[Any]] = [[] for _ in range(count)]
        for i, ep in enumerate(msg.endpoints):
            parts[i % count].append(ep)
        run = ActiveRun(run_id=msg.run_id, deploy=msg, endpoint_total=len(msg.endpoints))
        self.runs[msg.run_id] = run

        async def deploy_part(idx: int, eps: list[Any]) -> DeployResult:
            shard = self.shards[idx]
            await shard.ensure_started()
            ids = {e.device_id for e in eps}
            sub = Deploy(run_id=msg.run_id, endpoints=eps, flows=[f for f in msg.flows if f.source_device_id in ids],
                         safety=msg.safety)
            result = await shard.request(sub, ("deploy", msg.run_id), timeout=300)
            if isinstance(result, DeployResult):
                return result
            return DeployResult(run_id=msg.run_id, ok=False, error=f"Worker {idx} did not answer",
                                endpoints={e.device_id: "error: worker did not answer" for e in eps})

        results = await asyncio.gather(*(deploy_part(i, p) for i, p in enumerate(parts) if p))
        run.shards = [i for i, p in enumerate(parts) if p]
        statuses = {k: v for r in results for k, v in r.endpoints.items()}
        ok = all(r.ok for r in results)
        log.info("run.deployed", run_id=msg.run_id, endpoints=len(msg.endpoints), workers=len(run.shards), ok=ok)
        await self.send(DeployResult(run_id=msg.run_id, ok=ok, endpoints=statuses,
                                     error=None if ok else "Some endpoints failed to start"))

    # ------------------------------------------------------------------------------------------ start/stop
    async def start(self, run_id: str, start_at: float | None) -> None:
        run = self.runs.get(run_id)
        if not run:
            await self.send(RunStatus(run_id=run_id, state="failed", detail="Run is not deployed on this node"))
            return
        if run.started:
            return
        run.started = True
        if run.shards:
            for idx in run.shards:
                await self.shards[idx].request(Start(run_id=run_id, start_at=start_at), None, 5)
            await self.send(RunStatus(run_id=run_id, state="running"))
            return
        delay = (start_at - time.time()) if start_at else 0
        if delay > 0:
            await asyncio.sleep(min(delay, 10))
        for w in run.workers:
            w.start_flows(start_at)
        await self.send(RunStatus(run_id=run_id, state="running"))

    async def stop(self, run_id: str, teardown: bool = True) -> None:
        run = self.runs.pop(run_id, None)
        if not run:
            await self.send(RunStatus(run_id=run_id, state="stopped"))
            return
        if run.shards:
            await asyncio.gather(*(self.shards[i].request(Stop(run_id=run_id, teardown=teardown), ("stop", run_id), 60)
                                   for i in run.shards))
            log.info("run.stopped", run_id=run_id)
            await self.send(RunStatus(run_id=run_id, state="stopped"))
            return
        for w in run.workers:
            w.stop_worker()
        for w in run.workers:
            await asyncio.to_thread(w.join, 10)
        flows, servers = run.metrics.flush(final=True)
        if flows or servers:
            await self.send(Metrics(run_id=run_id, flows=flows, servers=servers))
        if teardown:
            sem = asyncio.Semaphore(CREATE_CONCURRENCY)

            async def destroy(h: EndpointHandle) -> None:
                async with sem:
                    await asyncio.to_thread(self.runtime.destroy, h)

            await asyncio.gather(*(destroy(h) for h in run.handles))
        log.info("run.stopped", run_id=run_id)
        await self.send(RunStatus(run_id=run_id, state="stopped"))

    async def stop_all(self) -> None:
        for run_id in list(self.runs):
            await self.stop(run_id)
        for shard in self.shards:
            if shard.proc and shard.proc.returncode is None:
                await shard.request(KillAll(), None, 5)

    async def shutdown(self) -> None:
        await self.stop_all()
        for shard in self.shards:
            await shard.close()

    def handle_for(self, run_id: str | None, device_id: str | None) -> EndpointHandle | None:
        for run in self.runs.values():
            if run_id and run.run_id != run_id:
                continue
            for h in run.handles:
                if h.device_id == device_id:
                    return h
            if run.shards and device_id:  # endpoint lives in a worker process; namespaces are named predictably
                ep = next((e for e in run.deploy.endpoints if e.device_id == device_id), None)
                if ep:
                    return EndpointHandle(device_id=ep.device_id, ip=ep.ip, bind_ip=ep.ip, namespace=_ns_name(f"{run.run_id}:{ep.device_id}"),
                                          ifname="eth0", mac=ep.mac)
        return None

    async def _metrics_pump(self) -> None:
        while True:
            await asyncio.sleep(1.0)
            for run in list(self.runs.values()):
                if run.shards:
                    continue  # worker processes stream their own metrics
                flows, servers = run.metrics.flush()
                if flows or servers:
                    await self.send(Metrics(run_id=run.run_id, flows=flows, servers=servers))
