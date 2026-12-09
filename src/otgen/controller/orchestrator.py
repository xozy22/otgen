"""Run orchestration: validate, place, deploy, start, stop, recover."""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import insert, select

from otgen.controller.context import AppContext
from otgen.controller.db import (
    Attachment,
    DeviceProfile,
    ExternalEvent,
    FlowSample,
    LogEntry,
    Node,
    Run,
    Scenario,
    Segment,
    ServerSample,
    utcnow,
)
from otgen.controller.planner import AttachmentInfo, NodeInfo, Plan, SegmentInfo, build_plan
from otgen.core.logging import get_logger
from otgen.core.messages import Deploy, DeployResult, KillAll, LogRecord, Metrics, RunStatus, Start, Stop
from otgen.core.models import ScenarioSpec

log = get_logger(__name__)

ACTIVE_STATES = ("deploying", "running", "stopping")


class AlreadyRunning(Exception):
    pass


@dataclass
class RunTracker:
    run_id: str
    nodes: set[str]
    deploy_results: dict[str, DeployResult] = field(default_factory=dict)
    stopped: set[str] = field(default_factory=set)
    deployed: asyncio.Event = field(default_factory=asyncio.Event)
    all_stopped: asyncio.Event = field(default_factory=asyncio.Event)
    plan_messages: dict[str, Deploy] = field(default_factory=dict)
    start_at: float | None = None
    auto_stop: asyncio.Task[None] | None = None
    live: dict[str, dict[str, Any]] = field(default_factory=dict)  # flow_id -> running totals
    redeploy_attempts: dict[str, int] = field(default_factory=dict)  # node_id -> retries after a failed resume
    ignore_stop_ack: set[str] = field(default_factory=set)
    cancelled: bool = False  # stop requested while the run was still deploying  # nodes whose next "stopped" belongs to a redeploy


MAX_REDEPLOY_ATTEMPTS = 3
LATE_EVIDENCE_DELAY = 30.0  # seconds after a run until session-close logs of firewalls are in


class Orchestrator:
    def __init__(self, ctx: AppContext) -> None:
        self.ctx = ctx
        self.trackers: dict[str, RunTracker] = {}
        self._tasks: set[asyncio.Task[Any]] = set()

    def _spawn(self, coro: Any) -> None:
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    # ------------------------------------------------------------------ planning
    async def plan(self, spec: ScenarioSpec, seed: int, assume_online: bool = False,
                   exclude_run: str | None = None) -> Plan:
        async with self.ctx.db.sessionmaker() as s:
            segments = {
                x.id: SegmentInfo(x.id, x.name, x.cidr, x.gateway, x.vlan_id, x.pool_start, x.pool_end, x.zone_id)
                for x in (await s.execute(select(Segment))).scalars()
            }
            attachments = [AttachmentInfo(a.segment_id, a.node_id, a.interface, a.mode)
                           for a in (await s.execute(select(Attachment))).scalars()]
            nodes = {
                n.id: NodeInfo(n.id, n.name, assume_online or self.ctx.hub.online(n.id), n.capabilities.get("runtime", "netns"),
                               n.capabilities.get("protocols", []))
                for n in (await s.execute(select(Node).where(Node.status == "adopted"))).scalars()
            }
            vendors = {p.id: p.vendor for p in (await s.execute(select(DeviceProfile))).scalars()}
            used: set[str] = set()
            for r in (await s.execute(select(Run).where(Run.status.in_(ACTIVE_STATES)))).scalars():
                if r.id == exclude_run:
                    continue
                used |= {p.get("ip") for p in r.placement.values() if p.get("ip") and not p.get("external")}
        return build_plan(spec, segments, attachments, nodes, vendors, seed, self.ctx.settings.safety, used)

    # ------------------------------------------------------------------ lifecycle
    async def start_run(self, scenario_id: str | None, spec: ScenarioSpec | None, user: str,
                        name: str | None = None, duration_s: int | None = None,
                        schedule_id: str | None = None) -> tuple[Run | None, Plan]:
        async with self.ctx.db.sessionmaker() as s:
            if scenario_id:
                scenario = await s.get(Scenario, scenario_id)
                if scenario is None:
                    raise KeyError("Scenario not found")
                active = (await s.execute(select(Run).where(Run.scenario_id == scenario_id,
                                                            Run.status.in_(ACTIVE_STATES)))).scalars().first()
                if active is not None:
                    raise AlreadyRunning(f"This scenario is already running ('{active.name}'). Stop that run first.")
                spec = ScenarioSpec.model_validate(scenario.spec)
                name = name or scenario.name
        assert spec is not None
        seed = spec.seed if spec.seed is not None else random.randint(1, 2**31 - 1)
        plan = await self.plan(spec, seed)
        if not plan.ok:
            return None, plan
        duration = duration_s if duration_s is not None else spec.duration_s
        if duration is None and spec.phases:
            duration = sum(p.duration_s for p in spec.phases)
        async with self.ctx.db.sessionmaker() as s:
            run = Run(scenario_id=scenario_id, name=name or "Ad-hoc run", status="deploying",
                      spec=spec.model_dump(mode="json"), placement=plan.placement, seed=seed, created_by=user,
                      schedule_id=schedule_id,
                      summary={"issues": [i.as_dict() for i in plan.issues], "duration_s": duration})
            s.add(run)
            await s.commit()
            await s.refresh(run)
        tracker = RunTracker(run_id=run.id, nodes=plan.node_ids)
        self.trackers[run.id] = tracker
        safety = self.ctx.settings.safety
        for node_id in plan.node_ids:
            tracker.plan_messages[node_id] = Deploy(run_id=run.id, endpoints=plan.endpoints.get(node_id, []),
                                                    flows=plan.flows.get(node_id, []), safety=safety)
        self._publish_run(run)
        self._spawn(self._deploy_and_start(run.id, duration))
        return run, plan

    async def _deploy_and_start(self, run_id: str, duration: int | None) -> None:
        tracker = self.trackers[run_id]
        for node_id, msg in tracker.plan_messages.items():
            if not await self.ctx.hub.send(node_id, msg):
                tracker.deploy_results[node_id] = DeployResult(run_id=run_id, ok=False, error="Node is offline")
        if len(tracker.deploy_results) < len(tracker.nodes):
            try:
                await asyncio.wait_for(tracker.deployed.wait(), 60)
            except TimeoutError:
                pass
        if tracker.cancelled:  # stopped while deploying: stop_run takes care of the rest
            return
        failures = {n: r.error or "; ".join(f"{k}: {v}" for k, v in r.endpoints.items() if v != "running")
                    for n, r in tracker.deploy_results.items() if not r.ok}
        missing = tracker.nodes - set(tracker.deploy_results)
        for n in missing:
            failures[n] = "No answer from node within 60 s"
        if failures and len(failures) == len(tracker.nodes):
            # resolve names first: an `await` inside the join's generator would make it an async generator
            details = [f"{await self._node_name(n)}: {e}" for n, e in failures.items()]
            await self._finish(run_id, "failed", error="Deployment failed: " + "; ".join(details))
            for node_id in tracker.nodes:
                await self.ctx.hub.send(node_id, Stop(run_id=run_id))
            return
        tracker.start_at = time.time() + 1.0
        for node_id in tracker.nodes:
            await self.ctx.hub.send(node_id, Start(run_id=run_id, start_at=tracker.start_at))
        async with self.ctx.db.sessionmaker() as s:
            run = await s.get(Run, run_id)
            if run is None:
                return
            run.status = "running"
            run.started_at = datetime.fromtimestamp(tracker.start_at, UTC)
            if failures:
                run.summary = {**run.summary, "deploy_warnings": failures}
            await s.commit()
            self._publish_run(run)
        log.info("run.started", run_id=run_id, nodes=len(tracker.nodes))
        if duration:
            tracker.auto_stop = asyncio.create_task(self._auto_stop(run_id, duration))

    async def _auto_stop(self, run_id: str, duration: int) -> None:
        await asyncio.sleep(duration + 1)
        await self.stop_run(run_id, "Planned duration reached")

    async def stop_run(self, run_id: str, reason: str = "Stopped by user") -> None:
        async with self.ctx.db.sessionmaker() as s:
            run = await s.get(Run, run_id)
            if run is None or run.status not in ACTIVE_STATES:
                return
            run.status = "stopping"
            run.summary = {**run.summary, "stop_reason": reason}
            await s.commit()
            self._publish_run(run)
        tracker = self.trackers.get(run_id)
        if tracker:
            tracker.cancelled = True
            tracker.deployed.set()  # release a deployment that is still waiting for nodes
        nodes = tracker.nodes if tracker else {p["node_id"] for p in run.placement.values() if "node_id" in p}
        if tracker and tracker.auto_stop and asyncio.current_task() is not tracker.auto_stop:
            tracker.auto_stop.cancel()
        for node_id in nodes:
            if not await self.ctx.hub.send(node_id, Stop(run_id=run_id)) and tracker:
                tracker.stopped.add(node_id)
        if tracker and tracker.stopped >= tracker.nodes:
            tracker.all_stopped.set()
        if tracker:
            try:
                await asyncio.wait_for(tracker.all_stopped.wait(), 20)
            except TimeoutError:
                log.warning("run.stop_timeout", run_id=run_id)
        await self._finish(run_id, "completed")

    async def kill_all(self, user: str) -> int:
        count = 0
        for node_id in list(self.ctx.hub.links):
            if await self.ctx.hub.send(node_id, KillAll(reason=f"Emergency stop by {user}")):
                count += 1
        async with self.ctx.db.sessionmaker() as s:
            runs = (await s.execute(select(Run).where(Run.status.in_(ACTIVE_STATES)))).scalars().all()
            for run in runs:
                run.status = "aborted"
                run.ended_at = utcnow()
                run.summary = {**run.summary, "stop_reason": f"Emergency stop by {user}"}
                tracker = self.trackers.pop(run.id, None)
                if tracker and tracker.auto_stop:
                    tracker.auto_stop.cancel()
            await s.commit()
            for run in runs:
                self._publish_run(run)
        log.warning("run.kill_all", user=user, nodes=count)
        return count

    async def _finish(self, run_id: str, status: str, error: str | None = None) -> None:
        from otgen.controller.verdicts import evaluate_run

        async with self.ctx.db.sessionmaker() as s:
            run = await s.get(Run, run_id)
            if run is None:
                return
            if status == "completed":
                run.status = "evaluating"
                await s.commit()
                self._publish_run(run)
                try:
                    summary, verdicts = await evaluate_run(self.ctx, s, run)
                    run.summary = {**run.summary, **summary}
                    run.verdicts = verdicts
                except Exception as exc:
                    log.exception("run.evaluation_failed", run_id=run_id)
                    run.summary = {**run.summary, "evaluation_error": str(exc)}
            run.status = status
            run.error = error
            run.ended_at = utcnow()
            await s.commit()
            self._publish_run(run)
        self.trackers.pop(run_id, None)
        self._spawn(self._notify(run_id))
        if status == "completed":
            self._spawn(self._add_late_evidence(run_id))
        log.info("run.finished", run_id=run_id, status=status, error=error)

    async def _add_late_evidence(self, run_id: str, delay: float = LATE_EVIDENCE_DELAY) -> None:
        """Firewalls log a session when it closes - after the run. Re-evaluate once those logs are in."""
        from otgen.controller.verdicts import evaluate_run

        await asyncio.sleep(delay)
        try:
            async with self.ctx.db.sessionmaker() as s:
                run = await s.get(Run, run_id)
                if run is None or run.status != "completed" or not run.started_at:
                    return
                has_events = (await s.execute(select(ExternalEvent.id).where(
                    ExternalEvent.ts >= run.started_at).limit(1))).first()
                if not has_events:
                    return
                summary, verdicts = await evaluate_run(self.ctx, s, run)
                run.summary = {**run.summary, **summary}
                run.verdicts = verdicts
                await s.commit()
                self._publish_run(run)
                log.info("run.evidence_added", run_id=run_id)
        except Exception as exc:
            log.warning("run.late_evidence_failed", run_id=run_id, error=str(exc))

    async def _notify(self, run_id: str) -> None:
        try:
            from otgen.controller.notifications import notify_run_finished

            await notify_run_finished(self.ctx, run_id)
        except Exception as exc:
            log.warning("notification.failed", run_id=run_id, error=str(exc))

    # ------------------------------------------------------------------ agent events
    async def on_deploy_result(self, node_id: str, msg: DeployResult) -> None:
        tracker = self.trackers.get(msg.run_id)
        if tracker is None:
            return
        tracker.deploy_results[node_id] = msg
        if not msg.ok:
            await self._store_log(LogRecord(run_id=msg.run_id, level="error", event="run.deploy_failed",
                                            message=f"Deployment problem: {msg.error}",
                                            fields={"endpoints": str(msg.endpoints)}), node_id)
            if tracker.start_at is not None:  # a resume after a node restart failed: try again shortly
                attempts = tracker.redeploy_attempts.get(node_id, 0)
                if attempts < MAX_REDEPLOY_ATTEMPTS:
                    tracker.redeploy_attempts[node_id] = attempts + 1
                    self._spawn(self._redeploy(msg.run_id, node_id, delay=3 * (attempts + 1)))
        elif tracker.start_at is not None:
            tracker.redeploy_attempts.pop(node_id, None)
        if set(tracker.deploy_results) >= tracker.nodes:
            tracker.deployed.set()

    async def _redeploy(self, run_id: str, node_id: str, delay: float) -> None:
        await asyncio.sleep(delay)
        tracker = self.trackers.get(run_id)
        msg = tracker.plan_messages.get(node_id) if tracker else None
        if msg is None or not self.ctx.hub.online(node_id):
            return
        log.info("run.redeploy", run_id=run_id, node_id=node_id, attempt=tracker.redeploy_attempts.get(node_id))  # type: ignore[union-attr]
        tracker.ignore_stop_ack.add(node_id)  # type: ignore[union-attr]
        await self.ctx.hub.send(node_id, Stop(run_id=run_id, teardown=True))
        await self.ctx.hub.send(node_id, msg)
        await self.ctx.hub.send(node_id, Start(run_id=run_id, start_at=None))

    async def on_run_status(self, node_id: str, msg: RunStatus) -> None:
        tracker = self.trackers.get(msg.run_id)
        if tracker and msg.state == "stopped" and node_id in tracker.ignore_stop_ack:
            tracker.ignore_stop_ack.discard(node_id)
            return
        if tracker and msg.state == "stopped":
            tracker.stopped.add(node_id)
            if tracker.stopped >= tracker.nodes:
                tracker.all_stopped.set()

    async def on_metrics(self, node_id: str, msg: Metrics) -> None:
        async with self.ctx.db.sessionmaker() as s:
            if msg.flows:
                await s.execute(insert(FlowSample), [
                    {"run_id": msg.run_id, "flow_id": f.flow_id, "ts": f.ts, "sent": f.sent, "ok": f.ok,
                     "failed": f.failed, "errors": f.errors, "by_op": f.by_op, "lat_avg": f.lat_avg_ms,
                     "lat_p50": f.lat_p50_ms, "lat_p95": f.lat_p95_ms, "lat_max": f.lat_max_ms,
                     "last_error": f.last_error} for f in msg.flows])
            if msg.servers:
                await s.execute(insert(ServerSample), [
                    {"run_id": msg.run_id, "device_id": x.device_id, "ts": x.ts, "requests": x.requests,
                     "by_op": x.by_op, "by_source_op": x.by_source_op} for x in msg.servers])
            await s.commit()
        tracker = self.trackers.get(msg.run_id)
        if tracker:
            for f in msg.flows:
                live = tracker.live.setdefault(f.flow_id, {"sent": 0, "ok": 0, "failed": 0})
                live["sent"] += f.sent
                live["ok"] += f.ok
                live["failed"] += f.failed
                live["last_lat_ms"] = f.lat_avg_ms
                live["last_ts"] = f.ts
                if f.failed:
                    live["last_error"] = f.last_error or ", ".join(f.errors)
        self.ctx.bus.publish("metrics", {
            "run_id": msg.run_id,
            "flows": [f.model_dump(exclude_none=True) for f in msg.flows],
            "servers": [{"device_id": x.device_id, "ts": x.ts, "requests": x.requests} for x in msg.servers],
        })

    async def on_log(self, node_id: str | None, msg: LogRecord) -> None:
        await self._store_log(msg, node_id)

    async def _store_log(self, msg: LogRecord, node_id: str | None) -> None:
        async with self.ctx.db.sessionmaker() as s:
            entry = LogEntry(run_id=msg.run_id, node_id=node_id, level=msg.level, event=msg.event,
                             message=msg.message, fields=msg.fields)
            s.add(entry)
            await s.commit()
            self.ctx.bus.publish("log", {"id": entry.id, "ts": entry.ts.isoformat(), "run_id": msg.run_id,
                                         "node_id": node_id, "level": msg.level, "event": msg.event,
                                         "message": msg.message, "fields": msg.fields})

    async def reconcile_node(self, node_id: str, active_runs: list[str]) -> None:
        """After a (re)connect: resume runs the node lost and stop runs the controller no longer knows."""
        async with self.ctx.db.sessionmaker() as s:
            running = (await s.execute(select(Run).where(Run.status.in_(ACTIVE_STATES)))).scalars().all()
        known = {r.id for r in running}
        for run_id in active_runs:
            if run_id not in known:
                await self.ctx.hub.send(node_id, Stop(run_id=run_id))
        for run in running:
            tracker = self.trackers.get(run.id)
            if tracker is None or node_id not in tracker.nodes or run.id in active_runs:
                continue
            msg = tracker.plan_messages.get(node_id)
            if msg and run.status == "running":
                log.info("run.resume_on_node", run_id=run.id, node_id=node_id)
                await self.ctx.hub.send(node_id, msg)
                await self.ctx.hub.send(node_id, Start(run_id=run.id, start_at=None))

    async def recover_on_startup(self) -> None:
        """Rebuild trackers for runs that were active when the controller stopped."""
        async with self.ctx.db.sessionmaker() as s:
            runs = (await s.execute(select(Run).where(Run.status.in_(ACTIVE_STATES)))).scalars().all()
            for run in runs:
                if run.status == "deploying":
                    run.status = "failed"
                    run.error = "The controller restarted during deployment."
                    run.ended_at = utcnow()
                    continue
                spec = ScenarioSpec.model_validate(run.spec)
                for d in spec.devices:  # pin every device to where it actually runs
                    place = run.placement.get(d.id, {})
                    if place.get("node_id"):
                        d.node_id, d.ip, d.mac = place["node_id"], place.get("ip"), place.get("mac")
                # nodes are not connected yet right after a controller start; they reconnect within seconds
                plan = await self.plan(spec, run.seed, assume_online=True, exclude_run=run.id)
                nodes = plan.node_ids | {p["node_id"] for p in run.placement.values() if p.get("node_id")}
                tracker = RunTracker(run_id=run.id, nodes=nodes)
                tracker.start_at = run.started_at.timestamp() if run.started_at else None
                for node_id in plan.node_ids:
                    tracker.plan_messages[node_id] = Deploy(run_id=run.id, endpoints=plan.endpoints.get(node_id, []),
                                                            flows=plan.flows.get(node_id, []),
                                                            safety=self.ctx.settings.safety)
                self.trackers[run.id] = tracker
                if run.status == "stopping":
                    self._spawn(self.stop_run_force(run.id))
                elif run.summary.get("duration_s") and run.started_at:
                    started = run.started_at if run.started_at.tzinfo else run.started_at.replace(tzinfo=UTC)
                    remaining = run.summary["duration_s"] - (utcnow() - started).total_seconds()
                    tracker.auto_stop = asyncio.create_task(self._auto_stop(run.id, max(1, int(remaining))))
            await s.commit()

    async def stop_run_force(self, run_id: str) -> None:
        async with self.ctx.db.sessionmaker() as s:
            run = await s.get(Run, run_id)
            if run:
                run.status = "running"
                await s.commit()
        await self.stop_run(run_id, "Recovered after controller restart")

    def live(self, run_id: str) -> dict[str, Any]:
        tracker = self.trackers.get(run_id)
        return tracker.live if tracker else {}

    async def _node_name(self, node_id: str) -> str:
        async with self.ctx.db.sessionmaker() as s:
            node = await s.get(Node, node_id)
            return node.name if node else node_id

    def _publish_run(self, run: Run) -> None:
        self.ctx.bus.publish("run", run_to_dict(run))


def run_to_dict(run: Run) -> dict[str, Any]:
    return {
        "id": run.id, "scenario_id": run.scenario_id, "name": run.name, "status": run.status,
        "created_by": run.created_by, "created_at": run.created_at, "started_at": run.started_at,
        "ended_at": run.ended_at, "summary": run.summary, "verdicts": run.verdicts, "error": run.error,
        "seed": run.seed, "placement": run.placement, "schedule_id": run.schedule_id,
    }
