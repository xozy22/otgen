"""Scheduled runs (cron expressions)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from croniter import croniter
from sqlalchemy import select

from otgen.controller.context import AppContext
from otgen.controller.db import Run, Schedule, utcnow
from otgen.core.logging import get_logger

log = get_logger(__name__)


def next_fire(cron: str, after: datetime) -> datetime:
    return croniter(cron, after).get_next(datetime)  # type: ignore[no-any-return]


async def scheduler_loop(ctx: AppContext) -> None:
    started = utcnow()
    while True:
        await asyncio.sleep(20)
        try:
            await _tick(ctx, started)
        except Exception as exc:
            log.warning("scheduler.tick_failed", error=str(exc))


async def _tick(ctx: AppContext, started: datetime) -> None:
    now = utcnow()
    async with ctx.db.sessionmaker() as s:
        schedules = (await s.execute(select(Schedule).where(Schedule.enabled.is_(True)))).scalars().all()
        for sch in schedules:
            last = sch.last_run_at or started
            last = last if last.tzinfo else last.replace(tzinfo=UTC)
            due = next_fire(sch.cron, last)
            if due.tzinfo is None:
                due = due.replace(tzinfo=UTC)
            if due > now:
                continue
            if sch.last_run_id:
                prev = await s.get(Run, sch.last_run_id)
                if prev and prev.status in ("deploying", "running", "stopping"):
                    log.info("scheduler.skipped_still_running", schedule=sch.name)
                    sch.last_run_at = now
                    continue
            try:
                run, plan = await ctx.orchestrator.start_run(sch.scenario_id, None, f"schedule:{sch.name}",
                                                             name=f"{sch.name} ({now:%Y-%m-%d %H:%M})",
                                                             duration_s=sch.duration_s, schedule_id=sch.id)
            except Exception as exc:  # e.g. the scenario is still running from a manual start
                log.warning("scheduler.run_not_started", schedule=sch.name, reason=str(exc))
                sch.last_run_at = now
                continue
            sch.last_run_at = now
            if run:
                sch.last_run_id = run.id
                log.info("scheduler.run_started", schedule=sch.name, run_id=run.id)
            else:
                log.warning("scheduler.run_not_startable", schedule=sch.name,
                            issues=[i.message for i in plan.issues if i.level == "error"])
        await s.commit()
