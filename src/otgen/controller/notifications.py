"""Notifications (webhook, Slack, Microsoft Teams) for run results and node events."""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy import select

from otgen.controller.context import AppContext
from otgen.controller.db import NotificationChannel, Run
from otgen.core.logging import get_logger

log = get_logger(__name__)


def _text(run: Run) -> str:
    counts = (run.verdicts or {}).get("counts", {})
    result = (run.summary or {}).get("result", run.status)
    parts = [f"otgen run '{run.name}' finished: {run.status.upper()} (result: {result})"]
    if counts:
        parts.append(", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    if run.error:
        parts.append(f"Error: {run.error}")
    return " | ".join(parts)


async def send(channel: NotificationChannel, event: str, text: str, data: dict[str, Any]) -> None:
    if channel.kind == "slack":
        payload: dict[str, Any] = {"text": text}
    elif channel.kind == "teams":
        payload = {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": text, "text": text}
    else:
        payload = {"event": event, "text": text, "data": data}
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.post(channel.url, json=payload)
        resp.raise_for_status()


async def notify(ctx: AppContext, event: str, text: str, data: dict[str, Any]) -> None:
    async with ctx.db.sessionmaker() as s:
        channels = (await s.execute(select(NotificationChannel).where(NotificationChannel.enabled.is_(True)))
                    ).scalars().all()
    for ch in channels:
        if ch.events and event not in ch.events:
            continue
        try:
            await send(ch, event, text, data)
        except Exception as exc:
            log.warning("notification.send_failed", channel=ch.name, error=str(exc))


async def notify_run_finished(ctx: AppContext, run_id: str) -> None:
    async with ctx.db.sessionmaker() as s:
        run = await s.get(Run, run_id)
    if run is None:
        return
    failed = run.status in ("failed", "aborted") or (run.summary or {}).get("result") == "fail"
    event = "run.failed" if failed else "run.completed"
    await notify(ctx, event, _text(run), {"run_id": run.id, "status": run.status, "summary": run.summary})
