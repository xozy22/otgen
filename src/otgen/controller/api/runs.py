"""Runs: start/stop, live state, metrics, logs, reports, comparison, packet captures."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from otgen import __version__
from otgen.controller.api.deps import Ctx, Operator, Session, Viewer
from otgen.controller.db import (
    Capture,
    DeviceProfile,
    FlowSample,
    LogEntry,
    Node,
    Run,
    Scenario,
    Segment,
    ServerSample,
    Zone,
)
from otgen.controller.orchestrator import AlreadyRunning, run_to_dict
from otgen.controller.reports import csv_report, html_report, junit_report
from otgen.controller.services import audit
from otgen.core import registry
from otgen.core.identity import verify_signature
from otgen.core.messages import CaptureStart
from otgen.core.models import ScenarioSpec

router = APIRouter(prefix="/api/v1")


class StartRun(BaseModel):
    scenario_id: str
    name: str | None = None
    duration_s: int | None = Field(default=None, ge=1)


@router.post("/runs")
async def start_run(body: StartRun, ctx: Ctx, p: Operator, s: Session) -> dict[str, Any]:
    try:
        run, plan = await ctx.orchestrator.start_run(body.scenario_id, None, p.username, body.name, body.duration_s)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except AlreadyRunning as exc:
        raise HTTPException(409, str(exc)) from exc
    if run is None:
        raise HTTPException(422, {"message": "The scenario cannot be started yet.",
                                  "issues": [i.as_dict() for i in plan.issues]})
    await audit(s, p.username, "run.started", run.name, run_id=run.id)
    await s.commit()
    return run_to_dict(run)


@router.get("/runs")
async def list_runs(_: Viewer, s: Session, limit: int = 100, scenario_id: str | None = None) -> list[dict[str, Any]]:
    q = select(Run).order_by(Run.created_at.desc()).limit(min(limit, 1000))
    if scenario_id:
        q = q.where(Run.scenario_id == scenario_id)
    out = []
    for r in (await s.execute(q)).scalars():
        d = run_to_dict(r)
        d.pop("placement", None)
        d["verdicts"] = {"counts": (r.verdicts or {}).get("counts", {})}
        out.append(d)
    return out


@router.get("/runs/{run_id}")
async def get_run(run_id: str, _: Viewer, s: Session) -> dict[str, Any]:
    run = await s.get(Run, run_id)
    if run is None:
        raise HTTPException(404, "Run not found.")
    d = run_to_dict(run)
    d["spec"] = run.spec
    return d


@router.post("/runs/{run_id}/stop")
async def stop_run(run_id: str, ctx: Ctx, p: Operator, s: Session) -> dict[str, bool]:
    run = await s.get(Run, run_id)
    if run is None:
        raise HTTPException(404, "Run not found.")
    import asyncio

    asyncio.create_task(ctx.orchestrator.stop_run(run_id, f"Stopped by {p.username}"))
    await audit(s, p.username, "run.stopped", run.name, run_id=run_id)
    await s.commit()
    return {"ok": True}


@router.post("/runs/{run_id}/reevaluate")
async def reevaluate(run_id: str, ctx: Ctx, _: Operator, s: Session) -> dict[str, Any]:
    from otgen.controller.verdicts import evaluate_run

    run = await s.get(Run, run_id)
    if run is None:
        raise HTTPException(404, "Run not found.")
    summary, verdicts = await evaluate_run(ctx, s, run)
    run.summary = {**run.summary, **summary}
    run.verdicts = verdicts
    await s.commit()
    return run_to_dict(run)


@router.delete("/runs/{run_id}")
async def delete_run(run_id: str, p: Operator, s: Session) -> dict[str, bool]:
    from sqlalchemy import delete

    run = await s.get(Run, run_id)
    if run is None:
        raise HTTPException(404, "Run not found.")
    if run.status in ("deploying", "running", "stopping"):
        raise HTTPException(409, "Stop the run before deleting it.")
    for model in (FlowSample, ServerSample):
        await s.execute(delete(model).where(model.run_id == run_id))
    await s.execute(delete(LogEntry).where(LogEntry.run_id == run_id))
    await s.delete(run)
    await audit(s, p.username, "run.deleted", run.name)
    await s.commit()
    return {"ok": True}


@router.get("/runs/{run_id}/live")
async def live(run_id: str, ctx: Ctx, _: Viewer, s: Session) -> dict[str, Any]:
    """Totals per flow (sent/ok/failed, recent latency) and per server device."""
    rows = (await s.execute(
        select(FlowSample.flow_id, func.sum(FlowSample.sent), func.sum(FlowSample.ok), func.sum(FlowSample.failed),
               func.max(FlowSample.ts)).where(FlowSample.run_id == run_id).group_by(FlowSample.flow_id))).all()
    flows = {r[0]: {"sent": r[1] or 0, "ok": r[2] or 0, "failed": r[3] or 0, "last_ts": r[4]} for r in rows}
    for flow_id, extra in ctx.orchestrator.live(run_id).items():
        flows.setdefault(flow_id, {}).update({k: v for k, v in extra.items() if k in ("last_lat_ms", "last_error")})
    srv = (await s.execute(select(ServerSample.device_id, func.sum(ServerSample.requests))
                           .where(ServerSample.run_id == run_id).group_by(ServerSample.device_id))).all()
    return {"flows": flows, "servers": {r[0]: {"requests": r[1] or 0} for r in srv}}


@router.get("/runs/{run_id}/timeseries")
async def timeseries(run_id: str, _: Viewer, s: Session, flow_id: str | None = None,
                     since: int = 0) -> list[dict[str, Any]]:
    """Per-second samples, aggregated over all flows unless ``flow_id`` is given."""
    if flow_id:
        rows = (await s.execute(select(FlowSample).where(FlowSample.run_id == run_id, FlowSample.flow_id == flow_id,
                                                         FlowSample.ts > since).order_by(FlowSample.ts))).scalars()
        return [{"ts": r.ts, "sent": r.sent, "ok": r.ok, "failed": r.failed, "lat_avg": r.lat_avg,
                 "lat_p95": r.lat_p95, "lat_max": r.lat_max, "errors": r.errors} for r in rows]
    agg = (await s.execute(
        select(FlowSample.ts, func.sum(FlowSample.sent), func.sum(FlowSample.ok), func.sum(FlowSample.failed),
               func.avg(FlowSample.lat_avg), func.max(FlowSample.lat_p95))
        .where(FlowSample.run_id == run_id, FlowSample.ts > since).group_by(FlowSample.ts)
        .order_by(FlowSample.ts))).all()
    return [{"ts": r[0], "sent": r[1], "ok": r[2], "failed": r[3], "lat_avg": r[4], "lat_p95": r[5]} for r in agg]


@router.get("/logs")
async def logs(_: Viewer, s: Session, run_id: str | None = None, level: str | None = None,
               q: str | None = None, limit: int = 300, before_id: int | None = None) -> list[dict[str, Any]]:
    query = select(LogEntry).order_by(LogEntry.id.desc()).limit(min(limit, 2000))
    if run_id:
        query = query.where(LogEntry.run_id == run_id)
    if level:
        query = query.where(LogEntry.level.in_(level.split(",")))
    if q:
        query = query.where(LogEntry.message.ilike(f"%{q}%"))
    if before_id:
        query = query.where(LogEntry.id < before_id)
    return [{"id": e.id, "ts": e.ts, "run_id": e.run_id, "node_id": e.node_id, "level": e.level,
             "event": e.event, "message": e.message, "fields": e.fields}
            for e in (await s.execute(query)).scalars()]


# ------------------------------------------------------------------------------------------- reports
async def _report_context(s: Any, run: Run) -> dict[str, Any]:
    scenario = await s.get(Scenario, run.scenario_id) if run.scenario_id else None
    return {
        "scenario_description": scenario.description if scenario else "",
        "segments": [{"id": x.id, "name": x.name, "zone_id": x.zone_id, "vlan_id": x.vlan_id, "cidr": x.cidr}
                     for x in (await s.execute(select(Segment))).scalars()],
        "zones": [{"id": z.id, "name": z.name, "color": z.color, "description": z.description}
                  for z in (await s.execute(select(Zone))).scalars()],
        "profiles": {p.id: {"name": p.name, "vendor": p.vendor}
                     for p in (await s.execute(select(DeviceProfile))).scalars()},
        "plugins": registry.plugins(),
    }


@router.get("/runs/{run_id}/report.{fmt}")
async def report(run_id: str, fmt: str, _: Viewer, s: Session, title: str = "", customer: str = "",
                 firewall: str = "", prepared_by: str = "") -> Response:
    run = await s.get(Run, run_id)
    if run is None:
        raise HTTPException(404, "Run not found.")
    data = run_to_dict(run)
    name = f"otgen-run-{run.id}"
    if fmt == "html":
        meta = {"title": title[:120], "customer": customer[:120], "firewall": firewall[:120],
                "prepared_by": prepared_by[:120]}
        html = html_report(data, __version__, spec=run.spec, meta=meta, **await _report_context(s, run))
        return Response(html, media_type="text/html")
    if fmt == "json":
        body = json.dumps({**data, "spec": run.spec}, default=str, indent=2)
        return Response(body, media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    if fmt == "xml":
        return Response(junit_report(data), media_type="application/xml",
                        headers={"Content-Disposition": f'attachment; filename="{name}-junit.xml"'})
    if fmt == "csv":
        return Response(csv_report(data), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
    raise HTTPException(400, "Format must be html, json, xml (JUnit) or csv.")


@router.get("/compare")
async def compare(a: str, b: str, _: Viewer, s: Session) -> dict[str, Any]:
    ra, rb = await s.get(Run, a), await s.get(Run, b)
    if ra is None or rb is None:
        raise HTTPException(404, "Run not found.")
    fa = {f["flow_id"]: f for f in (ra.verdicts or {}).get("flows", [])}
    fb = {f["flow_id"]: f for f in (rb.verdicts or {}).get("flows", [])}
    rows = []
    for fid in sorted(set(fa) | set(fb), key=lambda x: (fa.get(x) or fb.get(x) or {}).get("name", "")):
        x, y = fa.get(fid), fb.get(fid)
        change = "unchanged"
        if x and not y:
            change = "removed"
        elif y and not x:
            change = "added"
        elif x and y and x["status"] != y["status"]:
            change = "regressed" if y["status"] == "fail" else ("fixed" if x["status"] == "fail" else "changed")
        elif x and y and x["actual"] != y["actual"]:
            change = "changed"

        def lat(f: dict[str, Any] | None) -> Any:
            return f["metrics"].get("latency_avg_ms") if f else None

        rows.append({"flow_id": fid, "name": (y or x or {}).get("name"), "protocol": (y or x or {}).get("protocol"),
                     "a": {"status": x["status"], "actual": x["actual"], "latency_avg_ms": lat(x)} if x else None,
                     "b": {"status": y["status"], "actual": y["actual"], "latency_avg_ms": lat(y)} if y else None,
                     "change": change})
    snap_changed = (ra.infra_snapshot or {}) != (rb.infra_snapshot or {}) and bool(ra.infra_snapshot or rb.infra_snapshot)
    return {"a": run_to_dict(ra), "b": run_to_dict(rb), "rows": rows, "infra_changed": snap_changed}


# ------------------------------------------------------------------------------------------- captures
class CaptureRequest(BaseModel):
    run_id: str | None = None
    device_id: str | None = None
    node_id: str | None = None
    interface: str | None = None
    bpf_filter: str = ""
    duration_s: int = Field(default=30, ge=1, le=3600)


def _capture(c: Capture) -> dict[str, Any]:
    return {"id": c.id, "run_id": c.run_id, "node_id": c.node_id, "device_id": c.device_id,
            "device_name": c.device_name, "interface": c.interface, "bpf_filter": c.bpf_filter,
            "duration_s": c.duration_s, "status": c.status, "detail": c.detail, "size_bytes": c.size_bytes,
            "summary": c.summary, "reason": c.reason, "created_at": c.created_at}


@router.post("/captures")
async def start_capture(body: CaptureRequest, request: Request, ctx: Ctx, p: Operator, s: Session) -> dict[str, Any]:
    node_id = body.node_id
    device_name = ""
    if body.run_id and body.device_id:
        run = await s.get(Run, body.run_id)
        if run is None:
            raise HTTPException(404, "Run not found.")
        place = run.placement.get(body.device_id)
        if not place or "node_id" not in place:
            raise HTTPException(400, "This device is not running on a node.")
        node_id = place["node_id"]
        spec = ScenarioSpec.model_validate(run.spec)
        dev = spec.device(body.device_id)
        device_name = dev.name if dev else ""
    if not node_id or not ctx.hub.online(node_id):
        raise HTTPException(409, "The node is not online.")
    cap = Capture(run_id=body.run_id, node_id=node_id, device_id=body.device_id, device_name=device_name,
                  interface=body.interface, bpf_filter=body.bpf_filter, duration_s=body.duration_s)
    s.add(cap)
    await s.commit()
    base = ctx.settings.get("controller_address") or str(request.base_url).rstrip("/")
    await ctx.hub.send(node_id, CaptureStart(capture_id=cap.id, run_id=body.run_id, device_id=body.device_id,
                                             interface=body.interface, bpf_filter=body.bpf_filter,
                                             duration_s=body.duration_s,
                                             upload_url=f"{base.rstrip('/')}/api/v1/captures/{cap.id}/upload"))
    await audit(s, p.username, "capture.started", cap.id)
    await s.commit()
    return _capture(cap)


@router.get("/captures")
async def list_captures(_: Viewer, s: Session, run_id: str | None = None) -> list[dict[str, Any]]:
    q = select(Capture).order_by(Capture.created_at.desc()).limit(500)
    if run_id:
        q = q.where(Capture.run_id == run_id)
    return [_capture(c) for c in (await s.execute(q)).scalars()]


@router.post("/captures/{capture_id}/upload")
async def upload_capture(capture_id: str, request: Request, ctx: Ctx, s: Session,
                         file: UploadFile = File(...)) -> dict[str, bool]:
    cap = await s.get(Capture, capture_id)
    if cap is None:
        raise HTTPException(404, "Capture not found.")
    node = await s.get(Node, request.headers.get("x-node-id", ""))
    if node is None or node.id != cap.node_id or not verify_signature(
            node.public_key, capture_id, request.headers.get("x-signature", "")):
        raise HTTPException(403, "Invalid node signature.")
    ctx.config.captures_dir.mkdir(parents=True, exist_ok=True)
    path = ctx.config.captures_dir / f"{capture_id}.pcap"
    with path.open("wb") as fh:
        while chunk := await file.read(1024 * 1024):
            fh.write(chunk)
    cap.path = str(path)
    cap.size_bytes = path.stat().st_size
    cap.status = "done"
    try:
        from otgen.controller.pcap import summarize

        cap.summary = summarize(path)
    except Exception as exc:
        cap.summary = {"error": str(exc)}
    await s.commit()
    ctx.bus.publish("capture", _capture(cap))
    return {"ok": True}


@router.get("/captures/{capture_id}/download")
async def download_capture(capture_id: str, _: Viewer, s: Session) -> FileResponse:
    cap = await s.get(Capture, capture_id)
    if cap is None or not cap.path:
        raise HTTPException(404, "Capture file not available.")
    name = f"otgen-{cap.device_name or cap.node_id}-{cap.id}.pcap"
    return FileResponse(cap.path, media_type="application/vnd.tcpdump.pcap", filename=name)


@router.delete("/captures/{capture_id}")
async def delete_capture(capture_id: str, _: Operator, s: Session) -> dict[str, bool]:
    import os

    cap = await s.get(Capture, capture_id)
    if cap:
        if cap.path and os.path.exists(cap.path):
            os.unlink(cap.path)
        await s.delete(cap)
        await s.commit()
    return {"ok": True}
