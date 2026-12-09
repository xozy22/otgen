"""PCAP replay library: upload captures, inspect TCP conversations, turn them into replay device profiles."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from typing import Any

from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from otgen.controller.api.deps import Ctx, Engineer, Session, Viewer
from otgen.controller.db import Capture, DeviceProfile, new_id, utcnow
from otgen.controller.replay import extract_conversations, summarize_for_listing
from otgen.controller.services import audit

router = APIRouter(prefix="/api/v1")


def _dir(ctx: Ctx) -> Any:
    path = ctx.config.data_dir / "pcap-library"
    path.mkdir(parents=True, exist_ok=True)
    return path


async def _import(ctx: Ctx, source: Any, name: str) -> dict[str, Any]:
    pcap_id = new_id()
    target = _dir(ctx) / f"{pcap_id}.pcap"
    await asyncio.to_thread(shutil.copyfile, source, target)
    try:
        convs = await asyncio.to_thread(extract_conversations, target)
    except Exception as exc:
        target.unlink(missing_ok=True)
        raise HTTPException(422, f"This file could not be read as a capture: {exc}") from exc
    meta = {"id": pcap_id, "name": name, "created_at": utcnow().isoformat(), "conversations": convs}
    (_dir(ctx) / f"{pcap_id}.json").write_text(json.dumps(meta))
    return {**meta, "conversations": summarize_for_listing(convs)}


def _load(ctx: Ctx, pcap_id: str) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{12}", pcap_id):
        raise HTTPException(404, "Capture not found.")
    path = _dir(ctx) / f"{pcap_id}.json"
    if not path.exists():
        raise HTTPException(404, "Capture not found.")
    data: dict[str, Any] = json.loads(path.read_text())
    return data


@router.get("/library/pcaps")
async def list_pcaps(ctx: Ctx, _: Viewer) -> list[dict[str, Any]]:
    out = []
    for path in sorted(_dir(ctx).glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        meta = json.loads(path.read_text())
        out.append({"id": meta["id"], "name": meta["name"], "created_at": meta["created_at"],
                    "conversations": len(meta["conversations"])})
    return out


@router.post("/library/pcaps")
async def upload_pcap(ctx: Ctx, p: Engineer, s: Session, file: UploadFile = File(...)) -> dict[str, Any]:
    tmp = _dir(ctx) / f"upload-{new_id()}"
    with tmp.open("wb") as fh:
        while chunk := await file.read(1024 * 1024):
            fh.write(chunk)
    try:
        result = await _import(ctx, tmp, file.filename or "capture.pcap")
    finally:
        tmp.unlink(missing_ok=True)
    await audit(s, p.username, "pcap.imported", result["name"], conversations=len(result["conversations"]))
    await s.commit()
    return result


@router.post("/captures/{capture_id}/to-library")
async def capture_to_library(capture_id: str, ctx: Ctx, p: Engineer, s: Session) -> dict[str, Any]:
    cap = await s.get(Capture, capture_id)
    if cap is None or not cap.path:
        raise HTTPException(404, "Capture file not available.")
    result = await _import(ctx, cap.path, f"Capture {cap.device_name or cap.id}")
    await audit(s, p.username, "pcap.imported", result["name"])
    await s.commit()
    return result


@router.get("/library/pcaps/{pcap_id}")
async def get_pcap(pcap_id: str, ctx: Ctx, _: Viewer) -> dict[str, Any]:
    meta = _load(ctx, pcap_id)
    return {**meta, "conversations": summarize_for_listing(meta["conversations"])}


@router.delete("/library/pcaps/{pcap_id}")
async def delete_pcap(pcap_id: str, ctx: Ctx, _: Engineer) -> dict[str, bool]:
    _load(ctx, pcap_id)
    for ext in ("json", "pcap"):
        (_dir(ctx) / f"{pcap_id}.{ext}").unlink(missing_ok=True)
    return {"ok": True}


class ProfileFromConversation(BaseModel):
    index: int
    name: str = Field(min_length=1, max_length=100)


@router.post("/library/pcaps/{pcap_id}/profile")
async def profile_from_conversation(pcap_id: str, body: ProfileFromConversation, ctx: Ctx, p: Engineer,
                                    s: Session) -> dict[str, Any]:
    meta = _load(ctx, pcap_id)
    conv = next((c for c in meta["conversations"] if c["index"] == body.index), None)
    if conv is None:
        raise HTTPException(404, "Conversation not found.")
    profile_id = "replay-" + re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:40] + "-" + new_id()[:4]
    profile = DeviceProfile(
        id=profile_id, name=body.name, vendor="", category="test", icon="target",
        description=f"Replays {conv['protocol']} conversation {conv['client']} -> {conv['server']} "
                    f"({conv['exchange_count']} exchanges) from '{meta['name']}'.",
        spec={"roles": [{"protocol": "replay", "role": "server",
                         "params": {"port": conv["port"], "exchanges": conv["exchanges"]}}], "tags": []},
        builtin=False)
    s.add(profile)
    await audit(s, p.username, "profile.created_from_pcap", profile_id)
    await s.commit()
    return {"id": profile_id, "name": body.name}
