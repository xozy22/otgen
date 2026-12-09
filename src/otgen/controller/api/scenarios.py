"""Device profiles, templates and scenarios (incl. validation preview, versions, import/export)."""

from __future__ import annotations

import copy
import json
from typing import Any

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select

from otgen.controller.api.deps import Ctx, Engineer, Session, Viewer
from otgen.controller.db import DeviceProfile, Scenario, ScenarioVersion, utcnow
from otgen.controller.library import TEMPLATES
from otgen.controller.services import audit
from otgen.core import registry
from otgen.core.models import (
    ConnectionSpec,
    DeviceSpec,
    Expectation,
    Position,
    ScenarioSpec,
    TrafficPattern,
    short_id,
)

router = APIRouter(prefix="/api/v1")


# ------------------------------------------------------------------------------------------- profiles
class ProfileIn(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str
    vendor: str = ""
    category: str = "controller"
    icon: str = "cpu"
    description: str = ""
    spec: dict[str, Any] = Field(default_factory=dict)


def _profile(p: DeviceProfile) -> dict[str, Any]:
    available = registry.plugins()
    roles = p.spec.get("roles", [])
    return {"id": p.id, "name": p.name, "vendor": p.vendor, "category": p.category, "icon": p.icon,
            "description": p.description, "spec": p.spec, "builtin": p.builtin,
            "available": all(r.get("protocol") in available for r in roles)}


@router.get("/profiles")
async def list_profiles(_: Viewer, s: Session) -> list[dict[str, Any]]:
    rows = (await s.execute(select(DeviceProfile).order_by(DeviceProfile.category, DeviceProfile.name))).scalars()
    return [_profile(p) for p in rows]


@router.post("/profiles")
async def create_profile(body: ProfileIn, p: Engineer, s: Session) -> dict[str, Any]:
    if await s.get(DeviceProfile, body.id):
        raise HTTPException(409, "A profile with this ID already exists.")
    _validate_profile_spec(body.spec)
    row = DeviceProfile(**body.model_dump(), builtin=False)
    s.add(row)
    await audit(s, p.username, "profile.created", body.id)
    await s.commit()
    return _profile(row)


@router.put("/profiles/{profile_id}")
async def update_profile(profile_id: str, body: ProfileIn, p: Engineer, s: Session) -> dict[str, Any]:
    row = await s.get(DeviceProfile, profile_id)
    if row is None:
        raise HTTPException(404, "Profile not found.")
    _validate_profile_spec(body.spec)
    for k, v in body.model_dump(exclude={"id"}).items():
        setattr(row, k, v)
    row.builtin = False
    await audit(s, p.username, "profile.updated", profile_id)
    await s.commit()
    return _profile(row)


@router.delete("/profiles/{profile_id}")
async def delete_profile(profile_id: str, p: Engineer, s: Session) -> dict[str, bool]:
    row = await s.get(DeviceProfile, profile_id)
    if row:
        await s.delete(row)
        await audit(s, p.username, "profile.deleted", profile_id)
        await s.commit()
    return {"ok": True}


def _validate_profile_spec(spec: dict[str, Any]) -> None:
    try:
        DeviceSpec(name="x", roles=spec.get("roles", []), tags=spec.get("tags", []))
    except ValidationError as exc:
        raise HTTPException(422, f"Invalid profile: {exc.errors()[0]['msg']}") from exc


# ------------------------------------------------------------------------------------------- templates
@router.get("/templates")
async def list_templates(_: Viewer) -> list[dict[str, Any]]:
    return [{k: t[k] for k in ("id", "name", "description", "segments")} | {"devices": len(t["devices"]),
            "connections": len(t["connections"])} for t in TEMPLATES]


class FromTemplate(BaseModel):
    template_id: str
    name: str | None = None
    segment_map: dict[str, str] = Field(default_factory=dict)


@router.post("/scenarios/from-template")
async def from_template(body: FromTemplate, p: Engineer, s: Session) -> dict[str, Any]:
    tpl = next((t for t in TEMPLATES if t["id"] == body.template_id), None)
    if tpl is None:
        raise HTTPException(404, "Template not found.")
    profiles = {x.id: x for x in (await s.execute(select(DeviceProfile))).scalars()}
    ref_to_id: dict[str, str] = {}
    devices: list[DeviceSpec] = []
    for d in tpl["devices"]:
        prof = profiles.get(d["profile"])
        pspec = copy.deepcopy(prof.spec) if prof else {"roles": [], "tags": []}
        dev = DeviceSpec(name=d["name"], profile=d["profile"], segment_id=body.segment_map.get(d["segment"]),
                         roles=pspec.get("roles", []), tags=pspec.get("tags", []),
                         position=Position(x=d.get("x", 0), y=d.get("y", 0)))
        ref_to_id[d["ref"]] = dev.id
        devices.append(dev)
    plugins = registry.plugins()
    conns: list[ConnectionSpec] = []
    for c in tpl["connections"]:
        plugin = plugins.get(c["protocol"])
        if plugin is None:
            continue
        preset = next((x for x in plugin.presets if x.key == c.get("preset")), None)
        pattern = preset.pattern if preset else TrafficPattern()
        conns.append(ConnectionSpec(source=ref_to_id[c["source"]], target=ref_to_id[c["target"]],
                                    protocol=c["protocol"], preset=c.get("preset"), pattern=pattern,
                                    name=c.get("name", ""), target_port=c.get("target_port"),
                                    expect=Expectation.model_validate(c["expect"]) if c.get("expect") else None))
    spec = ScenarioSpec(devices=devices, connections=conns)
    row = Scenario(name=body.name or tpl["name"], description=tpl["description"], spec=spec.model_dump(mode="json"))
    s.add(row)
    await s.flush()
    s.add(ScenarioVersion(scenario_id=row.id, version=1, spec=row.spec, author=p.username))
    await audit(s, p.username, "scenario.created", row.name, template=body.template_id)
    await s.commit()
    return _scenario(row)


# ------------------------------------------------------------------------------------------- scenarios
class ScenarioIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    spec: ScenarioSpec = Field(default_factory=ScenarioSpec)


def _scenario(row: Scenario, full: bool = True) -> dict[str, Any]:
    data = {"id": row.id, "name": row.name, "description": row.description, "version": row.version,
            "created_at": row.created_at, "updated_at": row.updated_at,
            "devices": len(row.spec.get("devices", [])), "connections": len(row.spec.get("connections", []))}
    if full:
        data["spec"] = row.spec
    return data


@router.get("/scenarios")
async def list_scenarios(_: Viewer, s: Session) -> list[dict[str, Any]]:
    rows = (await s.execute(select(Scenario).order_by(Scenario.updated_at.desc()))).scalars()
    return [_scenario(r, full=False) for r in rows]


@router.post("/scenarios")
async def create_scenario(body: ScenarioIn, p: Engineer, s: Session) -> dict[str, Any]:
    row = Scenario(name=body.name, description=body.description, spec=body.spec.model_dump(mode="json"))
    s.add(row)
    await s.flush()
    s.add(ScenarioVersion(scenario_id=row.id, version=1, spec=row.spec, author=p.username))
    await audit(s, p.username, "scenario.created", row.name)
    await s.commit()
    return _scenario(row)


@router.get("/scenarios/{scenario_id}")
async def get_scenario(scenario_id: str, _: Viewer, s: Session) -> dict[str, Any]:
    row = await s.get(Scenario, scenario_id)
    if row is None:
        raise HTTPException(404, "Scenario not found.")
    return _scenario(row)


@router.put("/scenarios/{scenario_id}")
async def update_scenario(scenario_id: str, body: ScenarioIn, p: Engineer, s: Session) -> dict[str, Any]:
    row = await s.get(Scenario, scenario_id)
    if row is None:
        raise HTTPException(404, "Scenario not found.")
    new_spec = body.spec.model_dump(mode="json")
    changed = new_spec != row.spec
    row.name, row.description = body.name, body.description
    if changed:
        row.spec = new_spec
        row.version += 1
        s.add(ScenarioVersion(scenario_id=row.id, version=row.version, spec=new_spec, author=p.username))
    row.updated_at = utcnow()
    await s.commit()
    return _scenario(row)


@router.delete("/scenarios/{scenario_id}")
async def delete_scenario(scenario_id: str, p: Engineer, s: Session) -> dict[str, bool]:
    row = await s.get(Scenario, scenario_id)
    if row:
        await s.delete(row)
        await audit(s, p.username, "scenario.deleted", row.name)
        await s.commit()
    return {"ok": True}


@router.post("/scenarios/{scenario_id}/clone")
async def clone_scenario(scenario_id: str, p: Engineer, s: Session) -> dict[str, Any]:
    row = await s.get(Scenario, scenario_id)
    if row is None:
        raise HTTPException(404, "Scenario not found.")
    copy_row = Scenario(name=f"{row.name} (copy)", description=row.description, spec=copy.deepcopy(row.spec))
    s.add(copy_row)
    await s.flush()
    s.add(ScenarioVersion(scenario_id=copy_row.id, version=1, spec=copy_row.spec, author=p.username))
    await s.commit()
    return _scenario(copy_row)


@router.get("/scenarios/{scenario_id}/versions")
async def versions(scenario_id: str, _: Viewer, s: Session) -> list[dict[str, Any]]:
    rows = (await s.execute(select(ScenarioVersion).where(ScenarioVersion.scenario_id == scenario_id)
                            .order_by(ScenarioVersion.version.desc()))).scalars()
    return [{"version": v.version, "author": v.author, "created_at": v.created_at,
             "devices": len(v.spec.get("devices", [])), "connections": len(v.spec.get("connections", []))}
            for v in rows]


@router.get("/scenarios/{scenario_id}/versions/{version}")
async def get_version(scenario_id: str, version: int, _: Viewer, s: Session) -> dict[str, Any]:
    row = (await s.execute(select(ScenarioVersion).where(ScenarioVersion.scenario_id == scenario_id,
                                                         ScenarioVersion.version == version))).scalar()
    if row is None:
        raise HTTPException(404, "Version not found.")
    return {"version": row.version, "spec": row.spec, "author": row.author, "created_at": row.created_at}


@router.post("/scenarios/{scenario_id}/restore/{version}")
async def restore_version(scenario_id: str, version: int, p: Engineer, s: Session) -> dict[str, Any]:
    row = await s.get(Scenario, scenario_id)
    ver = (await s.execute(select(ScenarioVersion).where(ScenarioVersion.scenario_id == scenario_id,
                                                         ScenarioVersion.version == version))).scalar()
    if row is None or ver is None:
        raise HTTPException(404, "Version not found.")
    row.version += 1
    row.spec = copy.deepcopy(ver.spec)
    row.updated_at = utcnow()
    s.add(ScenarioVersion(scenario_id=row.id, version=row.version, spec=row.spec, author=p.username))
    await s.commit()
    return _scenario(row)


class ValidateIn(BaseModel):
    spec: ScenarioSpec


@router.post("/scenarios/validate")
async def validate(body: ValidateIn, ctx: Ctx, _: Viewer) -> dict[str, Any]:
    plan = await ctx.orchestrator.plan(body.spec, body.spec.seed or 1)
    return {"ok": plan.ok, "issues": [i.as_dict() for i in plan.issues], "placement": plan.placement,
            "nodes": len(plan.node_ids), "flows": sum(len(f) for f in plan.flows.values())}


@router.get("/scenarios/{scenario_id}/export")
async def export(scenario_id: str, _: Viewer, s: Session) -> Response:
    row = await s.get(Scenario, scenario_id)
    if row is None:
        raise HTTPException(404, "Scenario not found.")
    doc = {"apiVersion": "otgen/v1", "kind": "Scenario",
           "metadata": {"name": row.name, "description": row.description, "version": row.version},
           "spec": row.spec}
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in row.name)
    return Response(json.dumps(doc, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{safe}.otgen.json"'})


@router.post("/scenarios/import")
async def import_scenario(doc: dict[str, Any], p: Engineer, s: Session) -> dict[str, Any]:
    if doc.get("kind") != "Scenario":
        raise HTTPException(400, "This file is not an otgen scenario export.")
    try:
        spec = ScenarioSpec.model_validate(doc.get("spec", {}))
    except ValidationError as exc:
        raise HTTPException(422, f"Invalid scenario: {exc.errors()[0]['msg']}") from exc
    meta = doc.get("metadata", {})
    row = Scenario(name=meta.get("name", "Imported scenario"), description=meta.get("description", ""),
                   spec=spec.model_dump(mode="json"))
    s.add(row)
    await s.flush()
    s.add(ScenarioVersion(scenario_id=row.id, version=1, spec=row.spec, author=p.username))
    await audit(s, p.username, "scenario.imported", row.name)
    await s.commit()
    return _scenario(row)


class BulkAdd(BaseModel):
    profile_id: str
    count: int = Field(ge=1, le=500)
    name_prefix: str
    segment_id: str | None = None


@router.post("/scenarios/{scenario_id}/bulk-add")
async def bulk_add(scenario_id: str, body: BulkAdd, p: Engineer, s: Session) -> dict[str, Any]:
    row = await s.get(Scenario, scenario_id)
    prof = await s.get(DeviceProfile, body.profile_id)
    if row is None or prof is None:
        raise HTTPException(404, "Scenario or profile not found.")
    spec = ScenarioSpec.model_validate(row.spec)
    base_y = max((d.position.y for d in spec.devices), default=0) + 140
    for i in range(body.count):
        pspec = copy.deepcopy(prof.spec)
        spec.devices.append(DeviceSpec(id=short_id(), name=f"{body.name_prefix}{i + 1}", profile=prof.id,
                                       segment_id=body.segment_id, roles=pspec.get("roles", []),
                                       tags=pspec.get("tags", []),
                                       position=Position(x=80 + (i % 8) * 170, y=base_y + (i // 8) * 110)))
    row.spec = spec.model_dump(mode="json")
    row.version += 1
    row.updated_at = utcnow()
    s.add(ScenarioVersion(scenario_id=row.id, version=row.version, spec=row.spec, author=p.username))
    await s.commit()
    return _scenario(row)
