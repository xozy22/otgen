"""Node appliance download: image, per-node seed ISO and a ready command for the Proxmox shell."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import FileResponse

from otgen.controller.api.deps import Admin, Ctx, Engineer, Session, Viewer
from otgen.controller.appliance import (
    FORMATS,
    NODE_IMAGE,
    ApplianceError,
    ApplianceStore,
    NodeNetwork,
    ProxmoxTarget,
    build_seed_iso,
    cert_fingerprint,
    check_node_name,
    iso_tool,
    proxmox_script,
    seed_files,
    spki_pin,
)
from otgen.controller.auth import resolve_principal
from otgen.controller.context import AppContext
from otgen.controller.services import audit

router = APIRouter(prefix="/api/v1")
_stores: dict[Path, ApplianceStore] = {}


def _store(ctx: AppContext) -> ApplianceStore:
    data_dir = ctx.config.data_dir
    if data_dir not in _stores:
        _stores[data_dir] = ApplianceStore(data_dir)
    return _stores[data_dir]


def _cert(ctx: AppContext) -> bytes | None:
    """The certificate the controller serves right now (PEM), None without HTTPS."""
    return ctx.tls.served_pem() if ctx.tls else None


def _controller_url(ctx: AppContext, request: Request) -> str:
    return str(ctx.settings.get("controller_address") or str(request.base_url)).rstrip("/")


def _agent_package(ctx: AppContext) -> Path | None:
    pkg_dir = ctx.config.data_dir / "packages"
    wheels = sorted(pkg_dir.glob("otgen-*.whl")) if pkg_dir.exists() else []
    return wheels[-1] if wheels else None


async def _download_allowed(ctx: AppContext, request: Request, s: Any, token: str | None) -> None:
    """Signed-in users, or anyone holding a still valid download link (used by the Proxmox command)."""
    if _store(ctx).check_token(token):
        return
    if await resolve_principal(request, s) is None:
        raise HTTPException(401, "Please sign in, or create a new download link - links are valid for two hours.")


def _bad(exc: ApplianceError) -> HTTPException:
    return HTTPException(400, str(exc))


@router.get("/appliance")
async def appliance_info(ctx: Ctx, request: Request, _: Viewer) -> dict[str, Any]:
    return {
        "node_image": _store(ctx).info(),
        "formats": list(FORMATS),
        "convert_supported": shutil.which("qemu-img") is not None,
        "seed_supported": iso_tool() is not None,
        "agent_package": _agent_package(ctx) is not None,
        "controller_url": _controller_url(ctx, request),
        "fingerprint": ctx.tls_fingerprint,  # of the controller's CA
    }


@router.put("/appliance/node-image")
async def upload_node_image(ctx: Ctx, request: Request, p: Admin, s: Session,
                            filename: str = NODE_IMAGE) -> dict[str, Any]:
    try:
        meta = await _store(ctx).save_upload(request.stream(), filename[:200], p.username)
    except ApplianceError as exc:
        raise _bad(exc) from exc
    await audit(s, p.username, "appliance.uploaded", filename[:200], size=meta["size"], sha256=meta["sha256"])
    await s.commit()
    return meta


@router.delete("/appliance/node-image")
async def delete_node_image(ctx: Ctx, p: Admin, s: Session) -> dict[str, bool]:
    _store(ctx).delete()
    await audit(s, p.username, "appliance.deleted", NODE_IMAGE)
    await s.commit()
    return {"ok": True}


@router.get("/appliance/download/otgen-node.{fmt}")
async def download_node_image(fmt: str, ctx: Ctx, request: Request, s: Session,
                              token: str | None = None) -> FileResponse:
    await _download_allowed(ctx, request, s, token)
    try:
        path = await _store(ctx).file_for(fmt)
    except ApplianceError as exc:
        raise HTTPException(404 if "uploaded" in str(exc) else 400, str(exc)) from exc
    media = "application/x-qemu-disk" if fmt == "qcow2" else "application/x-vmdk"
    return FileResponse(path, media_type=media, filename=f"otgen-node.{fmt}")


@router.get("/appliance/seed.iso")
async def node_seed(ctx: Ctx, request: Request, s: Session, name: str, token: str | None = None,
                    mac: str | None = None, address: str | None = None, gateway: str | None = None,
                    dns: str | None = None) -> Response:
    await _download_allowed(ctx, request, s, token)
    try:
        node_name = check_node_name(name)
        network = NodeNetwork.parse(mac, address, gateway, dns)
        cert = _cert(ctx)
        base = _controller_url(ctx, request)
        pin = spki_pin(cert) if cert else None
        # the CA, and while the old self-signed certificate is still served also its fingerprint
        legacy_fp = cert_fingerprint(cert) if cert and ctx.tls and ctx.tls.legacy else None
        files = seed_files(node_name, base, legacy_fp, network,
                           f"{base}/api/v1/agent/package" if _agent_package(ctx) else None, pin,
                           ca_pem=ctx.tls.ca_pem() if ctx.tls else None)
        iso = build_seed_iso(files)
    except ApplianceError as exc:
        raise _bad(exc) from exc
    return Response(iso, media_type="application/x-iso9660-image",
                    headers={"Content-Disposition": f'attachment; filename="otgen-seed-{node_name}.iso"'})


@router.post("/appliance/proxmox")
async def proxmox_command(body: dict[str, Any], ctx: Ctx, request: Request, _: Engineer) -> dict[str, Any]:
    store = _store(ctx)
    info = store.info()
    if info is None:
        raise HTTPException(409, "Upload the node image first.")
    cert = _cert(ctx)
    if cert is None:
        raise HTTPException(409, "The Proxmox command needs the controller to run with HTTPS.")
    try:
        target = ProxmoxTarget.parse(body)
        # the MAC is generated on the Proxmox host and only joins the seed request there; validate the rest now
        network = NodeNetwork.parse("00:00:00:00:00:00" if body.get("address") else None, body.get("address"),
                                    body.get("gateway"), body.get("dns"))
    except ApplianceError as exc:
        raise _bad(exc) from exc
    script = proxmox_script(target, _controller_url(ctx, request), store.make_token(), spki_pin(cert),
                            info["sha256"], network)
    return {"script": script, "name": target.name, "vmid": target.vmid}
