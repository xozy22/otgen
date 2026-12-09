"""The controller certificate: status, the CA for download, switching from the old certificate, issuing again."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Response

from otgen.controller.api.deps import Admin, Ctx, Session, Viewer
from otgen.controller.certs import nodes_readiness, renew_certificate, switch_to_ca
from otgen.controller.services import audit

router = APIRouter(prefix="/api/v1")


def _tls(ctx: Ctx) -> Any:
    if ctx.tls is None:
        raise HTTPException(409, "This controller runs without HTTPS (development mode).")
    return ctx.tls


@router.get("/tls")
async def tls_status(ctx: Ctx, _: Viewer) -> dict[str, Any]:
    if ctx.tls is None:
        return {"mode": "off"}
    return {**ctx.tls.info(), "nodes": await nodes_readiness(ctx)}


@router.get("/tls/ca.crt", include_in_schema=False)
async def ca_certificate(ctx: Ctx) -> Response:
    """Public: the CA certificate is no secret; nodes, the CLI and users import it to trust this controller."""
    tls = _tls(ctx)
    return Response(tls.ca_pem(), media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": 'attachment; filename="otgen-ca.crt"'})


@router.post("/tls/switch")
async def tls_switch(ctx: Ctx, p: Admin) -> dict[str, Any]:
    tls = _tls(ctx)
    if not tls.legacy:
        raise HTTPException(409, "The controller already uses the certificate from its own CA.")
    await switch_to_ca(ctx, p.username, automatic=False)
    return {**tls.info(), "nodes": await nodes_readiness(ctx)}


@router.post("/tls/renew")
async def tls_renew(ctx: Ctx, p: Admin, s: Session) -> dict[str, Any]:
    tls = _tls(ctx)
    await renew_certificate(ctx)
    await audit(s, p.username, "tls.renewed", names=tls.names())
    await s.commit()
    return {**tls.info(), "nodes": await nodes_readiness(ctx)}
