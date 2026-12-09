"""Keeping the controller certificate current, and the switch from an old self-signed certificate to the otgen CA.

* Every 15 s the certificate is checked against this machine's addresses and the address in Settings; when one is
  missing (new IP, DHCP) or it expires soon, it is issued again and served to new connections at once.
* Nodes report which CA they trust (heartbeat). While the old self-signed certificate is still served ("legacy"),
  the controller switches to the CA-issued one as soon as every adopted node trusts the CA - an administrator can
  also switch earlier in Settings.
"""

from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import select

from otgen.controller.context import AppContext
from otgen.controller.db import Node
from otgen.controller.services import audit
from otgen.controller.tls import host_of
from otgen.core.logging import get_logger

log = get_logger(__name__)
CHECK_INTERVAL_S = 15.0


def node_trust(ctx: AppContext) -> dict[str, str | None]:
    """node id -> fingerprint of the CA the node reported (in memory; filled by heartbeats)."""
    trust: dict[str, str | None] = ctx.extras.setdefault("node_ca", {})
    return trust


async def refresh_certificate(ctx: AppContext) -> bool:
    """Issue the certificate again if names are missing or it expires soon; serve it at once. True if it changed."""
    if ctx.tls is None:
        return False
    extra = [host_of(ctx.settings.get("controller_address"))]
    changed = await asyncio.to_thread(ctx.tls.ensure_server_cert, extra)
    if changed and not ctx.tls.legacy:
        ctx.tls.reload()
    return changed


async def renew_certificate(ctx: AppContext) -> None:
    assert ctx.tls is not None
    await asyncio.to_thread(ctx.tls.renew, [host_of(ctx.settings.get("controller_address"))])
    if not ctx.tls.legacy:
        ctx.tls.reload()


async def nodes_readiness(ctx: AppContext) -> list[dict[str, Any]]:
    """Adopted nodes and whether each already trusts this controller's CA."""
    ca = ctx.tls.ca_fingerprint() if ctx.tls else None
    trust = node_trust(ctx)
    async with ctx.db.sessionmaker() as s:
        nodes = (await s.execute(select(Node).where(Node.status == "adopted").order_by(Node.name))).scalars().all()
    return [{"id": n.id, "name": n.name, "online": ctx.hub.online(n.id),
             "ready": ca is not None and trust.get(n.id) == ca} for n in nodes]


async def switch_to_ca(ctx: AppContext, username: str, automatic: bool) -> bool:
    assert ctx.tls is not None
    if not ctx.tls.switch_to_ca():
        return False
    async with ctx.db.sessionmaker() as s:
        await audit(s, username, "tls.switched", automatic=automatic)
        await s.commit()
    return True


async def certificate_loop(ctx: AppContext) -> None:
    while True:
        await asyncio.sleep(CHECK_INTERVAL_S)
        try:
            await refresh_certificate(ctx)
            if ctx.tls is not None and ctx.tls.legacy:
                nodes = await nodes_readiness(ctx)
                if all(n["ready"] for n in nodes):
                    log.info("tls.all_nodes_ready", nodes=len(nodes))
                    await switch_to_ca(ctx, "system", automatic=True)
        except Exception as exc:
            log.warning("tls.check_failed", error=str(exc))
