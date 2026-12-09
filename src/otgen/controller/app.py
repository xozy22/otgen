"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, select

from otgen import __version__
from otgen.controller.config import BootstrapConfig
from otgen.controller.context import AppContext
from otgen.controller.db import Database, DeviceProfile, FlowSample, LogEntry, ServerSample, utcnow
from otgen.controller.gateway import agent_endpoint
from otgen.controller.library import PROFILES
from otgen.controller.orchestrator import Orchestrator
from otgen.controller.services import SettingsStore
from otgen.controller.tls import TlsManager
from otgen.core.logging import get_logger

log = get_logger(__name__)


async def seed_library(ctx: AppContext) -> None:
    async with ctx.db.sessionmaker() as s:
        existing = {p.id: p for p in (await s.execute(select(DeviceProfile))).scalars()}
        for prof in PROFILES:
            row = existing.get(prof["id"])
            if row is None:
                s.add(DeviceProfile(**prof, builtin=True))
            elif row.builtin:  # keep built-ins up to date unless the user customised them
                for k, v in prof.items():
                    setattr(row, k, v)
        await s.commit()


async def retention_loop(ctx: AppContext) -> None:
    while True:
        try:
            days = int(ctx.settings.get("retention_days") or 14)
            cutoff = utcnow() - timedelta(days=days)
            async with ctx.db.sessionmaker() as s:
                await s.execute(delete(FlowSample).where(FlowSample.ts < int(cutoff.timestamp())))
                await s.execute(delete(ServerSample).where(ServerSample.ts < int(cutoff.timestamp())))
                await s.execute(delete(LogEntry).where(LogEntry.ts < cutoff))
                await s.commit()
        except Exception as exc:
            log.warning("retention.failed", error=str(exc))
        await asyncio.sleep(3600)


class MdnsAdvertiser:
    def __init__(self, port: int, scheme: str) -> None:
        self.port = port
        self.scheme = scheme
        self._zc: Any = None
        self._info: Any = None

    async def start(self) -> None:
        try:
            from zeroconf import ServiceInfo
            from zeroconf.asyncio import AsyncZeroconf

            from otgen.agent.sysinfo import primary_ip

            ip = primary_ip()
            if not ip:
                return
            self._info = ServiceInfo(
                "_otgen._tcp.local.", f"otgen controller {socket.gethostname()}._otgen._tcp.local.",
                addresses=[socket.inet_aton(ip)], port=self.port,
                properties={"scheme": self.scheme, "version": __version__}, server=f"{socket.gethostname()}.local.")
            self._zc = AsyncZeroconf()
            await self._zc.async_register_service(self._info)
            log.info("mdns.advertising", ip=ip, port=self.port)
        except Exception as exc:
            log.warning("mdns.failed", error=str(exc))

    async def stop(self) -> None:
        if self._zc:
            with contextlib.suppress(Exception):
                await self._zc.async_unregister_service(self._info)
                await self._zc.async_close()


def create_app(config: BootstrapConfig | None = None, tls: TlsManager | None = None) -> FastAPI:
    config = config or BootstrapConfig()
    config.data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(config.db_url)
    ctx = AppContext(config=config, db=db, settings=SettingsStore(db), tls=tls)
    ctx.orchestrator = Orchestrator(ctx)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await db.migrate()
        await ctx.settings.load()
        await seed_library(ctx)
        await ctx.orchestrator.recover_on_startup()
        tasks = [asyncio.create_task(retention_loop(ctx))]
        if tls:
            from otgen.controller.certs import certificate_loop, refresh_certificate

            await refresh_certificate(ctx)
            tasks.append(asyncio.create_task(certificate_loop(ctx)))
        from otgen.controller.scheduler import scheduler_loop

        tasks.append(asyncio.create_task(scheduler_loop(ctx)))
        from otgen.integrations.manager import IntegrationManager

        ctx.extras["integrations"] = IntegrationManager(ctx)
        await ctx.extras["integrations"].start()
        mdns = MdnsAdvertiser(config.port, config.scheme)
        if config.mdns and ctx.settings.get("auto_discovery"):
            await mdns.start()
        log.info("controller.started", version=__version__, data_dir=str(config.data_dir))
        async with mcp.run() if mcp else contextlib.nullcontext():
            yield
        await mdns.stop()
        await ctx.extras["integrations"].stop()
        for t in tasks:
            t.cancel()
        await db.dispose()

    app = FastAPI(title="otgen controller", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
    app.state.ctx = ctx

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        problems = []
        for err in exc.errors():
            loc = ".".join(str(x) for x in err.get("loc", []) if x not in ("body",))
            problems.append(f"{loc}: {err.get('msg')}" if loc else str(err.get("msg")))
        return JSONResponse(status_code=422, content={"detail": "; ".join(problems)})

    from otgen.controller.api import appliance, extra, firewall, nodes, replay, runs, scenarios, system
    from otgen.controller.api import tls as tls_api
    from otgen.controller.api import topology as topology_api

    for module in (system, nodes, scenarios, runs, extra, replay, appliance, firewall, tls_api, topology_api):
        app.include_router(module.router)
    app.add_api_websocket_route("/api/v1/agent/ws", agent_endpoint)

    # AI assistant access (MCP) at /mcp - switched on/off and secured in Settings; needs the `mcp` package
    mcp: Any = None
    try:
        from otgen.controller.mcp_http import HostedMcp

        mcp = ctx.extras["mcp"] = HostedMcp(app, ctx)
    except ImportError as exc:
        log.warning("mcp.unavailable", error=str(exc))
    if mcp:
        app.router.add_route("/mcp", mcp, include_in_schema=False)

    @app.api_route("/.well-known/{path:path}", methods=["GET"], include_in_schema=False)
    async def well_known(path: str) -> None:
        # MCP clients look here for OAuth metadata; otgen does not offer OAuth, so say so instead of serving the UI
        raise HTTPException(404)

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/v1/agent/package")
    async def agent_package() -> FileResponse:
        pkg_dir = config.data_dir / "packages"
        wheels = sorted(pkg_dir.glob("otgen-*.whl")) if pkg_dir.exists() else []
        if not wheels:
            raise HTTPException(404, "No agent package has been uploaded to the controller.")
        return FileResponse(wheels[-1], filename=wheels[-1].name)

    web_dir = config.resolve_web_dir()
    if web_dir:
        assets = web_dir / "assets"
        if assets.exists():
            app.mount("/assets", StaticFiles(directory=assets), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404)
            candidate = (web_dir / path).resolve()
            if path and candidate.is_file() and Path(web_dir).resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(web_dir / "index.html")

    return app
