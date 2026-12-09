from __future__ import annotations

import asyncio
import os
import socket
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

os.environ.setdefault("OTGEN_LOG_LEVEL", "WARNING")
os.environ.setdefault("OTGEN_LOG_FORMAT", "console")
os.environ["OTGEN_RUNTIME"] = "local"
os.environ["OTGEN_SYSLOG_PORT"] = "0"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Controller:
    def __init__(self, base: str, app: Any) -> None:
        self.base = base
        self.app = app
        self.client = httpx.AsyncClient(base_url=base, timeout=30)

    @property
    def ctx(self) -> Any:
        return self.app.state.ctx

    async def setup_admin(self) -> None:
        r = await self.client.post("/api/v1/setup", json={"admin_username": "admin", "admin_password": "secret123",
                                                          "controller_address": self.base})
        r.raise_for_status()


@pytest.fixture
async def controller(tmp_path: Path) -> AsyncIterator[Controller]:
    from otgen.controller.app import create_app
    from otgen.controller.config import BootstrapConfig

    port = free_port()
    cfg = BootstrapConfig(data_dir=tmp_path / "controller", host="127.0.0.1", port=port, tls=False, mdns=False)
    pg_db = None
    if pg_url := os.environ.get("OTGEN_TEST_POSTGRES"):  # e.g. postgresql+asyncpg://otgen:otgen@pg:5432
        pg_db = await _create_pg_database(pg_url)
        cfg.database_url = f"{pg_url}/{pg_db}"
    app = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    task = asyncio.create_task(server.serve())
    for _ in range(100):
        if server.started:
            break
        await asyncio.sleep(0.05)
    ctl = Controller(f"http://127.0.0.1:{port}", app)
    yield ctl
    await ctl.client.aclose()
    server.should_exit = True
    await asyncio.wait_for(task, 10)
    if pg_db:
        await _drop_pg_database(os.environ["OTGEN_TEST_POSTGRES"], pg_db)


async def _admin_conn(pg_url: str) -> Any:
    import asyncpg  # type: ignore[import-not-found]

    return await asyncpg.connect(pg_url.replace("postgresql+asyncpg://", "postgresql://") + "/postgres")


async def _create_pg_database(pg_url: str) -> str:
    import uuid

    name = "otgen_test_" + uuid.uuid4().hex[:8]
    conn = await _admin_conn(pg_url)
    await conn.execute(f'CREATE DATABASE "{name}"')
    await conn.close()
    return name


async def _drop_pg_database(pg_url: str, name: str) -> None:
    conn = await _admin_conn(pg_url)
    await conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    await conn.close()


@pytest.fixture
async def agent_factory(tmp_path: Path) -> AsyncIterator[Any]:
    from otgen.agent.connection import AgentConnection
    from otgen.agent.runtime import LocalRuntime
    from otgen.agent.state import AgentState
    from otgen.core.identity import NodeIdentity

    tasks: list[asyncio.Task[Any]] = []
    conns: list[AgentConnection] = []

    async def make(url: str, name: str = "agent") -> AgentConnection:
        data = tmp_path / name
        state = AgentState.load(data)
        state.controller_url = url
        identity = NodeIdentity.load_or_create(data / "node.key")
        conn = AgentConnection(identity, state, LocalRuntime())
        tasks.append(asyncio.create_task(conn.run_forever()))
        conns.append(conn)
        return conn

    yield make
    for c in conns:
        await c.runs.stop_all()
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def wait_for(predicate: Any, timeout: float = 15, interval: float = 0.2) -> Any:
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        result = predicate()
        if asyncio.iscoroutine(result):
            result = await result
        if result:
            return result
        if asyncio.get_running_loop().time() > deadline:
            raise TimeoutError("condition not met")
        await asyncio.sleep(interval)
