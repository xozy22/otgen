"""Registry of connected node agents and request/response correlation."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from fastapi import WebSocket

from otgen.core.logging import get_logger
from otgen.core.messages import Msg

log = get_logger(__name__)


@dataclass
class AgentLink:
    node_id: str
    ws: WebSocket
    adopted: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, msg: Msg) -> None:
        async with self.lock:
            await self.ws.send_text(msg.model_dump_json())


class NodeHub:
    def __init__(self) -> None:
        self.links: dict[str, AgentLink] = {}
        self._waiters: dict[str, asyncio.Future[Any]] = {}

    def register(self, link: AgentLink) -> None:
        old = self.links.get(link.node_id)
        if old and old is not link:
            asyncio.ensure_future(_close_quietly(old.ws))
        self.links[link.node_id] = link

    def unregister(self, link: AgentLink) -> None:
        if self.links.get(link.node_id) is link:
            del self.links[link.node_id]

    def online(self, node_id: str) -> bool:
        link = self.links.get(node_id)
        return bool(link and link.adopted)

    def connected(self, node_id: str) -> bool:
        return node_id in self.links

    async def send(self, node_id: str, msg: Msg) -> bool:
        link = self.links.get(node_id)
        if link is None:
            return False
        try:
            await link.send(msg)
            return True
        except Exception as exc:
            log.warning("node.send_failed", node_id=node_id, error=str(exc))
            return False

    async def request(self, node_id: str, msg: Msg, request_id: str, timeout: float) -> Any:
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._waiters[request_id] = fut
        try:
            if not await self.send(node_id, msg):
                raise ConnectionError("Node is not connected")
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._waiters.pop(request_id, None)

    def resolve(self, request_id: str, value: Any) -> None:
        fut = self._waiters.get(request_id)
        if fut and not fut.done():
            fut.set_result(value)


async def _close_quietly(ws: WebSocket) -> None:
    try:
        await ws.close(code=4000, reason="Replaced by a newer connection")
    except Exception:  # noqa: S110
        pass
