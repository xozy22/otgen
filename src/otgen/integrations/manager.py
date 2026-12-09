"""Runs integration services: syslog receiver with correlation, FortiGate polling."""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import sys
import threading
import time
from typing import Any

from sqlalchemy import insert, select

from otgen.controller.context import AppContext
from otgen.controller.db import ExternalEvent, Integration, Run
from otgen.core.logging import get_logger
from otgen.integrations.fortigate import FortiGateClient
from otgen.integrations.parsers import parse_any

log = get_logger(__name__)


def default_syslog_port() -> int:
    env = os.environ.get("OTGEN_SYSLOG_PORT")
    if env:
        return int(env)
    return 514 if sys.platform.startswith("linux") and os.geteuid() == 0 else 5514


SYSLOG_RCVBUF = 16 * 1024 * 1024  # a firewall under test sends bursts of thousands of log lines per minute


def _udp_socket(port: int) -> socket.socket:
    """UDP syslog socket with a large receive buffer (the kernel default holds only ~100 FortiGate log lines)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Linux, with CAP_NET_ADMIN (the appliance runs as root): not capped by net.core.rmem_max. Python's socket
    # module does not export the constant; 33 is its value on all Linux architectures
    force = getattr(socket, "SO_RCVBUFFORCE", 33 if sys.platform.startswith("linux") else None)
    try:
        if force is None:
            raise OSError
        sock.setsockopt(socket.SOL_SOCKET, force, SYSLOG_RCVBUF)
    except OSError:
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SYSLOG_RCVBUF)
    try:
        sock.bind(("0.0.0.0", port))
    except OSError:
        sock.close()
        raise
    sock.settimeout(1.0)  # lets the reader thread notice a stop request
    return sock


class IntegrationManager:
    def __init__(self, ctx: AppContext) -> None:
        self.ctx = ctx
        self.port = default_syslog_port()
        self._udp: socket.socket | None = None
        self._udp_thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stopping = threading.Event()
        self._tcp: asyncio.base_events.Server | None = None
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=50000)
        self._tasks: list[asyncio.Task[Any]] = []
        self._ip_map: dict[str, tuple[str, str]] = {}  # ip -> (run_id, device_id)
        self._flow_map: dict[tuple[str, str], str] = {}  # (src_ip, dst_ip) -> flow_id
        self._sources: dict[str, str] = {}  # sender ip -> integration kind
        self.stats = {"received": 0, "parsed": 0, "correlated": 0, "dropped": 0, "last_at": None}

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        try:
            # UDP is read by its own thread, so log bursts are taken off the socket even while the event loop
            # is busy (deploying a run, evaluating verdicts) - otherwise the kernel silently drops them
            self._udp = _udp_socket(self.port)
            self._udp_thread = threading.Thread(target=self._udp_reader, name="otgen-syslog", daemon=True)
            self._udp_thread.start()
            self._tcp = await asyncio.start_server(self._tcp_client, "0.0.0.0", self.port)
            log.info("syslog.listening", port=self.port)
        except OSError as exc:
            log.warning("syslog.listen_failed", port=self.port, error=str(exc))
        self._tasks = [asyncio.create_task(self._writer()), asyncio.create_task(self._refresh_maps()),
                       asyncio.create_task(self._poll_fortigates())]

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        self._stopping.set()
        if self._udp_thread:
            await asyncio.to_thread(self._udp_thread.join, 3)
        if self._udp:
            self._udp.close()
            self._udp = None
        if self._tcp:
            self._tcp.close()

    async def _tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            while line := await reader.readline():
                self.ingest(line.decode("utf-8", errors="replace"), peer[0] if peer else "")
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    def _udp_reader(self) -> None:
        sock, loop = self._udp, self._loop
        assert sock and loop
        while not self._stopping.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                loop.call_soon_threadsafe(self.ingest, data.decode("utf-8", errors="replace"), addr[0])
            except RuntimeError:
                return  # event loop closed

    def ingest(self, line: str, sender: str) -> None:
        self.stats["received"] += 1
        event = parse_any(line, self._sources.get(sender))
        if event is None:
            return
        self.stats["parsed"] += 1
        self.stats["last_at"] = time.time()
        hit = self._ip_map.get(event.get("src_ip") or "") or self._ip_map.get(event.get("dst_ip") or "")
        if hit:
            event["run_id"] = hit[0]
            event["flow_id"] = self._flow_map.get((event.get("src_ip") or "", event.get("dst_ip") or ""))
            self.stats["correlated"] += 1
        if self._queue.full():
            self.stats["dropped"] += 1
            return
        self._queue.put_nowait(event)

    async def _writer(self) -> None:
        while True:
            batch = [await self._queue.get()]
            while not self._queue.empty() and len(batch) < 500:
                batch.append(self._queue.get_nowait())
            try:
                async with self.ctx.db.sessionmaker() as s:
                    await s.execute(insert(ExternalEvent), batch)
                    await s.commit()
                for e in batch:
                    if e.get("run_id"):
                        self.ctx.bus.publish("evidence", {k: e.get(k) for k in (
                            "run_id", "flow_id", "source", "log_type", "action", "policy_id", "app", "attack",
                            "src_ip", "dst_ip", "dst_port")})
            except Exception as exc:
                log.warning("syslog.store_failed", error=str(exc))

    async def _refresh_maps(self) -> None:
        while True:
            try:
                ip_map: dict[str, tuple[str, str]] = {}
                flow_map: dict[tuple[str, str], str] = {}
                async with self.ctx.db.sessionmaker() as s:
                    runs = (await s.execute(select(Run).where(Run.status.in_(("deploying", "running", "stopping"))))
                            ).scalars().all()
                    for run in runs:
                        for device_id, place in run.placement.items():
                            if place.get("ip") and not place.get("external"):
                                ip_map[place["ip"]] = (run.id, device_id)
                        for c in run.spec.get("connections", []):
                            src = run.placement.get(c["source"], {}).get("ip")
                            dst = c.get("target_address_override") or run.placement.get(c["target"], {}).get("ip")
                            if src and dst:
                                flow_map[(src, dst)] = c["id"]
                    sources: dict[str, str] = {}
                    for integ in (await s.execute(select(Integration).where(Integration.enabled.is_(True)))
                                  ).scalars():
                        for ip in integ.config.get("syslog_sources", []):
                            sources[ip] = integ.kind
                self._ip_map, self._flow_map, self._sources = ip_map, flow_map, sources
            except Exception as exc:
                log.warning("integrations.refresh_failed", error=str(exc))
            await asyncio.sleep(3)

    def client_for(self, integ: Integration) -> FortiGateClient:
        token = self.ctx.settings.decrypt(integ.secret) if integ.secret else ""
        cfg = integ.config
        return FortiGateClient(cfg.get("host", ""), token, bool(cfg.get("verify_tls", False)), cfg.get("vdom"),
                               int(cfg.get("port", 443)))

    async def _poll_fortigates(self) -> None:
        while True:
            try:
                async with self.ctx.db.sessionmaker() as s:
                    integs = (await s.execute(select(Integration).where(Integration.enabled.is_(True),
                                                                        Integration.kind == "fortigate"))).scalars().all()
                    for integ in integs:
                        if not integ.config.get("host") or not integ.secret:
                            continue
                        client = self.client_for(integ)
                        try:
                            status = await client.status()
                            tunnels = await client.ipsec_status()
                            try:
                                interfaces = await client.interface_addresses()
                            except Exception:  # an api-user without interface read access still gets a status
                                interfaces = (integ.status or {}).get("interfaces", [])
                            integ.status = {"ok": True, "checked_at": time.time(), **status, "tunnels": tunnels,
                                            "interfaces": interfaces}
                        except Exception as exc:
                            integ.status = {"ok": False, "checked_at": time.time(), "error": str(exc)[:300]}
                        finally:
                            await client.close()
                        self.ctx.bus.publish("integration", {"id": integ.id, "status": integ.status})
                    await s.commit()
            except Exception as exc:
                log.warning("fortigate.poll_failed", error=str(exc))
            await asyncio.sleep(30)
