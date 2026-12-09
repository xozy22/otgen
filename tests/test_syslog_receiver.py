"""The syslog receiver must not lose firewall log bursts while the controller's event loop is busy."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

from otgen.integrations import manager as m


async def test_udp_burst_survives_a_blocked_event_loop() -> None:
    mgr = m.IntegrationManager.__new__(m.IntegrationManager)
    received: list[str] = []
    mgr.ingest = lambda line, sender: received.append(line)  # type: ignore[method-assign]
    mgr._stopping = threading.Event()
    mgr._loop = asyncio.get_running_loop()
    mgr._udp = m._udp_socket(0)
    port = mgr._udp.getsockname()[1]
    mgr._udp_thread = threading.Thread(target=mgr._udp_reader, daemon=True)
    mgr._udp_thread.start()
    try:
        line = ('date=2026-12-07 time=15:27:29 type="utm" subtype="app-ctrl" action="pass" '
                'srcip=10.100.105.100 dstip=10.100.103.100 dstport=502 app="Modbus" ') * 3
        out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        n = 3000
        for _ in range(n):
            out.sendto(line.encode(), ("127.0.0.1", port))
        # the event loop is stuck (e.g. a run being deployed) while the firewall keeps sending
        time.sleep(1.5)  # noqa: ASYNC251 - blocking on purpose
        out.close()
        for _ in range(100):
            if len(received) >= n:
                break
            await asyncio.sleep(0.05)
        assert len(received) == n
    finally:
        mgr._stopping.set()
        await asyncio.to_thread(mgr._udp_thread.join, 3)
        mgr._udp.close()
    assert not mgr._udp_thread.is_alive()
