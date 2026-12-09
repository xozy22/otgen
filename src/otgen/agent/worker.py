"""Endpoint worker process (started by the agent for large runs).

Speaks the control-plane messages as JSON lines: Deploy/Start/Stop/KillAll on stdin, DeployResult/RunStatus/
Metrics/LogRecord on stdout. Logs go to stderr. Exits when stdin closes (the agent went away).
"""

from __future__ import annotations

import asyncio
import os
import sys
import threading

from otgen.agent import sysinfo
from otgen.agent.runs import RunManager
from otgen.agent.runtime import make_runtime
from otgen.core.logging import setup_logging
from otgen.core.messages import Deploy, KillAll, Msg, Start, Stop, controller_message_adapter


async def _main() -> None:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    out_lock = asyncio.Lock()

    async def send(msg: Msg) -> None:
        data = msg.model_dump_json().encode() + b"\n"
        async with out_lock:
            await asyncio.to_thread(_write, data)

    def reader() -> None:
        for line in sys.stdin.buffer:
            loop.call_soon_threadsafe(queue.put_nowait, line)
        loop.call_soon_threadsafe(queue.put_nowait, None)

    threading.Thread(target=reader, daemon=True).start()
    mgr = RunManager(make_runtime(sysinfo.runtime_kind()), send)
    mgr.start_pump()
    tasks: set[asyncio.Task[None]] = set()
    while (line := await queue.get()) is not None:
        msg = controller_message_adapter.validate_json(line)
        if isinstance(msg, Deploy):
            coro = mgr.deploy(msg)
        elif isinstance(msg, Start):
            coro = mgr.start(msg.run_id, msg.start_at)
        elif isinstance(msg, Stop):
            coro = mgr.stop(msg.run_id, msg.teardown)
        elif isinstance(msg, KillAll):
            coro = mgr.stop_all()
        else:
            continue
        task = asyncio.create_task(coro)
        tasks.add(task)
        task.add_done_callback(tasks.discard)
    await mgr.stop_all()


def _write(data: bytes) -> None:
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def main() -> None:
    os.environ["OTGEN_SHARDING"] = "off"
    setup_logging(f"agent-worker-{os.environ.get('OTGEN_WORKER_INDEX', '0')}")
    asyncio.run(_main())


if __name__ == "__main__":
    main()
