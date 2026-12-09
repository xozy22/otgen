"""Agent entry point: ``otgen-agent`` (service) and ``otgen-agent console`` (VM console screen)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import signal
import sys

from otgen import __version__
from otgen.agent import sysinfo
from otgen.agent.connection import AgentConnection
from otgen.agent.runtime import make_runtime
from otgen.agent.state import AgentState, default_data_dir
from otgen.core.identity import NodeIdentity
from otgen.core.logging import get_logger, setup_logging


async def _serve(controller: str | None) -> None:
    log = get_logger("otgen.agent")
    data_dir = default_data_dir()
    state = AgentState.load(data_dir)
    if controller:
        state.controller_url = controller
    identity = NodeIdentity.load_or_create(data_dir / "node.key")
    # namespaces carry this node's prefix (inherited by worker processes), so cleanup never hits other agents
    os.environ.setdefault("OTGEN_NS_PREFIX", f"otg{identity.node_id[:4]}-")
    runtime = make_runtime(sysinfo.runtime_kind())
    runtime.cleanup_all()
    log.info("agent.starting", version=__version__, node_id=identity.node_id, pairing_code=identity.pairing_code,
             runtime=runtime.kind, data_dir=str(data_dir))
    conn = AgentConnection(identity, state, runtime)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    main = asyncio.create_task(conn.run_forever())
    waiter = asyncio.create_task(stop.wait())
    try:
        await asyncio.wait({main, waiter}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        log.info("agent.stopping")
        await conn.runs.shutdown()
        main.cancel()


def run() -> None:
    parser = argparse.ArgumentParser(prog="otgen-agent", description="otgen node agent")
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="Run the agent service (default)")
    serve.add_argument("--controller", help="Controller URL (optional - discovered automatically via mDNS)")
    sub.add_parser("console", help="Show the interactive status console")
    sub.add_parser("info", help="Print node ID and pairing code")
    args = parser.parse_args()
    if args.command == "console":
        from otgen.agent.console import main as console_main

        console_main()
        return
    if args.command == "info":
        identity = NodeIdentity.load_or_create(default_data_dir() / "node.key")
        print(f"Node ID:      {identity.node_id}\nPairing code: {identity.pairing_code}")
        return
    setup_logging("agent")
    try:
        asyncio.run(_serve(getattr(args, "controller", None)))
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    run()
