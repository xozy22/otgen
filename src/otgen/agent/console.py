"""Console screen for the node appliance (shown on the Proxmox VM console instead of a login prompt).

Shows the node status and pairing code and offers the few settings that may be needed when automatic
controller discovery is not possible. Communicates with the agent service through its state directory.
"""

from __future__ import annotations

import json
import subprocess
import time

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from otgen.agent.state import AgentState, default_data_dir

STATUS_TEXT = {
    "searching": "[yellow]Searching for the controller[/]",
    "connecting": "[yellow]Connecting[/]",
    "pending": "[cyan]Waiting for adoption in the web UI[/]",
    "connected": "[green]Connected[/]",
    "disconnected": "[red]Disconnected - retrying[/]",
    "rejected": "[red]Rejected by the controller[/]",
    "error": "[red]Error[/]",
}


def _status() -> dict[str, object]:
    path = default_data_dir() / "status.json"
    try:
        data: dict[str, object] = json.loads(path.read_text())
        if time.time() - float(str(data.get("updated", 0))) > 10:
            data["status"] = "error"
            data["detail"] = "The agent service is not running."
        return data
    except (OSError, ValueError):
        return {"status": "error", "detail": "The agent service is not running."}


def _render(console: Console) -> None:
    s = _status()
    table = Table.grid(padding=(0, 2))
    table.add_row("Status", STATUS_TEXT.get(str(s.get("status")), str(s.get("status"))))
    table.add_row("", str(s.get("detail", "")))
    table.add_row("Pairing code", f"[bold magenta]{s.get('pairing_code', '-')}[/]")
    table.add_row("Node name", str(s.get("node_name") or "(not adopted yet)"))
    table.add_row("Node ID", str(s.get("node_id", "-")))
    table.add_row("Controller", str(s.get("controller") or "(auto-discovery)"))
    table.add_row("Endpoints", str(s.get("endpoints", 0)))
    table.add_row("Runtime", str(s.get("runtime", "-")))
    table.add_row("Version", str(s.get("version", "-")))
    console.clear()
    console.print(Panel(table, title="otgen node", subtitle="Open the otgen web UI to adopt this node"))
    console.print("[dim][r] refresh  [c] set controller address  [a] automatic discovery  "
                  "[n] network info  [s] shell  [x] restart agent[/]")


def main() -> None:
    console = Console()
    while True:
        _render(console)
        try:
            choice = Prompt.ask("Choice", choices=["r", "c", "a", "n", "s", "x"], default="r", show_choices=False)
        except (EOFError, KeyboardInterrupt):
            return
        state = AgentState.load(default_data_dir())
        if choice == "c":
            url = Prompt.ask("Controller address (e.g. https://10.0.0.5)").strip()
            if url and not url.startswith("http"):
                url = "https://" + url
            state.controller_url = url or None
            state.controller_fingerprint = None
            state.controller_ca = None
            state.save()
            _restart()
        elif choice == "a":
            state.controller_url = None
            state.controller_fingerprint = None
            state.controller_ca = None
            state.save()
            _restart()
        elif choice == "n":
            subprocess.run(["ip", "-br", "addr"], check=False)
            Prompt.ask("Press Enter to continue", default="")
        elif choice == "s":
            subprocess.run(["/bin/bash", "--login"], check=False)
        elif choice == "x":
            _restart()


def _restart() -> None:
    subprocess.run(["systemctl", "restart", "otgen-agent"], check=False)
    time.sleep(2)
