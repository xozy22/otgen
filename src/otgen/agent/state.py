"""Agent state directory.

The agent has no configuration file for users to maintain. It keeps a small machine-managed state file
(controller address learned via discovery or the console, the controller's CA or pinned certificate, last node
name).
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


def default_data_dir() -> Path:
    env = os.environ.get("OTGEN_AGENT_DATA")
    if env:
        return Path(env)
    if sys.platform.startswith("linux") and os.geteuid() == 0:
        return Path("/var/lib/otgen-agent")
    return Path.home() / ".otgen-agent"


@dataclass
class AgentState:
    controller_url: str | None = None
    controller_fingerprint: str | None = None  # pinned self-signed certificate (older controllers)
    controller_ca: str | None = None  # PEM of the controller's own CA
    node_name: str | None = None
    log_level: str = "INFO"
    test_interfaces: list[str] = field(default_factory=list)
    path: Path | None = None

    @classmethod
    def load(cls, data_dir: Path) -> AgentState:
        path = data_dir / "state.json"
        state = cls(path=path)
        if path.exists():
            raw = json.loads(path.read_text())
            for key, value in raw.items():
                if hasattr(state, key) and key != "path":
                    setattr(state, key, value)
        env_url = os.environ.get("OTGEN_CONTROLLER_URL")
        if env_url:
            state.controller_url = env_url
        return state

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {k: v for k, v in asdict(self).items() if k != "path"}
        self.path.write_text(json.dumps(data, indent=2))
