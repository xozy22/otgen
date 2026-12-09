"""Bootstrap settings of the controller process.

Only values needed *before* the database is available live here (data directory, listen address, database
URL). They all have working defaults, so the appliance needs no configuration file. Everything else is stored
in the database and edited in the web UI.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


def _default_data_dir() -> Path:
    if sys.platform.startswith("linux") and os.geteuid() == 0:
        return Path("/var/lib/otgen")
    return Path.home() / ".otgen-controller"


@dataclass
class BootstrapConfig:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("OTGEN_DATA", str(_default_data_dir()))))
    host: str = field(default_factory=lambda: os.environ.get("OTGEN_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(os.environ.get("OTGEN_PORT", "8443")))
    tls: bool = field(default_factory=lambda: os.environ.get("OTGEN_TLS", "1") not in ("0", "false", "no"))
    database_url: str | None = field(default_factory=lambda: os.environ.get("OTGEN_DATABASE_URL"))
    web_dir: Path | None = field(default_factory=lambda: Path(p) if (p := os.environ.get("OTGEN_WEB_DIR")) else None)
    mdns: bool = field(default_factory=lambda: os.environ.get("OTGEN_MDNS", "1") not in ("0", "false", "no"))

    @property
    def db_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite+aiosqlite:///{(self.data_dir / 'otgen.db').as_posix()}"

    @property
    def captures_dir(self) -> Path:
        return self.data_dir / "captures"

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"

    def resolve_web_dir(self) -> Path | None:
        candidates = [self.web_dir] if self.web_dir else []
        here = Path(__file__).resolve()
        candidates += [here.parent / "static", here.parents[3] / "web" / "dist"]
        return next((c for c in candidates if c and (c / "index.html").exists()), None)
