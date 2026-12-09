"""Application context shared by API routes, the node gateway and background services."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from otgen.controller.config import BootstrapConfig
from otgen.controller.db import Database
from otgen.controller.hub import NodeHub
from otgen.controller.services import EventBus, SettingsStore

if TYPE_CHECKING:
    from otgen.controller.orchestrator import Orchestrator
    from otgen.controller.tls import TlsManager


@dataclass
class AppContext:
    config: BootstrapConfig
    db: Database
    settings: SettingsStore
    bus: EventBus = field(default_factory=EventBus)
    hub: NodeHub = field(default_factory=NodeHub)
    orchestrator: Orchestrator = None  # type: ignore[assignment]
    extras: dict[str, Any] = field(default_factory=dict)
    tls: TlsManager | None = None  # None: plain HTTP (development)

    @property
    def tls_fingerprint(self) -> str | None:
        """Fingerprint of this controller's CA - what users compare at CLI login and on the setup page."""
        from otgen.controller.tls import pretty_fingerprint

        return pretty_fingerprint(self.tls.ca_fingerprint()) if self.tls else None
