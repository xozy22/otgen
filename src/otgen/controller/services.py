"""Controller-wide services: settings store, event bus, audit log, password hashing, secret encryption."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from otgen.controller.db import AuditEvent, Database, Setting
from otgen.core.logging import get_logger
from otgen.core.models import SafetyPolicy

log = get_logger(__name__)

DEFAULT_SETTINGS: dict[str, Any] = {
    "setup_complete": False,
    "controller_name": "otgen",
    "controller_address": None,
    "auto_discovery": True,
    "trusted_lab_mode": False,
    "trusted_subnet": None,
    "safety": SafetyPolicy().model_dump(),
    "retention_days": 14,
    "auto_capture_on_failure": False,
    "default_run_duration_s": None,
    "mcp_enabled": False,  # AI assistant access (MCP); see otgen.controller.mcp_http
    "mcp_auth": "password",
    "mcp_anonymous_role": "engineer",
}


class SettingsStore:
    def __init__(self, db: Database) -> None:
        self.db = db
        self._cache: dict[str, Any] = {}

    async def load(self) -> None:
        async with self.db.sessionmaker() as s:
            rows = (await s.execute(select(Setting))).scalars().all()
            self._cache = {**DEFAULT_SETTINGS, **{r.key: r.value for r in rows}}
            if "secret_key" not in self._cache:
                key = Fernet.generate_key().decode()
                s.add(Setting(key="secret_key", value=key))
                await s.commit()
                self._cache["secret_key"] = key

    def get(self, key: str) -> Any:
        return self._cache.get(key, DEFAULT_SETTINGS.get(key))

    def public(self) -> dict[str, Any]:
        return {k: v for k, v in self._cache.items() if k != "secret_key"}

    async def update(self, values: dict[str, Any]) -> None:
        async with self.db.sessionmaker() as s:
            for key, value in values.items():
                if key == "secret_key":
                    continue
                row = await s.get(Setting, key)
                if row:
                    row.value = value
                else:
                    s.add(Setting(key=key, value=value))
                self._cache[key] = value
            await s.commit()

    @property
    def safety(self) -> SafetyPolicy:
        return SafetyPolicy.model_validate(self.get("safety") or {})

    def encrypt(self, plaintext: str) -> str:
        return Fernet(self.get("secret_key").encode()).encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        return Fernet(self.get("secret_key").encode()).decrypt(token.encode()).decode()


@dataclass
class EventBus:
    """Fan-out of live events to UI WebSocket subscribers."""

    subscribers: set[asyncio.Queue[str]] = field(default_factory=set)

    def subscribe(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=5000)
        self.subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[str]) -> None:
        self.subscribers.discard(q)

    def publish(self, topic: str, data: Any) -> None:
        if not self.subscribers:
            return
        payload = json.dumps({"topic": topic, "data": data}, default=str)
        for q in list(self.subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            q.put_nowait(payload)


async def audit(session: AsyncSession, username: str, action: str, target: str = "", **details: Any) -> None:
    session.add(AuditEvent(username=username, action=action, target=target, details=details))
    log.info("audit." + action, user=username, target=target, **{k: str(v) for k, v in details.items()})


# ------------------------------------------------------------------------------- passwords and tokens

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, digest_b64 = stored.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError):
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
