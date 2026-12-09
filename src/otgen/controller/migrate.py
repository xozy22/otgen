"""Database schema migrations (Alembic), applied automatically when the controller starts.

* Fresh database: all migrations run, creating the schema.
* Database created by an older otgen version without migrations (``create_all``): it is stamped with the
  baseline revision first, then upgraded.
* Up to date: nothing happens.

Developers add a migration after changing models with ``python -m otgen.controller.migrate new "message"``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Connection, inspect

from otgen.core.logging import get_logger

log = get_logger(__name__)

MIGRATIONS = Path(__file__).parent / "migrations"
BASELINE = "0001"


def _config(connection: Connection | None = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def current_revision(connection: Connection) -> str | None:
    return MigrationContext.configure(connection).get_current_revision()  # type: ignore[no-any-return]


def upgrade(connection: Connection) -> dict[str, Any]:
    """Bring the schema to the newest revision. Runs synchronously on a connection (use ``run_sync``)."""
    cfg = _config(connection)
    before = current_revision(connection)
    tables = set(inspect(connection).get_table_names())
    if before is None and "nodes" in tables:
        log.info("db.stamp_existing", message="Existing database without migration history - adopting it")
        command.stamp(cfg, BASELINE)
        before = BASELINE
    command.upgrade(cfg, "head")
    after = current_revision(connection)
    if before != after:
        log.info("db.migrated", from_revision=before, to_revision=after)
    return {"from": before, "to": after}


def pending_model_changes(connection: Connection) -> list[Any]:
    """Differences between the models and the migrated schema (should be empty - used by tests)."""
    from alembic.autogenerate import compare_metadata

    from otgen.controller.db import Base

    ctx = MigrationContext.configure(connection, opts={"compare_type": True, "render_as_batch": True})
    return list(compare_metadata(ctx, Base.metadata))


def _new_revision(message: str) -> None:
    """Create a migration from the model changes, using a scratch SQLite database at the current head."""
    import tempfile

    from sqlalchemy import create_engine

    with tempfile.TemporaryDirectory() as tmp:
        engine = create_engine(f"sqlite:///{Path(tmp) / 'scratch.db'}")
        with engine.begin() as conn:
            command.upgrade(_config(conn), "head")
            cfg = _config(conn)
            command.revision(cfg, message=message, autogenerate=True)
        engine.dispose()


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "new":
        _new_revision(" ".join(sys.argv[2:]))
    else:
        print('usage: python -m otgen.controller.migrate new "describe the change"')
