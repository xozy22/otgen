"""Alembic environment. Runs inside the controller on start-up (see otgen.controller.migrate)."""

from __future__ import annotations

from alembic import context

from otgen.controller.db import Base

config = context.config
target_metadata = Base.metadata


def run_migrations() -> None:
    connection = config.attributes.get("connection")
    if connection is None:
        raise RuntimeError("Migrations are run by the controller (otgen.controller.migrate), not the alembic CLI.")
    context.configure(connection=connection, target_metadata=target_metadata,
                      render_as_batch=True,  # SQLite needs batch mode to alter columns
                      compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


run_migrations()
