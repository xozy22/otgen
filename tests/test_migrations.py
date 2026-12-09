"""Schema migrations: fresh databases, databases from older versions, and models in sync with migrations."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import inspect, select

from otgen.controller.db import Base, Database, Setting


async def test_fresh_database(tmp_path: Path) -> None:
    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'fresh.db').as_posix()}")
    result = await db.migrate()
    assert result["from"] is None and result["to"] is not None
    async with db.engine.connect() as conn:
        tables = await conn.run_sync(lambda c: set(inspect(c).get_table_names()))
    assert {"nodes", "runs", "scenarios", "flow_samples", "alembic_version"} <= tables
    again = await db.migrate()  # idempotent
    assert again["from"] == again["to"] == result["to"]
    await db.dispose()


async def test_models_match_migrations(tmp_path: Path) -> None:
    """Fails when a model changed without a migration. Fix: python -m otgen.controller.migrate new "message"."""
    from otgen.controller.migrate import pending_model_changes

    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'check.db').as_posix()}")
    await db.migrate()
    async with db.engine.connect() as conn:
        diff = await conn.run_sync(pending_model_changes)
    assert diff == [], f"Model changes without a migration: {diff}"
    await db.dispose()


async def test_existing_database_from_older_version(tmp_path: Path) -> None:
    """Databases created with create_all (before migrations existed) are adopted without losing data."""
    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'old.db').as_posix()}")
    async with db.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with db.sessionmaker() as s:
        s.add(Setting(key="controller_name", value="legacy-lab"))
        await s.commit()
    result = await db.migrate()
    assert result["from"] == "0001" and result["to"] is not None
    async with db.sessionmaker() as s:
        row = (await s.execute(select(Setting).where(Setting.key == "controller_name"))).scalar_one()
    assert row.value == "legacy-lab"
    await db.dispose()
