# ADR 0004 — SQLite by default, PostgreSQL/TimescaleDB optional

**Status:** Accepted (2026-12-07)

## Context
PLAN.md §17 chose PostgreSQL + TimescaleDB.

## Decision
SQLAlchemy 2 (async) with **SQLite in WAL mode** as the default (`/var/lib/otgen/otgen.db`). Setting
`OTGEN_DATABASE_URL=postgresql+asyncpg://...` switches to PostgreSQL; the Compose stack ships TimescaleDB for that.
Metrics are stored as per-second aggregates per flow and per server endpoint, with a retention job (default 14 days).

## Rationale
The controller appliance should work with no database to set up. Per-second aggregates keep row counts modest
(a 100-flow run produces ~360 k rows per hour), well within SQLite's comfort zone.

## Consequences
+ Single-file backup of everything; trivial appliance.
− Very large, long-running labs should use PostgreSQL.

## Schema migrations (added 2026-12-07)
Alembic migrations live in `otgen/controller/migrations` and run automatically on every controller start
(`Database.migrate`). A database created by an earlier version without migration history is stamped with the
baseline `0001` and then upgraded, so no data is lost. After changing a model, create a migration with
`python -m otgen.controller.migrate new "describe the change"`; `tests/test_migrations.py` fails if a model change
has no migration. The test suite runs against SQLite by default and against PostgreSQL/TimescaleDB with
`OTGEN_TEST_POSTGRES=postgresql+asyncpg://user:pw@host:5432`.
