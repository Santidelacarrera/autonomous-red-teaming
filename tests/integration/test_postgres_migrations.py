"""Integration tests for the Alembic migration chain against a real PostgreSQL.

Requires a reachable PostgreSQL (set ART_PG_TEST_DSN, or run the default dev container at
postgresql://postgres:devpw@127.0.0.1:55432/artsim) whose role may create databases. Skipped
if no database is reachable. Each test runs against its own throwaway *database* (not just
a schema), created and dropped per test, so it never collides with
``tests/integration/test_postgres_store.py``'s fixtures running in the same server.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncGenerator
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from alembic import command
from alembic.config import Config

DSN = os.getenv("ART_PG_TEST_DSN", "postgresql://postgres:devpw@127.0.0.1:55432/artsim")
REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# alembic's `env.py` drives the async engine with its own `asyncio.run(...)`; calling
# `command.upgrade`/`downgrade` directly from inside a pytest-asyncio test would nest event
# loops, so every call below runs on a worker thread, which has none.


async def _upgrade(config: Config, revision: str) -> None:
    await asyncio.to_thread(command.upgrade, config, revision)


async def _downgrade(config: Config, revision: str) -> None:
    await asyncio.to_thread(command.downgrade, config, revision)


def _dsn_with_database(dsn: str, database: str) -> str:
    parts = urlsplit(dsn)
    return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))


async def _reachable() -> bool:
    try:
        conn = await asyncpg.connect(DSN, timeout=3)
    except (OSError, asyncpg.PostgresError):
        return False
    await conn.close()
    return True


@pytest.fixture
async def migration_dsn() -> AsyncGenerator[str]:
    """Create a uniquely named throwaway database and drop it afterward."""
    if not await _reachable():
        pytest.skip("No PostgreSQL reachable for integration tests")
    database = f"art_migrations_test_{uuid.uuid4().hex[:12]}"
    admin = await asyncpg.connect(DSN)
    try:
        await admin.execute(f'CREATE DATABASE "{database}"')
    finally:
        await admin.close()
    try:
        yield _dsn_with_database(DSN, database)
    finally:
        admin = await asyncpg.connect(DSN)
        try:
            await admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid != pg_backend_pid()",
                database,
            )
            await admin.execute(f'DROP DATABASE IF EXISTS "{database}"')
        finally:
            await admin.close()


def _config_for(dsn: str) -> Config:
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    config.set_main_option("sqlalchemy.url", dsn)
    return config


async def test_upgrade_head_creates_expected_tables(migration_dsn: str) -> None:
    config = _config_for(migration_dsn)
    await _upgrade(config, "head")

    conn = await asyncpg.connect(migration_dsn)
    try:
        tables = {
            row["table_name"]
            for row in await conn.fetch(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
            )
        }
    finally:
        await conn.close()
    assert {
        "simulation_runs",
        "workflow_checkpoints",
        "audit_events",
        "api_idempotency",
        "worker_leases",
        "simulation_results",
        "simulation_reviews",
        "alembic_version",
        "control_plane_records",
        "billing_accounts",
        "billing_event_receipts",
        "automation_jobs",
    } <= tables


async def test_upgrade_head_creates_retention_indexes(migration_dsn: str) -> None:
    config = _config_for(migration_dsn)
    await _upgrade(config, "head")

    conn = await asyncpg.connect(migration_dsn)
    try:
        indexes = {
            row["indexname"]
            for row in await conn.fetch(
                "SELECT indexname FROM pg_indexes WHERE schemaname = 'public'"
            )
        }
    finally:
        await conn.close()
    assert "ix_simulation_runs_status_updated_at" in indexes
    assert "ix_simulation_results_created_at" in indexes
    assert "ix_workflow_checkpoints_created_at" in indexes


async def test_downgrade_to_base_drops_tables(migration_dsn: str) -> None:
    config = _config_for(migration_dsn)
    await _upgrade(config, "head")
    await _downgrade(config, "base")

    conn = await asyncpg.connect(migration_dsn)
    try:
        remaining = await conn.fetch(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name != 'alembic_version'"
        )
    finally:
        await conn.close()
    assert remaining == []


async def test_upgrade_is_idempotent_against_an_already_initialized_database(
    migration_dsn: str,
) -> None:
    """Running 0001 against a DB already bootstrapped by ``store.initialize()`` is a no-op."""
    conn = await asyncpg.connect(migration_dsn)
    try:
        await conn.execute(
            'CREATE TABLE "simulation_runs" ('
            "  run_id UUID PRIMARY KEY, payload TEXT NOT NULL, status TEXT NOT NULL,"
            "  approval_status TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL"
            ")"
        )
    finally:
        await conn.close()

    config = _config_for(migration_dsn)
    await _upgrade(config, "head")  # must not raise on the pre-existing table

    conn = await asyncpg.connect(migration_dsn)
    try:
        version = await conn.fetchval("SELECT version_num FROM alembic_version")
    finally:
        await conn.close()
    assert version == "0014"


async def test_upgrade_head_enables_forced_row_level_security_everywhere(
    migration_dsn: str,
) -> None:
    config = _config_for(migration_dsn)
    await _upgrade(config, "head")

    conn = await asyncpg.connect(migration_dsn)
    try:
        rows = await conn.fetch(
            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version'"
        )
        policies = {r["tablename"] for r in await conn.fetch("SELECT tablename FROM pg_policies")}
    finally:
        await conn.close()
    assert len(rows) == 22  # 18 existing + administration + 2 billing + automation
    assert {"control_plane_records", "billing_accounts", "billing_event_receipts", "automation_jobs"} <= {r["relname"] for r in rows}
    assert {"security_events", "security_detections", "security_incidents", "security_replay_tombstones", "security_retention_receipts"} <= {r["relname"] for r in rows}
    assert all(r["relrowsecurity"] and r["relforcerowsecurity"] for r in rows)
    assert policies == {r["relname"] for r in rows}


async def test_downgrade_from_rls_restores_an_open_schema(migration_dsn: str) -> None:
    config = _config_for(migration_dsn)
    await _upgrade(config, "head")
    await _downgrade(config, "0002")

    conn = await asyncpg.connect(migration_dsn)
    try:
        enabled = await conn.fetchval(
            "SELECT count(*) FROM pg_class WHERE relrowsecurity AND relkind = 'r'"
        )
        policies = await conn.fetchval("SELECT count(*) FROM pg_policies")
        column = await conn.fetchval(
            "SELECT count(*) FROM information_schema.columns "
            "WHERE table_name = 'simulation_runs' AND column_name = 'organization_id'"
        )
    finally:
        await conn.close()
    assert (enabled, policies, column) == (0, 0, 0)


async def test_inventory_tables_are_tenant_keyed_with_composite_foreign_keys(migration_dsn: str) -> None:
    config = _config_for(migration_dsn)
    await _upgrade(config, "head")

    conn = await asyncpg.connect(migration_dsn)
    try:
        fks = await conn.fetch(
            "SELECT conrelid::regclass::text AS tbl, pg_get_constraintdef(oid) AS definition "
            "FROM pg_constraint WHERE contype = 'f' AND conrelid::regclass::text LIKE 'inventory_%'"
        )
    finally:
        await conn.close()
    assert len(fks) == 3
    assert all("(organization_id," in row["definition"] and "ON DELETE CASCADE" in row["definition"] for row in fks)


async def test_downgrade_0004_removes_only_the_inventory(migration_dsn: str) -> None:
    config = _config_for(migration_dsn)
    await _upgrade(config, "head")
    await _downgrade(config, "0003")  # removes 0005 then 0004

    conn = await asyncpg.connect(migration_dsn)
    try:
        inventory = await conn.fetchval("SELECT count(*) FROM pg_class WHERE relname LIKE 'inventory_%' AND relkind = 'r'")
        forced = await conn.fetchval("SELECT count(*) FROM pg_class WHERE relkind = 'r' AND relforcerowsecurity")
    finally:
        await conn.close()
    assert (inventory, forced) == (0, 7)



_HOT_PATH_INDEXES = {"ix_audit_events_run_seq", "ix_api_idempotency_run_id", "ix_inventory_rel_target"}


async def test_0008_hot_path_indexes_exist_after_upgrade_and_are_dropped_by_downgrade(
    migration_dsn: str,
) -> None:
    config = _config_for(migration_dsn)

    async def present() -> set[str]:
        conn = await asyncpg.connect(migration_dsn)
        try:
            rows = await conn.fetch("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
        finally:
            await conn.close()
        return {r["indexname"] for r in rows} & _HOT_PATH_INDEXES

    await _upgrade(config, "head")
    assert await present() == _HOT_PATH_INDEXES
    await _downgrade(config, "0007")
    assert await present() == set()
    await _upgrade(config, "head")  # re-applies cleanly (IF NOT EXISTS / IF EXISTS)
    assert await present() == _HOT_PATH_INDEXES


async def test_0008_replaces_an_invalid_leftover_index(migration_dsn: str) -> None:
    """A cancelled CREATE INDEX CONCURRENTLY leaves an INVALID index that IF NOT EXISTS would keep."""
    config = _config_for(migration_dsn)
    await _upgrade(config, "0007")
    conn = await asyncpg.connect(migration_dsn)
    try:
        await conn.execute("CREATE INDEX ix_audit_events_run_seq ON audit_events (run_id, sequence)")
        await conn.execute("CREATE INDEX ix_api_idempotency_run_id ON api_idempotency (run_id)")
        await conn.execute(  # needs a superuser, like the rest of this module's throwaway database
            "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'ix_audit_events_run_seq'::regclass"
        )
    finally:
        await conn.close()

    await _upgrade(config, "0008")

    conn = await asyncpg.connect(migration_dsn)
    try:
        rows = await conn.fetch(
            "SELECT c.relname, i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE c.relname = ANY($1::text[])",
            sorted(_HOT_PATH_INDEXES),
        )
    finally:
        await conn.close()
    assert {r["relname"]: r["indisvalid"] for r in rows} == dict.fromkeys(_HOT_PATH_INDEXES, True)


async def test_0009_drops_the_idempotency_foreign_key_so_purged_runs_leave_tombstones(migration_dsn: str) -> None:
    config = _config_for(migration_dsn)

    async def has_fk() -> bool:
        conn = await asyncpg.connect(migration_dsn)
        try:
            return bool(
                await conn.fetchval("SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'api_idempotency'::regclass AND contype = 'f')")
            )
        finally:
            await conn.close()

    await _upgrade(config, "head")
    assert await has_fk() is False
    await _downgrade(config, "0008")
    assert await has_fk() is True
    await _upgrade(config, "head")  # re-applies cleanly
    assert await has_fk() is False
