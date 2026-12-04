"""pytest plugin: a migrated throwaway PostgreSQL database plus an UNPRIVILEGED application role.

Row-level security is bypassed by superusers, so any test that wants to prove a tenant boundary
must connect as a role that is neither a superuser nor ``BYPASSRLS`` -- exactly how production
runs. ``rls_database`` yields ``(admin_dsn, app_dsn)``; the database and role are dropped after.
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


def with_credentials(dsn: str, *, database: str | None = None, user: str | None = None, password: str | None = None) -> str:
    parts = urlsplit(dsn)
    netloc = parts.netloc
    if user is not None:
        netloc = f"{user}:{password}@{parts.netloc.rsplit('@', 1)[-1]}"
    path = f"/{database}" if database else parts.path
    return urlunsplit((parts.scheme, netloc, path, parts.query, parts.fragment))


@pytest.fixture
async def rls_database() -> AsyncGenerator[tuple[str, str]]:
    try:
        admin = await asyncpg.connect(DSN, timeout=3)
    except (OSError, asyncpg.PostgresError):
        pytest.skip("No PostgreSQL reachable for integration tests")
    suffix = uuid.uuid4().hex[:10]
    database, role, password = f"art_t_{suffix}", f"art_t_app_{suffix}", uuid.uuid4().hex
    try:
        await admin.execute(f'CREATE DATABASE "{database}"')
        await admin.execute(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS")
    finally:
        await admin.close()
    admin_dsn = with_credentials(DSN, database=database)
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    config.set_main_option("sqlalchemy.url", admin_dsn)
    await asyncio.to_thread(command.upgrade, config, "head")
    owner = await asyncpg.connect(admin_dsn)
    try:
        await owner.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{role}"')
        await owner.execute(f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{role}"')
        await owner.execute(f'REVOKE ALL ON TABLE alembic_version FROM "{role}"')  # as deploy/postgres/app-role.sql
        await owner.execute(f'REVOKE UPDATE, DELETE ON security_events, security_detections FROM "{role}"')
        await owner.execute(f'REVOKE DELETE ON security_incidents FROM "{role}"')
        await owner.execute(f'REVOKE INSERT, UPDATE, DELETE ON security_replay_tombstones, security_retention_receipts FROM "{role}"')
    finally:
        await owner.close()
    try:
        yield admin_dsn, with_credentials(admin_dsn, database=database, user=role, password=password)
    finally:
        admin = await asyncpg.connect(DSN)
        try:
            await admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid != pg_backend_pid()",
                database,
            )
            await admin.execute(f'DROP DATABASE IF EXISTS "{database}"')
            await admin.execute(f'DROP ROLE IF EXISTS "{role}"')
        finally:
            await admin.close()
