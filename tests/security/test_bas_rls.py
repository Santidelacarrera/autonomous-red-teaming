"""DS-RLS-POSTURE flips from ``gap`` to ``blocked`` once the database enforces the boundary.

The campaign is run against a real PostgreSQL provisioned the way production must be: schema by
migrations (0003 enables forced row-level security) and an application role that is neither a
superuser nor ``BYPASSRLS``. The same campaign against a superuser role must keep reporting the
gap, so the probe cannot be satisfied by merely turning RLS on while connected as an exempt role.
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

from art_sim.bas.authorization import GrantedAuthorization
from art_sim.bas.models import Verdict
from art_sim.bas.runner import run_campaign

pytest_plugins = ["bas_plugin"]  # provides the `bas_grant` fixture

DSN = os.getenv("ART_PG_TEST_DSN")
REPO_ROOT = Path(__file__).resolve().parent.parent.parent

pytestmark = pytest.mark.skipif(not DSN, reason="ART_PG_TEST_DSN is not set; no real PostgreSQL")


def _with(
    dsn: str, *, database: str, user: str | None = None, password: str | None = None
) -> str:
    parts = urlsplit(dsn)
    netloc = parts.netloc
    if user is not None:
        netloc = f"{user}:{password}@{parts.netloc.rsplit('@', 1)[-1]}"
    return urlunsplit((parts.scheme, netloc, f"/{database}", parts.query, parts.fragment))


@pytest.fixture
async def provisioned() -> AsyncGenerator[tuple[str, str]]:
    """(superuser DSN, unprivileged-app-role DSN) on a migrated throwaway database."""
    assert DSN is not None
    suffix = uuid.uuid4().hex[:10]
    database, role, password = f"art_bas_{suffix}", f"art_bas_app_{suffix}", uuid.uuid4().hex
    try:
        admin = await asyncpg.connect(DSN, timeout=3)
    except (OSError, asyncpg.PostgresError):
        pytest.skip("No PostgreSQL reachable for integration tests")
    try:
        await admin.execute(f'CREATE DATABASE "{database}"')
        await admin.execute(
            f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS"
        )
    finally:
        await admin.close()
    admin_dsn = _with(DSN, database=database)
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    config.set_main_option("sqlalchemy.url", admin_dsn)
    await asyncio.to_thread(command.upgrade, config, "head")
    owner = await asyncpg.connect(admin_dsn)
    try:
        await owner.execute(
            f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{role}"'
        )
        await owner.execute(f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{role}"')
    finally:
        await owner.close()
    try:
        yield admin_dsn, _with(admin_dsn, database=database, user=role, password=password)
    finally:
        admin = await asyncpg.connect(DSN)
        try:
            await admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid != pg_backend_pid()",
                database,
            )
            await admin.execute(f'DROP DATABASE IF EXISTS "{database}"')
            await admin.execute(f'DROP ROLE IF EXISTS "{role}"')
        finally:
            await admin.close()


async def test_unprivileged_role_on_a_migrated_database_blocks_the_unscoped_read(
    tmp_path: Path, bas_grant: GrantedAuthorization, provisioned: tuple[str, str]
) -> None:
    _, app_dsn = provisioned
    report = await run_campaign(tmp_path, authorization=bas_grant, postgres_dsn=app_dsn)
    verdicts = {r.case_id: r for r in report.results}
    assert verdicts["DS-RLS-POSTURE"].verdict is Verdict.BLOCKED
    assert "returns no rows" in verdicts["DS-RLS-POSTURE"].detail
    # With the boundary enforced by the database there is no open finding left at all.
    assert report.exit_code(strict=True) == 0
    assert not [c for c, r in verdicts.items() if r.verdict in (Verdict.BREACHED, Verdict.GAP)]


async def test_a_superuser_role_is_still_reported_as_a_gap_even_with_rls_enabled(
    tmp_path: Path, bas_grant: GrantedAuthorization, provisioned: tuple[str, str]
) -> None:
    admin_dsn, _ = provisioned
    report = await run_campaign(tmp_path, authorization=bas_grant, postgres_dsn=admin_dsn)
    case = {r.case_id: r for r in report.results}["DS-RLS-POSTURE"]
    assert case.verdict is Verdict.GAP
    assert "superuser or has BYPASSRLS" in case.detail
