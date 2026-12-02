"""The database itself enforces the tenant boundary (migration 0003, DS-RLS-POSTURE).

Row-level security is bypassed by superusers, so these tests connect through an
*unprivileged* role created in a throwaway database -- exactly how production must run. They
need a PostgreSQL whose administrative role can create databases and roles (the default dev
container qualifies); they are skipped otherwise.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import asyncpg
import pytest
from alembic import command
from alembic.config import Config

from art_sim.adapters.postgres_store import (
    PostgresOperationalStore,
    create_coordinator_pool,
)
from art_sim.platform.models import SimulationRun
from art_sim.platform.sqlite import OperationalStoreError

DSN = os.getenv("ART_PG_TEST_DSN", "postgresql://postgres:devpw@127.0.0.1:55432/artsim")
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_TABLES = (
    "simulation_runs",
    "workflow_checkpoints",
    "audit_events",
    "api_idempotency",
    "worker_leases",
    "simulation_results",
    "simulation_reviews",
)
_INSERT_RUN = (
    "INSERT INTO simulation_runs (run_id, payload, status, approval_status, updated_at) "
    "VALUES (gen_random_uuid(), '{\"organization_id\":\"acme\"}', 'created', 'not_required', now())"
)
_TENANT = "SELECT set_config('app.scope','tenant',true), set_config('app.organization_id',$1,true)"


def _with(
    dsn: str, *, database: str | None = None, user: str | None = None, password: str | None = None
) -> str:
    parts = urlsplit(dsn)
    netloc = parts.netloc
    if user is not None:
        netloc = f"{user}:{password}@{parts.netloc.rsplit('@', 1)[-1]}"
    path = f"/{database}" if database else parts.path
    return urlunsplit((parts.scheme, netloc, path, parts.query, parts.fragment))


@dataclass(frozen=True)
class Lab:
    admin_dsn: str  # superuser, owns the schema (bypasses RLS)
    app_dsn: str  # unprivileged application role (subject to RLS)
    acme: UUID
    globex: UUID


async def _reachable() -> bool:
    try:
        conn = await asyncpg.connect(DSN, timeout=3)
    except (OSError, asyncpg.PostgresError):
        return False
    await conn.close()
    return True


@pytest.fixture
async def lab() -> AsyncGenerator[Lab]:
    if not await _reachable():
        pytest.skip("No PostgreSQL reachable for integration tests")
    suffix = uuid.uuid4().hex[:10]
    database, role, password = f"art_rls_{suffix}", f"art_app_{suffix}", uuid.uuid4().hex
    admin = await asyncpg.connect(DSN)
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
        await owner.execute(f'REVOKE ALL ON TABLE alembic_version FROM "{role}"')  # as deploy/postgres/app-role.sql
    finally:
        await owner.close()
    app_dsn = _with(admin_dsn, user=role, password=password)

    store = await PostgresOperationalStore.from_dsn(app_dsn, min_size=1, max_size=3)
    try:
        ids: dict[str, UUID] = {}
        for tenant in ("acme", "globex"):
            run = SimulationRun(
                scenario_id="shadow-demo",
                graph_version="g",
                workflow_version="v1",
                created_by=f"seed-{tenant}",
                organization_id=tenant,
            )
            await store.create_run(run)
            ids[tenant] = run.run_id
    finally:
        await store.close()
    try:
        yield Lab(admin_dsn=admin_dsn, app_dsn=app_dsn, acme=ids["acme"], globex=ids["globex"])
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


async def test_organization_is_a_real_column_derived_from_the_payload(lab: Lab) -> None:
    conn = await asyncpg.connect(lab.admin_dsn)
    try:
        fetched = await conn.fetch("SELECT run_id, organization_id FROM simulation_runs")
    finally:
        await conn.close()
    assert {r["run_id"]: r["organization_id"] for r in fetched} == {
        lab.acme: "acme",
        lab.globex: "globex",
    }


@pytest.mark.parametrize("table", _TABLES)
async def test_an_unscoped_connection_with_the_app_role_sees_nothing(lab: Lab, table: str) -> None:
    # The BAS data-layer attack: the application's own credentials, no scope declared.
    conn = await asyncpg.connect(lab.app_dsn)
    try:
        count = await conn.fetchval(f"SELECT count(*) FROM {table}")  # nosec B608 - constant
    finally:
        await conn.close()
    assert count == 0


async def test_an_unscoped_connection_cannot_write(lab: Lab) -> None:
    conn = await asyncpg.connect(lab.app_dsn)
    try:
        with pytest.raises(asyncpg.PostgresError):
            await conn.execute(_INSERT_RUN)
        assert await conn.execute("UPDATE simulation_runs SET status='failed'") == "UPDATE 0"
        assert await conn.execute("DELETE FROM simulation_runs") == "DELETE 0"
    finally:
        await conn.close()


async def test_a_forged_unknown_scope_value_grants_nothing(lab: Lab) -> None:
    conn = await asyncpg.connect(
        lab.app_dsn, server_settings={"app.scope": "admin", "app.organization_id": "acme"}
    )
    try:
        assert await conn.fetchval("SELECT count(*) FROM simulation_runs") == 0
    finally:
        await conn.close()


async def test_a_tenant_scope_is_confined_to_its_own_organization(lab: Lab) -> None:
    conn = await asyncpg.connect(lab.app_dsn)
    try:
        async with conn.transaction():
            await conn.execute(_TENANT, "globex")
            fetched = await conn.fetch("SELECT organization_id FROM simulation_runs")
            # Child rows follow their parent run, never another tenant's.
            events = await conn.fetchval("SELECT count(*) FROM audit_events")
            # A tenant scope is read-only, whatever it asks for.
            with pytest.raises(asyncpg.PostgresError):
                await conn.execute(_INSERT_RUN)
    finally:
        await conn.close()
    assert {r["organization_id"] for r in fetched} == {"globex"}
    assert events == 1


async def test_tenant_scope_does_not_leak_after_the_transaction(lab: Lab) -> None:
    conn = await asyncpg.connect(lab.app_dsn)
    try:
        async with conn.transaction():
            await conn.execute(_TENANT, "acme")
        assert await conn.fetchval("SELECT count(*) FROM simulation_runs") == 0
    finally:
        await conn.close()


async def test_the_coordinator_store_still_works_end_to_end_under_rls(lab: Lab) -> None:
    store = await PostgresOperationalStore.from_dsn(lab.app_dsn, min_size=1, max_size=3)
    try:
        await store.health_check()
        assert (await store.get_run(lab.acme)).organization_id == "acme"
        claim = await store.acquire_execution(lab.acme, "worker-1", uuid.uuid4())
        assert claim is not None
        await store.mark_waiting_approval(lab.acme, "worker-1", claim.fencing_token)
        assert len(await store.list_events(lab.acme)) >= 1
    finally:
        await store.close()


async def test_list_runs_is_tenant_scoped_by_the_database(lab: Lab) -> None:
    store = await PostgresOperationalStore.from_dsn(lab.app_dsn, min_size=1, max_size=3)
    try:
        acme = await store.list_runs(organization_id="acme")
        globex = await store.list_runs(organization_id="globex")
        assert {r.organization_id for r in acme} == {"acme"}
        assert {r.organization_id for r in globex} == {"globex"}
        assert await store.list_runs(organization_id="initech") == ()
        # Unscoped listing is the coordinator's own (workers, retention), never an API path.
        assert {r.organization_id for r in await store.list_runs()} == {"acme", "globex"}
    finally:
        await store.close()


async def test_a_pool_without_the_coordinator_scope_fails_readiness_closed(lab: Lab) -> None:
    pool = await asyncpg.create_pool(lab.app_dsn, min_size=1, max_size=1)
    assert pool is not None
    store = PostgresOperationalStore(pool)
    try:
        with pytest.raises(OperationalStoreError, match="coordinator scope"):
            await store.health_check()
    finally:
        await store.close()


async def test_coordinator_scope_survives_connection_recycling(lab: Lab) -> None:
    # asyncpg issues RESET ALL on release; a session-level SET would be lost, the startup
    # packet setting must not be.
    pool = await create_coordinator_pool(lab.app_dsn, min_size=1, max_size=1)
    try:
        for _ in range(5):
            async with pool.acquire() as conn:
                await conn.execute("SELECT set_config('app.scope','tenant',false)")
            async with pool.acquire() as conn:
                scope = await conn.fetchval("SELECT current_setting('app.scope', true)")
                assert scope == "coordinator"
                assert await conn.fetchval("SELECT count(*) FROM simulation_runs") == 2
    finally:
        await pool.close()


async def test_coordinator_scope_holds_when_a_pooler_drops_startup_parameters(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Supavisor/PgBouncer/RDS Proxy do not forward custom startup parameters (verified against
    # Supabase): the scope must come from the connect-time SET and the reset query instead.
    real_create_pool = asyncpg.create_pool

    def without_startup_settings(*args: object, **kwargs: object) -> object:
        kwargs.pop("server_settings", None)  # what the pooler does
        return real_create_pool(*args, **kwargs)

    monkeypatch.setattr(asyncpg, "create_pool", without_startup_settings)
    pool = await create_coordinator_pool(lab.app_dsn, min_size=1, max_size=1)
    try:
        for _ in range(3):
            async with pool.acquire() as conn:
                assert await conn.fetchval("SELECT current_setting('app.scope', true)") == "coordinator"
                await conn.execute("SELECT set_config('app.scope','tenant',false)")  # must not leak
        async with pool.acquire() as conn:
            assert await conn.fetchval("SELECT count(*) FROM simulation_runs") == 2
        await PostgresOperationalStore(pool).health_check()
    finally:
        await pool.close()


async def test_the_app_role_cannot_touch_the_migration_ledger(lab: Lab) -> None:
    assert "REVOKE ALL ON TABLE alembic_version" in (REPO_ROOT / "deploy/postgres/app-role.sql").read_text()
    conn = await asyncpg.connect(lab.app_dsn)
    try:
        for statement in ("UPDATE alembic_version SET version_num = '0001'", "SELECT * FROM alembic_version"):
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await conn.execute(statement)
    finally:
        await conn.close()
