"""An exhausted pool or a stuck statement must fail fast, not hang the request forever."""

from __future__ import annotations

import asyncio

import pytest

from art_sim.adapters.postgres_store import create_coordinator_pool

pytest_plugins = ["pg_role_plugin"]


async def test_exhausted_pool_times_out_and_keeps_the_coordinator_scope(rls_database: tuple[str, str]) -> None:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=1, acquire_timeout=0.3)
    try:
        async with pool.acquire() as held:
            assert await held.fetchval("SELECT current_setting('app.scope', true)") == "coordinator"
            with pytest.raises(TimeoutError):
                async with pool.acquire():
                    pytest.fail("the only connection is held")  # pragma: no cover
        async with pool.acquire() as again:  # the pool recovers once the connection is released
            assert await again.fetchval("SELECT current_setting('app.scope', true)") == "coordinator"
    finally:
        await pool.close()


async def test_command_timeout_bounds_a_stuck_statement(rls_database: tuple[str, str]) -> None:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=1, command_timeout=0.3)
    try:
        async with pool.acquire() as conn:
            with pytest.raises(asyncio.TimeoutError):
                await conn.execute("SELECT pg_sleep(5)")
    finally:
        await pool.close()
