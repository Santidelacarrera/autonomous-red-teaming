"""PostgreSQL usage ledger against a real server, as an unprivileged role under row-level security."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import asyncpg
import pytest

from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.adapters.postgres_usage_ledger import PostgresUsageLedger
from art_sim.billing import (
    EntitlementService,
    Metric,
    Plan,
    QuotaExceededError,
    RecordOutcome,
    Subscription,
    SubscriptionRegistry,
    UsageEvent,
)
from art_sim.platform.sqlite import OperationalStoreError

pytest_plugins = ["pg_role_plugin"]

NOW = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
START, END = NOW - timedelta(days=5), NOW + timedelta(days=25)


def _event(event_id: str, org: str = "acme", qty: int = 1, metric: Metric = Metric.SIMULATION_RUN) -> UsageEvent:
    return UsageEvent(event_id, org, metric, qty, NOW)


@pytest.fixture
async def pools(rls_database: tuple[str, str]) -> AsyncGenerator[tuple[asyncpg.Pool, asyncpg.Pool]]:
    # Two independent pools stand in for two API replicas.
    a = await create_coordinator_pool(rls_database[1], min_size=1, max_size=8)
    b = await create_coordinator_pool(rls_database[1], min_size=1, max_size=8)
    try:
        yield a, b
    finally:
        await a.close()
        await b.close()


async def test_round_trip_idempotence_and_tenant_scoping(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    ledger = PostgresUsageLedger(pools[0])
    await ledger.health_check()
    assert await ledger.record(_event("e1", qty=3)) is True
    assert await ledger.record(_event("e1", qty=3)) is False  # replay
    assert await ledger.contains("acme", "e1") and not await ledger.contains("globex", "e1")
    # The same event id under another tenant is its own row.
    assert await ledger.record(_event("e1", org="globex")) is True
    assert await ledger.total("acme", Metric.SIMULATION_RUN, START, END) == 3
    assert await ledger.total("globex", Metric.SIMULATION_RUN, START, END) == 1
    assert await ledger.total("acme", Metric.EXPOSURE_ANALYSIS, START, END) == 0
    assert await ledger.total("acme", Metric.SIMULATION_RUN, NOW + timedelta(days=1), END) == 0  # outside the window


async def test_record_within_enforces_the_cap_and_answers_replays(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    ledger = PostgresUsageLedger(pools[0])
    outcomes = [await ledger.record_within(_event(f"r{i}"), limit=3, start=START, end=END) for i in range(5)]
    assert outcomes == [RecordOutcome.RECORDED] * 3 + [RecordOutcome.OVER_LIMIT] * 2
    # A replay of an already-counted event is a duplicate even though the cap is exhausted.
    assert await ledger.record_within(_event("r0"), limit=3, start=START, end=END) is RecordOutcome.DUPLICATE
    # A batch larger than the remaining room is refused whole, and recorded nothing.
    assert await ledger.record_within(_event("big", qty=2), limit=4, start=START, end=END) is RecordOutcome.OVER_LIMIT
    assert await ledger.total("acme", Metric.SIMULATION_RUN, START, END) == 3
    assert await ledger.record_within(_event("unlimited", qty=50), limit=None, start=START, end=END) is RecordOutcome.RECORDED


async def test_the_cap_cannot_be_overshot_by_concurrent_replicas(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    ledgers = (PostgresUsageLedger(pools[0]), PostgresUsageLedger(pools[1]))
    results = await asyncio.gather(
        *(ledgers[i % 2].record_within(_event(f"c{i}"), limit=10, start=START, end=END) for i in range(60))
    )
    assert results.count(RecordOutcome.RECORDED) == 10  # exactly the cap, never one more
    assert results.count(RecordOutcome.OVER_LIMIT) == 50
    assert await ledgers[0].total("acme", Metric.SIMULATION_RUN, START, END) == 10


async def test_concurrent_replays_of_one_event_are_counted_once(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    ledgers = (PostgresUsageLedger(pools[0]), PostgresUsageLedger(pools[1]))
    results = await asyncio.gather(*(ledgers[i % 2].record_within(_event("same"), limit=100, start=START, end=END) for i in range(20)))
    assert results.count(RecordOutcome.RECORDED) == 1 and results.count(RecordOutcome.DUPLICATE) == 19


async def test_the_database_blocks_an_unscoped_or_foreign_reader(
    rls_database: tuple[str, str], pools: tuple[asyncpg.Pool, asyncpg.Pool]
) -> None:
    await PostgresUsageLedger(pools[0]).record(_event("secret", qty=7))
    conn = await asyncpg.connect(rls_database[1])
    try:
        assert await conn.fetchval("SELECT count(*) FROM usage_events") == 0
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.scope','tenant',true), set_config('app.organization_id','globex',true)")
            assert await conn.fetchval("SELECT count(*) FROM usage_events") == 0
            with pytest.raises(asyncpg.PostgresError):
                await conn.execute("INSERT INTO usage_events VALUES ('acme', 'forged', 'simulation_run', 1, now())")
    finally:
        await conn.close()


async def test_quantities_must_be_positive_in_the_database_too(rls_database: tuple[str, str]) -> None:
    conn = await asyncpg.connect(rls_database[0])
    try:
        with pytest.raises(asyncpg.CheckViolationError):
            await conn.execute("INSERT INTO usage_events VALUES ('acme', 'neg', 'simulation_run', 0, now())")
    finally:
        await conn.close()


async def test_a_pool_without_the_coordinator_scope_fails_readiness(rls_database: tuple[str, str]) -> None:
    pool = await asyncpg.create_pool(rls_database[1], min_size=1, max_size=1)
    assert pool is not None
    try:
        with pytest.raises(OperationalStoreError, match="coordinator scope"):
            await PostgresUsageLedger(pool).health_check()
    finally:
        await pool.close()


async def test_entitlements_over_the_durable_ledger_survive_a_restart(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    plans = (Plan("tiny", "Tiny", {Metric.SIMULATION_RUN: 2}, frozenset()),)
    subs = SubscriptionRegistry([Subscription("acme", "tiny", datetime(2026, 11, 1, tzinfo=UTC))])
    first = EntitlementService(plans, subs, PostgresUsageLedger(pools[0]), clock=lambda: NOW)
    assert await first.consume("acme", Metric.SIMULATION_RUN, "run-1") is True
    assert await first.consume("acme", Metric.SIMULATION_RUN, "run-2") is True
    # "Restart": a brand-new service and pool see the same usage, and the cap still holds.
    second = EntitlementService(plans, subs, PostgresUsageLedger(pools[1]), clock=lambda: NOW)
    assert second.ledger_durable is True
    assert (await second.summary("acme"))["ledger_durable"] is True
    assert (await second.summary("acme"))["usage"]["simulation_run"]["used"] == 2  # type: ignore[index]
    with pytest.raises(QuotaExceededError):
        await second.consume("acme", Metric.SIMULATION_RUN, "run-3")
    assert await second.consume("acme", Metric.SIMULATION_RUN, "run-1") is False  # replay: not charged, not refused
