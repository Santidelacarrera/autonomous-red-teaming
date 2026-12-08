"""Real two-pool automation claims, RLS, replay and stale-owner fencing."""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from pydantic import SecretStr

from art_sim.adapters.postgres_automation import PostgresAutomationStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.automation import AutomationService
from art_sim.automation.models import Destination, NotificationCreate, Schedule, ScheduleCreate

pytest_plugins = ["pg_role_plugin"]
NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)


async def test_replicas_claim_distinct_jobs_and_keep_tenant_boundaries(rls_database: tuple[str, str]) -> None:
    a = await create_coordinator_pool(rls_database[1], min_size=1, max_size=4)
    b = await create_coordinator_pool(rls_database[1], min_size=1, max_size=4)
    keys = []

    async def dispatch(org: str, scenario: str, key: str) -> object:
        keys.append((org, key))
        await asyncio.sleep(0)
        return None

    try:
        first = AutomationService(PostgresAutomationStore(a), dispatch, clock=lambda: NOW)
        second = AutomationService(PostgresAutomationStore(b), dispatch, clock=lambda: NOW)
        for _ in range(40):
            await first.create_schedule("acme", ScheduleCreate(scenario_id="shadow-demo", interval_minutes=1, next_due=NOW-timedelta(days=1)))
        result = await asyncio.gather(first.tick("acme", limit=20), second.tick("acme", limit=20))
        assert sum(row["dispatched"] for row in result) == 40
        assert len(keys) == len(set(keys)) == 40
        assert await first.schedules("foreign") == []
        assert all(row.next_due > NOW for row in await first.schedules("acme"))
        async with a.acquire() as conn, conn.transaction():
            await conn.execute("SELECT set_config('app.scope','tenant',true),set_config('app.organization_id','foreign',true)")
            assert await conn.fetchval("SELECT count(*) FROM automation_jobs") == 0
    finally:
        await a.close()
        await b.close()


async def test_expired_owner_cannot_commit_after_another_pool_claims(rls_database: tuple[str, str]) -> None:
    a = await create_coordinator_pool(rls_database[1], min_size=1, max_size=2)
    b = await create_coordinator_pool(rls_database[1], min_size=1, max_size=2)

    async def dispatch(org: str, scenario: str, key: str) -> object:
        return None

    try:
        first, second = PostgresAutomationStore(a), PostgresAutomationStore(b)
        service = AutomationService(first, dispatch, clock=lambda: NOW)
        await service.create_schedule("acme", ScheduleCreate(scenario_id="shadow-demo", interval_minutes=5, next_due=NOW))
        old = (await first.claim("acme", "schedule", now=NOW))[0]
        current = (await second.claim("acme", "schedule", now=NOW+timedelta(seconds=91)))[0]
        assert isinstance(old.job, Schedule) and isinstance(current.job, Schedule)
        assert old.job.occurrence_id == current.job.occurrence_id
        assert not await first.finish("acme", old, old.job, now=NOW+timedelta(seconds=92))
        assert await second.finish("acme", current, current.job, now=NOW+timedelta(seconds=92))
    finally:
        await a.close()
        await b.close()


async def test_notification_duplicate_is_durable_and_cannot_be_replayed_as_pending(rls_database: tuple[str, str]) -> None:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=3)

    async def dispatch(org: str, scenario: str, key: str) -> object:
        return None

    calls = []

    async def sender(destination: Destination, body: bytes, event_id: object) -> bool:
        calls.append(event_id)
        return True

    try:
        store = PostgresAutomationStore(pool)
        service = AutomationService(store, dispatch, sender=sender, clock=lambda: NOW,
            destinations=(Destination(destination_id="ops", url=SecretStr("https://notify.invalid"), signing_secret=SecretStr("s"*32), organizations=frozenset({"acme"})),))
        event = NotificationCreate(destination_id="ops", kind="test", reference_id=uuid4(), event_id=uuid4(), status="test")
        await service.enqueue("acme", event)
        assert (await service.deliver("acme"))["delivered"] == 1
        repeat = await service.enqueue("acme", event)
        assert repeat.state == "delivered"
        assert (await service.deliver("acme"))["claimed"] == 0 and len(calls) == 1
    finally:
        await pool.close()
