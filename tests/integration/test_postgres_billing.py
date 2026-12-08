"""Billing reconciliation across real PostgreSQL replicas and an unprivileged role."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import asyncpg
import pytest

from art_sim.adapters.postgres_billing import PostgresBillingStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.billing import Metric, Plan
from art_sim.billing.reconciliation import (
    Assessment,
    BillingBinding,
    BillingConflict,
    BillingService,
    BillingUnavailable,
    BindingChange,
)

pytest_plugins = ["pg_role_plugin"]
NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)
SECRET = "whsec_fixtureonly123456789"
PLAN = Plan("paid", "Fixture", {Metric.SIMULATION_RUN: 2})
BINDING = BindingChange(customer_id="cus_a", subscription_id="sub_a", price_id="price_a", plan_id="paid",
                        period_anchor=datetime(2026, 12, 1, tzinfo=UTC), expected_version=0)


class Provider:
    def __init__(self) -> None:
        self.calls = 0
        self.failure = False

    async def validate_binding(self, organization: str, binding: BillingBinding, *, livemode: bool) -> None:
        pass

    async def assess(self, binding: BillingBinding, *, livemode: bool, now: datetime) -> Assessment:
        self.calls += 1
        await asyncio.sleep(0)
        if self.failure:
            raise RuntimeError("private-provider-error")
        return Assessment(status="active", reason="paid-and-verified", paid_until=NOW+timedelta(days=1), currency="USD", charge_id="ch_a")


@pytest.fixture
async def pools(rls_database: tuple[str, str]) -> AsyncGenerator[tuple[asyncpg.Pool, asyncpg.Pool]]:
    first = await create_coordinator_pool(rls_database[1], min_size=1, max_size=4)
    second = await create_coordinator_pool(rls_database[1], min_size=1, max_size=4)
    try:
        yield first, second
    finally:
        await first.close(); await second.close()


def event(event_id: str = "evt_a", detail: str = "fixed") -> tuple[bytes, str]:
    raw = json.dumps({"id": event_id, "object": "event", "type": "invoice.paid", "livemode": False,
                      "data": {"object": {"customer": "cus_a", "detail": detail}}}).encode()
    stamp = str(int(NOW.timestamp()))
    return raw, f"t={stamp},v1="+hmac.new(SECRET.encode(), stamp.encode()+b"."+raw, hashlib.sha256).hexdigest()


async def test_two_replicas_process_one_event_and_bindings_are_globally_unique(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    provider = Provider()
    first = BillingService(PostgresBillingStore(pools[0]), provider, [PLAN], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)
    second = BillingService(PostgresBillingStore(pools[1]), provider, [PLAN], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)
    await first.bind("acme", BINDING)
    await first.store.health_check()
    replies = await asyncio.gather(*(svc.webhook("acme", *event()) for svc in (first, second)*4))
    assert sum(not reply["duplicate"] for reply in replies) == 1
    assert provider.calls == 1
    assert (await second.subscription_loader("acme")).status.value == "active"  # type: ignore[union-attr]
    assert await second.subscription_loader("foreign") is None
    with pytest.raises(BillingConflict):
        await first.bind("foreign", BINDING)
    before = await first.state("acme")
    with pytest.raises(BillingConflict):
        await second.webhook("acme", *event(detail="conflicting"))
    assert await first.state("acme") == before


async def test_provider_failure_denial_is_committed_without_marking_event_processed(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    provider = Provider()
    first = BillingService(PostgresBillingStore(pools[0]), provider, [PLAN], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)
    second = BillingService(PostgresBillingStore(pools[1]), provider, [PLAN], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)
    await first.bind("acme", BINDING); await first.webhook("acme", *event())
    provider.failure = True
    with pytest.raises(BillingUnavailable):
        await first.webhook("acme", *event("evt_retry"))
    assert (await second.subscription_loader("acme")).status.value == "suspended"  # type: ignore[union-attr]
    provider.failure = False
    assert (await second.webhook("acme", *event("evt_retry")))["duplicate"] is False
    assert (await first.subscription_loader("acme")).status.value == "active"  # type: ignore[union-attr]


async def test_rls_and_immutable_receipts_reject_ordinary_sql_writes(pools: tuple[asyncpg.Pool, asyncpg.Pool]) -> None:
    service = BillingService(PostgresBillingStore(pools[0]), Provider(), [PLAN], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)
    await service.bind("acme", BINDING); await service.webhook("acme", *event())
    async with pools[1].acquire() as conn, conn.transaction():
        await conn.execute("SELECT set_config('app.scope','tenant',true),set_config('app.organization_id','foreign',true)")
        assert await conn.fetchval("SELECT count(*) FROM billing_accounts") == 0
        assert await conn.fetchval("SELECT count(*) FROM billing_event_receipts") == 0
    async with pools[1].acquire() as conn, conn.transaction():
        await conn.execute("SELECT set_config('app.scope','tenant',true),set_config('app.organization_id','acme',true)")
        assert await conn.execute("UPDATE billing_event_receipts SET content_sha256=repeat('0',64)") == "UPDATE 0"
        assert await conn.execute("DELETE FROM billing_event_receipts") == "DELETE 0"
        assert await conn.fetchval("SELECT count(*) FROM billing_event_receipts") == 1
