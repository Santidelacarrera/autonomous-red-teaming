"""PostgreSQL usage ledger: durable, idempotent and cap-safe across replicas.

``record_within`` is the heart of quota enforcement. It runs one transaction that (1) narrows the
connection to the ``tenant`` scope of one organization, (2) takes a transaction-scoped *advisory
lock* keyed by ``(organization, metric)`` so that every replica's concurrent consumers of the same
quota are serialized, (3) answers a replayed event id as a duplicate, (4) sums the period's usage and
refuses when the cap would be exceeded, and (5) inserts. Without the lock, two replicas could both
read "9 of 10 used" and both record, overshooting the cap; the concurrency test proves it cannot.

Build the pool with :func:`art_sim.adapters.postgres_store.create_coordinator_pool`.
"""

from __future__ import annotations

from datetime import datetime
from typing import ClassVar

import asyncpg

from art_sim.adapters.postgres_store import COORDINATOR_SERVER_SETTINGS, DB_ERRORS
from art_sim.billing.models import Metric, RecordOutcome, UsageEvent
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.platform.sqlite import OperationalStoreError

_SCOPE = "SELECT set_config('app.scope','tenant',true), set_config('app.organization_id',$1,true)"


class PostgresUsageLedger:
    """Satisfies :class:`art_sim.billing.service.UsageLedger` on PostgreSQL."""

    durable: ClassVar[bool] = True

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def record(self, event: UsageEvent) -> bool:
        try:
            async with self._pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, event.organization_id)
                inserted = await conn.fetchval(
                    "INSERT INTO usage_events (organization_id, event_id, metric, quantity, occurred_at) "
                    "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (organization_id, event_id) DO NOTHING RETURNING 1",
                    event.organization_id, event.event_id, event.metric.value, event.quantity, event.occurred_at,
                )
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Usage ledger is unavailable") from exc
        return inserted is not None

    async def contains(self, organization_id: str, event_id: str) -> bool:
        try:
            async with self._pool.acquire() as conn, conn.transaction(readonly=True):
                await conn.execute(_SCOPE, organization_id)
                return bool(
                    await conn.fetchval(
                        "SELECT EXISTS (SELECT 1 FROM usage_events WHERE organization_id = $1 AND event_id = $2)",
                        organization_id, event_id,
                    )
                )
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Usage ledger is unavailable") from exc

    async def total(self, organization_id: str, metric: Metric, start: datetime, end: datetime) -> int:
        try:
            async with self._pool.acquire() as conn, conn.transaction(readonly=True):
                await conn.execute(_SCOPE, organization_id)
                return int(await self._sum(conn, organization_id, metric, start, end))
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Usage ledger is unavailable") from exc

    async def record_within(
        self, event: UsageEvent, *, limit: int | None, start: datetime, end: datetime
    ) -> RecordOutcome:
        try:
            async with self._pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, event.organization_id)
                # Serializes every replica's consumers of this organization's quota for this metric.
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                    f"usage:{event.organization_id}:{event.metric.value}",
                )
                duplicate = await conn.fetchval(
                    "SELECT EXISTS (SELECT 1 FROM usage_events WHERE organization_id = $1 AND event_id = $2)",
                    event.organization_id, event.event_id,
                )
                if duplicate:
                    return RecordOutcome.DUPLICATE
                if limit is not None:
                    used = await self._sum(conn, event.organization_id, event.metric, start, end)
                    if used + event.quantity > limit:
                        return RecordOutcome.OVER_LIMIT
                await conn.execute(
                    "INSERT INTO usage_events (organization_id, event_id, metric, quantity, occurred_at) "
                    "VALUES ($1, $2, $3, $4, $5)",
                    event.organization_id, event.event_id, event.metric.value, event.quantity, event.occurred_at,
                )
                return RecordOutcome.RECORDED
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Usage ledger is unavailable") from exc

    async def health_check(self) -> None:
        """Fail closed unless the pool carries the coordinator scope and the table exists."""
        async with self._pool.acquire() as conn:
            scope = await conn.fetchval("SELECT current_setting('app.scope', true)")
            present = await conn.fetchval("SELECT to_regclass('usage_events') IS NOT NULL")
        if scope != COORDINATOR_SERVER_SETTINGS["app.scope"]:
            raise OperationalStoreError("Connection pool does not carry the coordinator scope")
        if not present:
            raise OperationalStoreError("Usage ledger schema is missing (apply migration 0005)")

    @staticmethod
    async def _sum(conn: asyncpg.Connection, organization_id: str, metric: Metric, start: datetime, end: datetime) -> int:
        value = await conn.fetchval(
            "SELECT COALESCE(SUM(quantity), 0) FROM usage_events "
            "WHERE organization_id = $1 AND metric = $2 AND occurred_at >= $3 AND occurred_at < $4",
            organization_id, metric.value, start, end,
        )
        return int(value)
