"""Tenant-RLS billing state and immutable event receipts, serialized across replicas."""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime

import asyncpg

from art_sim.adapters.postgres_store import DB_ERRORS
from art_sim.billing.reconciliation import (
    BillingConflict,
    BillingState,
    BillingTransaction,
    BillingUnavailable,
)

_SCOPE = "SELECT set_config('app.scope','tenant',true), set_config('app.organization_id',$1,true)"


def _state(raw: object) -> BillingState | None:
    if raw is None:
        return None
    return BillingState.model_validate_json(raw) if isinstance(raw, str) else BillingState.model_validate(raw)


class _Transaction:
    def __init__(self, connection: asyncpg.Connection, organization: str) -> None:
        self.connection, self.org = connection, organization

    async def state(self) -> BillingState | None:
        return _state(await self.connection.fetchval("SELECT body FROM billing_accounts WHERE organization_id=$1", self.org))

    async def save(self, state: BillingState) -> None:
        await self.connection.execute(
            "INSERT INTO billing_accounts (organization_id,livemode,customer_id,subscription_id,body) VALUES($1,$2,$3,$4,$5::jsonb) "
            "ON CONFLICT(organization_id) DO UPDATE SET livemode=EXCLUDED.livemode,customer_id=EXCLUDED.customer_id,"
            "subscription_id=EXCLUDED.subscription_id,body=EXCLUDED.body",
            self.org, state.livemode, state.binding.customer_id, state.binding.subscription_id, state.model_dump_json(),
        )

    async def event_hash(self, event_id: str) -> str | None:
        value = await self.connection.fetchval("SELECT content_sha256 FROM billing_event_receipts WHERE organization_id=$1 AND event_id=$2", self.org, event_id)
        return str(value) if value is not None else None

    async def record_event(self, event_id: str, content_hash: str, event_type: str, at: datetime) -> None:
        count = await self.connection.fetchval("SELECT count(*) FROM billing_event_receipts WHERE organization_id=$1", self.org)
        if int(count) >= 50_000:
            raise BillingUnavailable("Billing event capacity reached")
        await self.connection.execute(
            "INSERT INTO billing_event_receipts (organization_id,event_id,content_sha256,event_type,received_at) VALUES($1,$2,$3,$4,$5)",
            self.org, event_id, content_hash, event_type, at,
        )


class PostgresBillingStore:
    durable = True

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    @asynccontextmanager
    async def locked(self, organization: str) -> AsyncIterator[BillingTransaction]:
        try:
            async with self._pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, organization)
                await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "billing-state:" + organization)
                yield _Transaction(conn, organization)
        except asyncpg.UniqueViolationError as error:
            raise BillingConflict("Billing binding or event conflicts with retained state") from error
        except DB_ERRORS as error:
            raise BillingUnavailable("Billing storage is unavailable") from error

    async def read(self, organization: str) -> BillingState | None:
        try:
            async with self._pool.acquire() as conn, conn.transaction(readonly=True):
                await conn.execute(_SCOPE, organization)
                return _state(await conn.fetchval("SELECT body FROM billing_accounts WHERE organization_id=$1", organization))
        except (ValueError, OSError, asyncpg.PostgresError) as error:
            raise BillingUnavailable("Billing storage is unavailable") from error

    async def health_check(self) -> None:
        try:
            async with self._pool.acquire() as conn:
                ready = await conn.fetchval("SELECT to_regclass('billing_accounts') IS NOT NULL AND to_regclass('billing_event_receipts') IS NOT NULL")
            if not ready:
                raise BillingUnavailable("Billing schema is unavailable")
        except DB_ERRORS as error:
            raise BillingUnavailable("Billing storage is unavailable") from error
