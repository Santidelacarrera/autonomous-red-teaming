"""PostgreSQL mesh store: durable incidents and an append-only audit chain behind row-level security.

Every operation narrows its own transaction to the ``tenant`` scope of one organization (as the
inventory and ledger stores do). Mutations of one organization are serialized across replicas with a
transaction-scoped advisory lock on one connection for the whole read-modify-write cycle (reads and
the commit reuse it); if the process dies the connection closes and the lock is released. Reads that a mutation needs are bounded:
open incidents, recently touched incidents and only the audit envelopes after a verified head.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager, suppress
from contextvars import ContextVar
from datetime import datetime
from typing import ClassVar
from uuid import UUID

import asyncpg

from art_sim.adapters.postgres_store import COORDINATOR_SERVER_SETTINGS, DB_ERRORS
from art_sim.mesh.orchestrator import Incident
from art_sim.mesh.store import MAX_OPEN_INCIDENTS_PER_ORGANIZATION, MeshStoreError
from art_sim.platform.sqlite import OperationalStoreError
from art_sim.security.audit_chain import GENESIS_HASH

_SCOPE = "SELECT set_config('app.scope','tenant',true), set_config('app.organization_id',$1,true)"
_LOCK = "hashtextextended($1, 0)"
# A replica stuck holding the lock must not hold every other writer (and its pooled connection) forever.
_LOCK_TIMEOUT_MS = 30_000
# Open incidents plus the recent window; anything beyond this is a runaway, not a workload.
_LOAD_LIMIT = 2 * MAX_OPEN_INCIDENTS_PER_ORGANIZATION + 1


class PostgresMeshStore:
    """Satisfies :class:`art_sim.mesh.store.MeshStore`."""

    durable: ClassVar[bool] = True

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool
        self._held: ContextVar[tuple[str, asyncpg.Connection] | None] = ContextVar("mesh_lock_connection", default=None)

    @asynccontextmanager
    async def lock(self, organization_id: str) -> AsyncIterator[None]:
        """Hold one connection and one transaction for the whole read-modify-write cycle.

        The transaction-scoped advisory lock is released by COMMIT/ROLLBACK (or by the connection
        dying), so it is safe behind transaction-mode poolers; ``_read`` and ``commit`` reuse this
        connection instead of taking more from the pool, which would deadlock a small pool.
        """
        key = f"mesh:{organization_id}"
        try:
            conn = await self._pool.acquire()
        except DB_ERRORS as exc:
            raise MeshStoreError("mesh lock unavailable") from exc
        tx = conn.transaction()
        try:
            try:
                await tx.start()
                await conn.execute(_SCOPE, organization_id)
                await conn.execute("SELECT set_config('lock_timeout', $1, true)", f"{_LOCK_TIMEOUT_MS}ms")
                await conn.execute(f"SELECT pg_advisory_xact_lock({_LOCK})", key)
            except DB_ERRORS as exc:
                raise MeshStoreError("mesh lock unavailable") from exc
            token = self._held.set((organization_id, conn))
            try:
                yield
            except Exception:
                # An ordinary failure inside the cycle (connector outage) still keeps what the body recorded
                # about it (interrupted incidents, audit envelopes); a failed write already rolled back its savepoint.
                with suppress(Exception):
                    await tx.commit()
                raise
            except BaseException:  # cancellation: keep nothing
                with suppress(Exception):
                    await tx.rollback()
                raise
            finally:
                self._held.reset(token)
            try:
                await tx.commit()
            except DB_ERRORS as exc:
                raise MeshStoreError("mesh state could not be committed") from exc
        finally:
            # A connection stuck mid-transaction (failed start/rollback/commit) must not return to the pool.
            if conn.is_in_transaction():
                with suppress(Exception):
                    await tx.rollback()
            if conn.is_in_transaction():
                conn.terminate()
            await self._pool.release(conn)

    @asynccontextmanager
    async def _connection(self, organization_id: str, *, write: bool = False) -> AsyncIterator[asyncpg.Connection]:
        """The lock-holding connection when this task holds the organization's lock, else a pooled one."""
        held = self._held.get()
        if held is not None and held[0] == organization_id:
            yield held[1]
            return
        async with self._pool.acquire() as conn, conn.transaction(readonly=not write):
            await conn.execute(_SCOPE, organization_id)
            yield conn

    async def _read(self, organization_id: str, query: str, *args: object) -> list[asyncpg.Record]:
        try:
            async with self._connection(organization_id) as conn:
                rows: list[asyncpg.Record] = list(await conn.fetch(query, organization_id, *args))
                return rows
        except DB_ERRORS as exc:
            raise MeshStoreError("mesh state could not be read") from exc

    async def load_open(self, organization_id: str, since: datetime) -> list[Incident]:
        rows = await self._read(
            organization_id,
            "SELECT body::text AS body FROM mesh_incidents "
            "WHERE organization_id = $1 AND (state <> 'CLOSED' OR updated_at >= $2) LIMIT $3",
            since, _LOAD_LIMIT,
        )
        if len(rows) >= _LOAD_LIMIT:
            raise MeshStoreError("incident bound exceeded")
        return [Incident.model_validate_json(r["body"]) for r in rows]

    async def list_incidents(self, organization_id: str, limit: int, offset: int) -> tuple[list[Incident], int]:
        rows = await self._read(
            organization_id,
            "SELECT body::text AS body, count(*) OVER () AS total FROM mesh_incidents WHERE organization_id = $1 "
            "ORDER BY updated_at DESC, incident_id LIMIT $2 OFFSET $3",
            limit, offset,
        )
        total = int(rows[0]["total"]) if rows else int(
            (await self._read(organization_id, "SELECT count(*) AS n FROM mesh_incidents WHERE organization_id = $1"))[0]["n"]
        )
        return [Incident.model_validate_json(r["body"]) for r in rows], total

    async def get_incident(self, organization_id: str, incident_id: UUID) -> Incident | None:
        rows = await self._read(
            organization_id,
            "SELECT body::text AS body FROM mesh_incidents WHERE organization_id = $1 AND incident_id = $2",
            incident_id,
        )
        return Incident.model_validate_json(rows[0]["body"]) if rows else None

    async def audit_tail(self, organization_id: str, after_seq: int | None) -> list[dict[str, object]]:
        rows = await self._read(
            organization_id,
            "SELECT body::text AS body FROM mesh_audit WHERE organization_id = $1 AND seq > $2 ORDER BY seq",
            -1 if after_seq is None else after_seq,
        )
        return [json.loads(r["body"]) for r in rows]

    async def audit_recent(self, organization_id: str, limit: int) -> tuple[list[dict[str, object]], int]:
        # ``commit`` only ever appends the next seq, so the chain is gapless from 0 and total = last seq + 1.
        rows = await self._read(
            organization_id,
            "SELECT body::text AS body, seq FROM mesh_audit WHERE organization_id = $1 ORDER BY seq DESC LIMIT $2",
            limit,
        )
        return [json.loads(r["body"]) for r in reversed(rows)], (int(rows[0]["seq"]) + 1 if rows else 0)

    async def commit(
        self, organization_id: str, incidents: Sequence[Incident], envelopes: Sequence[dict[str, object]]
    ) -> None:
        if any(i.organization_id != organization_id for i in incidents):
            raise MeshStoreError("incident belongs to another organization")
        try:
            async with self._connection(organization_id, write=True) as conn, conn.transaction():
                if envelopes:  # the new envelopes must continue exactly what is stored (no fork, no gap)
                    last = await conn.fetchrow(
                        "SELECT seq, hash FROM mesh_audit WHERE organization_id = $1 ORDER BY seq DESC LIMIT 1", organization_id
                    )
                    expected_seq, expected_prev = (0, GENESIS_HASH) if last is None else (last["seq"] + 1, last["hash"])
                    if envelopes[0]["seq"] != expected_seq or envelopes[0]["prev"] != expected_prev:
                        raise MeshStoreError("audit envelopes do not continue the stored chain")
                for inc in incidents:
                    await conn.execute(
                        "INSERT INTO mesh_incidents (organization_id, incident_id, state, body) VALUES ($1, $2, $3, $4::jsonb) "
                        "ON CONFLICT (organization_id, incident_id) DO UPDATE "
                        "SET state = EXCLUDED.state, body = EXCLUDED.body, updated_at = now()",
                        organization_id, inc.incident_id, inc.state.value, inc.model_dump_json(),
                    )
                for env in envelopes:  # PK (organization_id, seq) is the last line of defence against a fork
                    await conn.execute(
                        "INSERT INTO mesh_audit (organization_id, seq, hash, body) VALUES ($1, $2, $3, $4::jsonb)",
                        organization_id, env["seq"], env["hash"], json.dumps(env),
                    )
        except DB_ERRORS as exc:
            raise MeshStoreError("mesh state could not be committed") from exc

    async def health_check(self) -> None:
        """Fail closed unless the pool carries the coordinator scope and the schema exists."""
        async with self._pool.acquire() as conn:
            scope = await conn.fetchval("SELECT current_setting('app.scope', true)")
            present = await conn.fetchval("SELECT to_regclass('mesh_incidents') IS NOT NULL AND to_regclass('mesh_audit') IS NOT NULL")
        if scope != COORDINATOR_SERVER_SETTINGS["app.scope"]:
            raise OperationalStoreError("Connection pool does not carry the coordinator scope")
        if not present:
            raise OperationalStoreError("Mesh schema is missing (apply migration 0006)")
