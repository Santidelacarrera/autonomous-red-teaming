"""PostgreSQL mesh store: durable incidents and an append-only audit chain behind row-level security.

Every operation narrows its own transaction to the ``tenant`` scope of one organization (as the
inventory and ledger stores do). Mutations of one organization are serialized across replicas with a
session advisory lock held on a dedicated connection for the whole read-modify-write cycle; if the
process dies the connection closes and the lock is released. Reads that a mutation needs are bounded:
open incidents, recently touched incidents and only the audit envelopes after a verified head.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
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
# Open incidents plus the recent window; anything beyond this is a runaway, not a workload.
_LOAD_LIMIT = 2 * MAX_OPEN_INCIDENTS_PER_ORGANIZATION + 1


class PostgresMeshStore:
    """Satisfies :class:`art_sim.mesh.store.MeshStore`."""

    durable: ClassVar[bool] = True

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    @asynccontextmanager
    async def lock(self, organization_id: str) -> AsyncIterator[None]:
        key = f"mesh:{organization_id}"
        try:
            conn = await self._pool.acquire()
        except DB_ERRORS as exc:
            raise MeshStoreError("mesh lock unavailable") from exc
        try:
            try:
                await conn.execute(f"SELECT pg_advisory_lock({_LOCK})", key)
            except DB_ERRORS as exc:
                raise MeshStoreError("mesh lock unavailable") from exc
            try:
                yield
            finally:
                try:
                    await conn.execute(f"SELECT pg_advisory_unlock({_LOCK})", key)
                except Exception:  # noqa: BLE001 - a connection that cannot unlock must not return to the pool
                    conn.terminate()
        finally:
            await self._pool.release(conn)

    async def _read(self, organization_id: str, query: str, *args: object) -> list[asyncpg.Record]:
        try:
            async with self._pool.acquire() as conn, conn.transaction(readonly=True):
                await conn.execute(_SCOPE, organization_id)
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
            async with self._pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, organization_id)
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
