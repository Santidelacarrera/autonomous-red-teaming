"""PostgreSQL mesh store: durable incidents and an append-only audit chain behind row-level security.

Every operation narrows its own transaction to the ``tenant`` scope of one organization (as the
inventory and ledger stores do). Mutations of one organization are serialized across replicas with a
session advisory lock held on a dedicated connection for the whole read-modify-write cycle; if the
process dies the connection closes and the lock is released.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import ClassVar

import asyncpg

from art_sim.adapters.postgres_store import COORDINATOR_SERVER_SETTINGS
from art_sim.mesh.orchestrator import Incident
from art_sim.mesh.store import MAX_INCIDENTS_PER_ORGANIZATION, MeshStoreError
from art_sim.platform.sqlite import OperationalStoreError

_SCOPE = "SELECT set_config('app.scope','tenant',true), set_config('app.organization_id',$1,true)"
_LOCK = "hashtextextended($1, 0)"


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
        except asyncpg.PostgresError as exc:
            raise MeshStoreError("mesh lock unavailable") from exc
        try:
            await conn.execute(f"SELECT pg_advisory_lock({_LOCK})", key)
            try:
                yield
            finally:
                try:
                    await conn.execute(f"SELECT pg_advisory_unlock({_LOCK})", key)
                except Exception:  # noqa: BLE001 - a connection that cannot unlock must not return to the pool
                    conn.terminate()
        finally:
            await self._pool.release(conn)

    async def load(self, organization_id: str) -> tuple[list[Incident], list[dict[str, object]]]:
        try:
            async with self._pool.acquire() as conn, conn.transaction(readonly=True):
                await conn.execute(_SCOPE, organization_id)
                inc_rows = await conn.fetch(
                    "SELECT body::text AS body FROM mesh_incidents WHERE organization_id = $1 LIMIT $2",
                    organization_id, MAX_INCIDENTS_PER_ORGANIZATION + 1,
                )
                audit_rows = await conn.fetch(
                    "SELECT body::text AS body FROM mesh_audit WHERE organization_id = $1 ORDER BY seq",
                    organization_id,
                )
        except asyncpg.PostgresError as exc:
            raise MeshStoreError("mesh state could not be loaded") from exc
        if len(inc_rows) > MAX_INCIDENTS_PER_ORGANIZATION:
            raise MeshStoreError("incident bound exceeded")
        return [Incident.model_validate_json(r["body"]) for r in inc_rows], [json.loads(r["body"]) for r in audit_rows]

    async def commit(
        self, organization_id: str, incidents: Sequence[Incident], envelopes: Sequence[dict[str, object]]
    ) -> None:
        if any(i.organization_id != organization_id for i in incidents):
            raise MeshStoreError("incident belongs to another organization")
        try:
            async with self._pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, organization_id)
                for inc in incidents:
                    await conn.execute(
                        "INSERT INTO mesh_incidents (organization_id, incident_id, state, body) VALUES ($1, $2, $3, $4::jsonb) "
                        "ON CONFLICT (organization_id, incident_id) DO UPDATE "
                        "SET state = EXCLUDED.state, body = EXCLUDED.body, updated_at = now()",
                        organization_id, inc.incident_id, inc.state.value, inc.model_dump_json(),
                    )
                for env in envelopes:  # PK (organization_id, seq) rejects a fork or a gap's duplicate
                    await conn.execute(
                        "INSERT INTO mesh_audit (organization_id, seq, hash, body) VALUES ($1, $2, $3, $4::jsonb)",
                        organization_id, env["seq"], env["hash"], json.dumps(env),
                    )
        except asyncpg.PostgresError as exc:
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
