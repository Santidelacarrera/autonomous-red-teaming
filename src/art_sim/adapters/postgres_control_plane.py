"""Bounded tenant administration transactions with cross-replica serialization and RLS."""
from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any, TypeVar
from uuid import UUID

import asyncpg

from art_sim.control_plane import ControlPlaneStoreError, Rows

T = TypeVar("T")


def _body(value: Any) -> dict[str, Any]:
    row = json.loads(value) if isinstance(value, str) else value
    if not isinstance(row, dict):
        raise TypeError("Invalid administration record")
    return dict(row)


class PostgresControlPlaneStore:
    durable = True

    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool

    async def load(self, org: str, kind: str, entity_id: str) -> dict[str, Any] | None:
        try:
            async with self.pool.acquire(timeout=5) as connection, connection.transaction():
                await connection.execute("SELECT set_config('app.organization_id',$1,true),set_config('app.scope','tenant',true)", org)
                row = await connection.fetchrow("SELECT body FROM control_plane_records WHERE organization_id=$1 AND kind=$2 AND entity_id=$3::uuid", org, kind, UUID(entity_id))
                return _body(row["body"]) if row is not None else None
        except (asyncpg.PostgresError, OSError, ValueError, TypeError, TimeoutError) as exc:
            raise ControlPlaneStoreError("Administration storage is unavailable") from exc

    async def listing(self, org: str, kind: str) -> list[dict[str, Any]]:
        try:
            async with self.pool.acquire(timeout=5) as connection, connection.transaction():
                await connection.execute("SELECT set_config('app.organization_id',$1,true),set_config('app.scope','tenant',true)", org)
                rows = await connection.fetch("SELECT body FROM control_plane_records WHERE organization_id=$1 AND kind=$2 ORDER BY entity_id LIMIT 4001", org, kind)
                if len(rows) > 4000:
                    raise ValueError("Administration row budget exceeded")
                return [_body(row["body"]) for row in rows]
        except (asyncpg.PostgresError, OSError, ValueError, TypeError, TimeoutError) as exc:
            raise ControlPlaneStoreError("Administration storage is unavailable") from exc

    async def mutate(self, org: str, operation: Callable[[Rows], T]) -> T:
        try:
            async with self.pool.acquire(timeout=5) as connection, connection.transaction():
                await connection.execute("SELECT set_config('app.organization_id',$1,true),set_config('app.scope','tenant',true)", org)
                await connection.execute("SELECT pg_advisory_xact_lock(hashtextextended('control-plane:' || $1,0))", org)
                saved = await connection.fetch("SELECT kind,entity_id,version,body FROM control_plane_records WHERE organization_id=$1 LIMIT 4001", org)
                if len(saved) > 4000:
                    raise ValueError("Administration row budget exceeded")
                old = {(row["kind"], str(row["entity_id"])): _body(row["body"]) for row in saved}
                rows = copy.deepcopy(old)
                result = operation(rows)
                if len(rows) > 4000 or set(old) - set(rows):
                    raise ValueError("Administration mutation budget exceeded")
                for (kind, key), body in rows.items():
                    if old.get((kind, key)) == body:
                        continue
                    encoded = json.dumps(body, allow_nan=False, separators=(",", ":"))
                    if len(encoded.encode()) > 8192:
                        raise ValueError("Administration byte budget exceeded")
                    previous = old.get((kind, key))
                    if body["version"] != (previous["version"] + 1 if previous else 1):
                        raise ValueError("Invalid administration version")
                    await connection.execute("""INSERT INTO control_plane_records(organization_id,kind,entity_id,version,body)
                        VALUES($1,$2,$3::uuid,$4,$5::jsonb) ON CONFLICT(organization_id,kind,entity_id)
                        DO UPDATE SET version=EXCLUDED.version,body=EXCLUDED.body""", org, kind, UUID(key), body["version"], encoded)
                return result
        except (asyncpg.PostgresError, OSError, ValueError, TypeError, TimeoutError) as exc:
            raise ControlPlaneStoreError("Administration storage is unavailable") from exc

    async def health_check(self) -> None:
        try:
            async with self.pool.acquire(timeout=5) as connection:
                await connection.execute("SELECT 1 FROM control_plane_records LIMIT 0")
        except (asyncpg.PostgresError, OSError, TimeoutError) as exc:
            raise ControlPlaneStoreError("Administration storage is unavailable") from exc
