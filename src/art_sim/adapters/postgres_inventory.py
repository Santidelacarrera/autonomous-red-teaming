"""PostgreSQL tenant inventory store (``asyncpg``), enforced by row-level security.

Every operation runs in a transaction that first *narrows* the connection's scope from the
coordinator to ``tenant`` for exactly one organization (migration 0004's policies then apply to
reads **and** writes), so a bug that passed the wrong organization to a query still could not
touch another tenant's rows. Referential integrity (a relationship or finding must point at an
asset the same organization holds) is enforced by composite foreign keys, not by application code.

``asyncpg`` is an opt-in extra. Build the pool with
:func:`art_sim.adapters.postgres_store.create_coordinator_pool`.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any, ClassVar
from uuid import UUID

import asyncpg
from pydantic import ValidationError

from art_sim.adapters.postgres_store import COORDINATOR_SERVER_SETTINGS, DB_ERRORS
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.domain.models import Asset, AssetRelationship
from art_sim.inventory.models import (
    ImportReceipt,
    InventoryBundle,
    InventoryFinding,
    InventoryIntegrityError,
    InventoryLimitError,
    InventorySnapshot,
    PlanAssetLimitError,
)
from art_sim.inventory.store import (
    MAX_ASSETS_PER_ORGANIZATION,
    MAX_FINDINGS_PER_ORGANIZATION,
    MAX_RELATIONSHIPS_PER_ORGANIZATION,
    validate_finding_lookup,
    validate_finding_page,
)
from art_sim.platform.sqlite import OperationalStoreError

_SCOPE = (
    "SELECT set_config('app.scope','tenant',true), set_config('app.organization_id',$1,true)"
)

# One statement gives page and total the same MVCC snapshot even when borrowing a
# caller's read-committed transaction. NOT MATERIALIZED avoids retaining all payloads
# just to return one small page; the count never deserializes finding bodies in Python.
_FINDINGS_PAGE = """WITH matches AS NOT MATERIALIZED (
    SELECT finding_id,asset_id,payload FROM inventory_findings
    WHERE organization_id=$1 AND ($2::uuid IS NULL OR asset_id=$2)
    AND ($3::text='' OR strpos(lower(
      COALESCE(payload::jsonb->'vulnerability'->>'title','') || ' ' ||
      COALESCE(payload::jsonb->'vulnerability'->>'cve_id','') || ' ' || finding_id::text
    ),$3)>0)
  )
  SELECT page.finding_id,page.asset_id,page.payload,counted.total
  FROM (SELECT count(*) AS total FROM matches) AS counted
  LEFT JOIN LATERAL (SELECT finding_id,asset_id,payload FROM matches
                    ORDER BY finding_id LIMIT $4 OFFSET $5) AS page ON true"""


def _parse_findings(rows: list[Any]) -> list[InventoryFinding]:
    parsed: list[InventoryFinding] = []
    for row in rows:
        if row["finding_id"] is None:
            continue
        finding = InventoryFinding.model_validate_json(str(row["payload"]))
        if finding.finding_id != row["finding_id"] or finding.vulnerability.affected_asset_id != row["asset_id"]:
            raise ValueError("Inventory finding bindings are inconsistent")
        parsed.append(finding)
    return parsed


def _parse_snapshot(assets: list[Any], rels: list[Any], findings: list[Any]) -> InventorySnapshot:
    return InventorySnapshot(
        assets=tuple(Asset.model_validate_json(str(r["payload"])) for r in assets),
        relationships=tuple(AssetRelationship.model_validate_json(str(r["payload"])) for r in rels),
        findings=tuple(InventoryFinding.model_validate_json(str(r["payload"])) for r in findings),
    )


class PostgresInventoryStore:
    """Durable, multi-replica inventory. Satisfies :class:`art_sim.inventory.InventoryStore`."""

    durable: ClassVar[bool] = True

    def __init__(self, pool: asyncpg.Pool, *, borrowed_connection: Callable[[str], Any | None] | None = None) -> None:
        self._pool = pool
        self._borrowed_connection = borrowed_connection

    @asynccontextmanager
    async def _connection(self, organization_id: str, *, readonly: bool = False, repeatable: bool = False) -> AsyncIterator[Any]:
        """Reuse only an explicitly supplied, task/tenant-bound transaction.

        Detection ingestion/deletion already holds a pool connection. Taking a second
        one can deadlock a small pool. The provider validates ownership; a savepoint
        preserves atomicity without changing the parent's tenant or isolation mode.
        """
        borrowed = self._borrowed_connection(organization_id) if self._borrowed_connection else None
        if borrowed is not None:
            async with borrowed.transaction():
                yield borrowed
            return
        async with self._pool.acquire() as conn, conn.transaction(
            isolation="repeatable_read" if repeatable else "read_committed", readonly=readonly,
        ):
            await conn.execute(_SCOPE, organization_id)
            yield conn

    async def merge(
        self, organization_id: str, bundle: InventoryBundle, max_assets: int | None = None
    ) -> ImportReceipt:
        try:
            async with self._connection(organization_id) as conn:
                # Serialises concurrent imports of one organization so the cap checks below are exact.
                await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('inventory:' || $1::text, 0))", organization_id)
                added_assets = await self._upsert_assets(conn, organization_id, bundle.assets)
                added_rels = await self._upsert_relationships(conn, organization_id, bundle.relationships)
                added_findings = await self._upsert_findings(conn, organization_id, bundle.findings)
                assets = int(await conn.fetchval("SELECT count(*) FROM inventory_assets WHERE organization_id = $1", organization_id))
                rels = int(await conn.fetchval("SELECT count(*) FROM inventory_relationships WHERE organization_id = $1", organization_id))
                findings = int(await conn.fetchval("SELECT count(*) FROM inventory_findings WHERE organization_id = $1", organization_id))
                if max_assets is not None and assets > max_assets:
                    raise PlanAssetLimitError(assets)
                if (
                    assets > MAX_ASSETS_PER_ORGANIZATION
                    or rels > MAX_RELATIONSHIPS_PER_ORGANIZATION
                    or findings > MAX_FINDINGS_PER_ORGANIZATION
                ):
                    raise InventoryLimitError("the organization inventory size bound would be exceeded")
        except asyncpg.ForeignKeyViolationError as exc:
            raise InventoryIntegrityError("a relationship or finding references an unknown asset") from exc
        except DB_ERRORS as exc:  # the inventory endpoints map OperationalStoreError to 503
            raise OperationalStoreError("Inventory could not be written") from exc
        return ImportReceipt(
            assets_total=assets,
            relationships_total=rels,
            findings_total=findings,
            assets_added=added_assets,
            relationships_added=added_rels,
            findings_added=added_findings,
        )

    async def snapshot(self, organization_id: str) -> InventorySnapshot:
        try:
            async with self._connection(organization_id, readonly=True, repeatable=True) as conn:
                # Explicit organization filter (RLS stays the backstop): lets the (organization_id, ...) primary key serve the scan.
                assets = await conn.fetch(
                    "SELECT payload FROM inventory_assets WHERE organization_id = $1 ORDER BY asset_id", organization_id
                )
                rels = await conn.fetch(
                    "SELECT payload FROM inventory_relationships WHERE organization_id = $1 "
                    "ORDER BY source_asset_id, target_asset_id, relationship_type",
                    organization_id,
                )
                findings = await conn.fetch(
                    "SELECT payload FROM inventory_findings WHERE organization_id = $1 ORDER BY finding_id", organization_id
                )
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Inventory store is unavailable") from exc
        # Validating up to 20k assets / 200k findings is CPU-bound: keep it off the event loop.
        return await asyncio.to_thread(_parse_snapshot, assets, rels, findings)

    async def asset_count(self, organization_id: str) -> int:
        try:
            async with self._connection(organization_id, readonly=True) as conn:
                return int(await conn.fetchval("SELECT count(*) FROM inventory_assets WHERE organization_id = $1", organization_id))
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Inventory store is unavailable") from exc

    async def counts(self, organization_id: str) -> tuple[int, int, int]:
        try:
            async with self._connection(organization_id, readonly=True, repeatable=True) as conn:
                row = await conn.fetchrow(
                    "SELECT (SELECT count(*) FROM inventory_assets WHERE organization_id = $1) AS a, "
                    "(SELECT count(*) FROM inventory_relationships WHERE organization_id = $1) AS r, "
                    "(SELECT count(*) FROM inventory_findings WHERE organization_id = $1) AS f",
                    organization_id,
                )
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Inventory store is unavailable") from exc
        return int(row["a"]), int(row["r"]), int(row["f"])

    async def count_existing_assets(self, organization_id: str, asset_ids: tuple[UUID, ...]) -> int:
        if not asset_ids:
            return 0
        try:
            async with self._connection(organization_id, readonly=True) as conn:
                return int(
                    await conn.fetchval(
                        "SELECT count(*) FROM inventory_assets WHERE organization_id = $1 AND asset_id = ANY($2::uuid[])",
                        organization_id,
                        list(set(asset_ids)),
                    )
                )
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Inventory store is unavailable") from exc

    async def get_findings(self, organization_id: str, finding_ids: tuple[UUID, ...]) -> dict[UUID, InventoryFinding]:
        validate_finding_lookup(finding_ids)
        if not finding_ids:
            return {}
        try:
            async with self._connection(organization_id, readonly=True) as conn:
                rows = await conn.fetch(
                    "SELECT finding_id,asset_id,payload FROM inventory_findings "
                    "WHERE organization_id=$1 AND finding_id=ANY($2::uuid[]) ORDER BY finding_id",
                    organization_id, list(set(finding_ids)),
                )
            parsed = await asyncio.to_thread(_parse_findings, rows)
            return {row.finding_id: row for row in parsed}
        except (ValueError, ValidationError) as exc:
            raise DependencyUnavailableError("Inventory finding evidence is invalid") from exc
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Inventory store is unavailable") from exc

    async def findings_page(
        self, organization_id: str, *, asset_id: UUID | None = None,
        query: str = "", limit: int = 50, offset: int = 0,
    ) -> tuple[list[InventoryFinding], int]:
        normalized = validate_finding_page(asset_id, query, limit, offset)
        try:
            async with self._connection(organization_id, readonly=True, repeatable=True) as conn:
                rows = await conn.fetch(_FINDINGS_PAGE, organization_id, asset_id, normalized, limit, offset)
            parsed = await asyncio.to_thread(_parse_findings, rows)
            return parsed, int(rows[0]["total"])
        except (ValueError, ValidationError) as exc:
            raise DependencyUnavailableError("Inventory finding evidence is invalid") from exc
        except DB_ERRORS as exc:
            raise DependencyUnavailableError("Inventory store is unavailable") from exc

    async def delete_asset(self, organization_id: str, asset_id: UUID) -> bool:
        try:
            async with self._connection(organization_id) as conn:
                deleted = await conn.fetchval(
                    "WITH d AS (DELETE FROM inventory_assets WHERE organization_id = $1 AND asset_id = $2 RETURNING 1) "
                    "SELECT count(*) FROM d",
                    organization_id,
                    asset_id,
                )
        except asyncpg.ForeignKeyViolationError as exc:
            raise InventoryIntegrityError("Asset is referenced by retained security evidence") from exc
        except DB_ERRORS as exc:  # the delete endpoint maps OperationalStoreError to 503
            raise OperationalStoreError("Inventory could not be written") from exc
        return bool(deleted)

    async def health_check(self) -> None:
        """Fail closed unless the pool carries the coordinator scope and the tables exist."""
        async with self._pool.acquire() as conn:
            scope = await conn.fetchval("SELECT current_setting('app.scope', true)")
            present = await conn.fetchval("SELECT to_regclass('inventory_assets') IS NOT NULL")
        if scope != COORDINATOR_SERVER_SETTINGS["app.scope"]:
            raise OperationalStoreError("Connection pool does not carry the coordinator scope")
        if not present:
            raise OperationalStoreError("Inventory schema is missing (apply migration 0004)")

    # ------------------------------------------------------------------ statements

    @staticmethod
    async def _upsert_assets(conn: Any, org: str, assets: tuple[Asset, ...]) -> int:
        if not assets:
            return 0
        rows = await conn.fetch(
            "INSERT INTO inventory_assets (organization_id, asset_id, payload) "
            "SELECT $1, a, p FROM unnest($2::uuid[], $3::text[]) AS t(a, p) "
            "ON CONFLICT (organization_id, asset_id) DO UPDATE "
            "SET payload = EXCLUDED.payload, updated_at = now() RETURNING (xmax = 0) AS inserted",
            org,
            [a.asset_id for a in assets],
            [a.model_dump_json() for a in assets],
        )
        return sum(1 for row in rows if row["inserted"])

    @staticmethod
    async def _upsert_relationships(conn: Any, org: str, rels: tuple[AssetRelationship, ...]) -> int:
        if not rels:
            return 0
        rows = await conn.fetch(
            "INSERT INTO inventory_relationships "
            "(organization_id, source_asset_id, target_asset_id, relationship_type, payload) "
            "SELECT $1, s, g, k, p FROM unnest($2::uuid[], $3::uuid[], $4::text[], $5::text[]) AS t(s, g, k, p) "
            "ON CONFLICT (organization_id, source_asset_id, target_asset_id, relationship_type) "
            "DO UPDATE SET payload = EXCLUDED.payload RETURNING (xmax = 0) AS inserted",
            org,
            [r.source_asset_id for r in rels],
            [r.target_asset_id for r in rels],
            [r.relationship_type.value for r in rels],
            [r.model_dump_json() for r in rels],
        )
        return sum(1 for row in rows if row["inserted"])

    @staticmethod
    async def _upsert_findings(conn: Any, org: str, findings: tuple[InventoryFinding, ...]) -> int:
        if not findings:
            return 0
        rows = await conn.fetch(
            "INSERT INTO inventory_findings (organization_id, finding_id, asset_id, payload) "
            "SELECT $1, f, a, p FROM unnest($2::uuid[], $3::uuid[], $4::text[]) AS t(f, a, p) "
            "ON CONFLICT (organization_id, finding_id) DO UPDATE "
            "SET asset_id = EXCLUDED.asset_id, payload = EXCLUDED.payload RETURNING (xmax = 0) AS inserted",
            org,
            [f.finding_id for f in findings],
            [f.vulnerability.affected_asset_id for f in findings],
            [f.model_dump_json() for f in findings],
        )
        return sum(1 for row in rows if row["inserted"])
