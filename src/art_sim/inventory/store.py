"""Tenant-scoped inventory persistence contract and the in-memory development implementation."""

from __future__ import annotations

import asyncio
from typing import Protocol
from uuid import UUID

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

MAX_ASSETS_PER_ORGANIZATION = 20_000
MAX_RELATIONSHIPS_PER_ORGANIZATION = 100_000
MAX_FINDINGS_PER_ORGANIZATION = 200_000
MAX_FINDING_PAGE = 100
MAX_FINDING_LOOKUP = 100
MAX_FINDING_QUERY = 128

_RelationshipKey = tuple[UUID, UUID, str]


class InventoryStore(Protocol):
    """Every call is scoped to one organization; there is no cross-tenant read."""

    @property
    def durable(self) -> bool:
        """``True`` when the data survives a restart and is shared by every replica."""

    async def merge(
        self, organization_id: str, bundle: InventoryBundle, max_assets: int | None = None
    ) -> ImportReceipt:
        """Atomically upsert a bundle. Raises :class:`InventoryIntegrityError`; nothing is kept then.

        ``max_assets`` is the plan's asset cap, enforced on the count inside the write itself
        (raising :class:`PlanAssetLimitError`) so concurrent imports cannot overshoot it.
        """

    async def snapshot(self, organization_id: str) -> InventorySnapshot:
        """Return the organization's whole inventory."""

    async def asset_count(self, organization_id: str) -> int:
        """How many assets the organization holds."""

    async def counts(self, organization_id: str) -> tuple[int, int, int]:
        """``(assets, relationships, findings)`` held, without loading any of them."""

    async def count_existing_assets(self, organization_id: str, asset_ids: tuple[UUID, ...]) -> int:
        """How many of the (distinct) ``asset_ids`` the organization already holds."""

    async def get_findings(self, organization_id: str, finding_ids: tuple[UUID, ...]) -> dict[UUID, InventoryFinding]:
        """Resolve at most one telemetry batch's finding IDs without reading the whole inventory."""

    async def findings_page(
        self, organization_id: str, *, asset_id: UUID | None = None,
        query: str = "", limit: int = 50, offset: int = 0,
    ) -> tuple[list[InventoryFinding], int]:
        """One bounded page and matching total from the same tenant snapshot."""

    async def delete_asset(self, organization_id: str, asset_id: UUID) -> bool:
        """Remove an asset with its relationships and findings; ``False`` when it was not held."""


def relationship_key(rel: AssetRelationship) -> _RelationshipKey:
    return (rel.source_asset_id, rel.target_asset_id, rel.relationship_type.value)


def validate_finding_lookup(finding_ids: tuple[UUID, ...]) -> None:
    if len(finding_ids) > MAX_FINDING_LOOKUP or any(not isinstance(value, UUID) for value in finding_ids):
        raise ValueError("Finding lookup requires at most 100 UUIDs")


def validate_finding_page(asset_id: UUID | None, query: str, limit: int, offset: int) -> str:
    if type(limit) is not int or not 1 <= limit <= MAX_FINDING_PAGE or type(offset) is not int or not 0 <= offset <= MAX_FINDINGS_PER_ORGANIZATION:
        raise ValueError("Finding pagination is outside its bounds")
    if asset_id is not None and not isinstance(asset_id, UUID):
        raise ValueError("Finding asset filter requires a UUID")
    if not isinstance(query, str) or len(query) > MAX_FINDING_QUERY or any(ord(char) < 32 or ord(char) == 127 for char in query):
        raise ValueError("Finding query must be bounded text without control characters")
    return query.strip().lower()


def finding_matches(finding: InventoryFinding, asset_id: UUID | None, query: str) -> bool:
    vulnerability = finding.vulnerability
    return (asset_id is None or vulnerability.affected_asset_id == asset_id) and query in (
        f"{vulnerability.title} {vulnerability.cve_id or ''} {finding.finding_id}".lower()
    )


def _finding_copies(rows: list[InventoryFinding]) -> list[InventoryFinding]:
    return [InventoryFinding.model_validate_json(row.model_dump_json()) for row in rows]


def check_integrity(
    asset_ids: set[UUID],
    relationships: tuple[AssetRelationship, ...],
    findings: tuple[InventoryFinding, ...],
) -> None:
    """Every relationship end and every finding must point at an asset the organization holds."""
    for rel in relationships:
        if rel.source_asset_id not in asset_ids or rel.target_asset_id not in asset_ids:
            raise InventoryIntegrityError("a relationship references an asset that is not in the inventory")
    for finding in findings:
        if finding.vulnerability.affected_asset_id not in asset_ids:
            raise InventoryIntegrityError("a finding references an asset that is not in the inventory")


class InMemoryInventoryStore:
    """Process-local store for development and tests. Not shared, not durable."""

    durable = False

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._assets: dict[str, dict[UUID, Asset]] = {}
        self._rels: dict[str, dict[_RelationshipKey, AssetRelationship]] = {}
        self._findings: dict[str, dict[UUID, InventoryFinding]] = {}

    async def merge(
        self, organization_id: str, bundle: InventoryBundle, max_assets: int | None = None
    ) -> ImportReceipt:
        async with self._lock:
            assets = dict(self._assets.get(organization_id, {}))
            rels = dict(self._rels.get(organization_id, {}))
            findings = dict(self._findings.get(organization_id, {}))
            added_a = sum(1 for a in bundle.assets if a.asset_id not in assets)
            added_r = sum(1 for r in bundle.relationships if relationship_key(r) not in rels)
            added_f = sum(1 for f in bundle.findings if f.finding_id not in findings)
            assets.update({a.asset_id: a for a in bundle.assets})
            rels.update({relationship_key(r): r for r in bundle.relationships})
            findings.update({f.finding_id: f for f in bundle.findings})
            if max_assets is not None and len(assets) > max_assets:
                raise PlanAssetLimitError(len(assets))
            if (
                len(assets) > MAX_ASSETS_PER_ORGANIZATION
                or len(rels) > MAX_RELATIONSHIPS_PER_ORGANIZATION
                or len(findings) > MAX_FINDINGS_PER_ORGANIZATION
            ):
                raise InventoryLimitError("the organization inventory size bound would be exceeded")
            check_integrity(set(assets), tuple(rels.values()), tuple(findings.values()))
            self._assets[organization_id] = assets
            self._rels[organization_id] = rels
            self._findings[organization_id] = findings
            return ImportReceipt(
                assets_total=len(assets),
                relationships_total=len(rels),
                findings_total=len(findings),
                assets_added=added_a,
                relationships_added=added_r,
                findings_added=added_f,
            )

    async def snapshot(self, organization_id: str) -> InventorySnapshot:
        async with self._lock:
            return InventorySnapshot(
                assets=tuple(self._assets.get(organization_id, {}).values()),
                relationships=tuple(self._rels.get(organization_id, {}).values()),
                findings=tuple(self._findings.get(organization_id, {}).values()),
            )

    async def asset_count(self, organization_id: str) -> int:
        async with self._lock:
            return len(self._assets.get(organization_id, {}))

    async def counts(self, organization_id: str) -> tuple[int, int, int]:
        async with self._lock:
            return (
                len(self._assets.get(organization_id, {})),
                len(self._rels.get(organization_id, {})),
                len(self._findings.get(organization_id, {})),
            )

    async def count_existing_assets(self, organization_id: str, asset_ids: tuple[UUID, ...]) -> int:
        async with self._lock:
            held = self._assets.get(organization_id, {})
            return sum(1 for asset_id in set(asset_ids) if asset_id in held)

    async def get_findings(self, organization_id: str, finding_ids: tuple[UUID, ...]) -> dict[UUID, InventoryFinding]:
        validate_finding_lookup(finding_ids)
        async with self._lock:
            held = self._findings.get(organization_id, {})
            captured = [held[identifier] for identifier in sorted(set(finding_ids), key=str) if identifier in held]
        rows = await asyncio.to_thread(_finding_copies, captured)
        return {row.finding_id: row for row in rows}

    async def findings_page(
        self, organization_id: str, *, asset_id: UUID | None = None,
        query: str = "", limit: int = 50, offset: int = 0,
    ) -> tuple[list[InventoryFinding], int]:
        normalized = validate_finding_page(asset_id, query, limit, offset)
        async with self._lock:
            captured = tuple(self._findings.get(organization_id, {}).values())

        def page() -> tuple[list[InventoryFinding], int]:
            matches = sorted((row for row in captured if finding_matches(row, asset_id, normalized)), key=lambda row: str(row.finding_id))
            return _finding_copies(matches[offset:offset + limit]), len(matches)

        return await asyncio.to_thread(page)

    async def delete_asset(self, organization_id: str, asset_id: UUID) -> bool:
        async with self._lock:
            assets = self._assets.get(organization_id, {})
            if asset_id not in assets:
                return False
            del assets[asset_id]
            rels = self._rels.get(organization_id, {})
            for key in [k for k in rels if asset_id in (k[0], k[1])]:
                del rels[key]
            findings = self._findings.get(organization_id, {})
            for fid in [f for f, v in findings.items() if v.vulnerability.affected_asset_id == asset_id]:
                del findings[fid]
            return True
