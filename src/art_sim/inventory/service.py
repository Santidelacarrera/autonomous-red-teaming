"""Inventory use cases: bounded import, entitlement-checked size, and explainable prioritisation."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING
from uuid import UUID

from art_sim.attack.simulated_graph import SimulatedAttackGraph
from art_sim.exposure.choke_points import route_mass_share
from art_sim.exposure.graph import ExposureGraph
from art_sim.intel.feeds import IntelSnapshot
from art_sim.intel.prioritization import (
    Finding,
    PrioritizationWeights,
    PrioritizedFinding,
    prioritize,
)
from art_sim.inventory.intel_source import FileIntelSource
from art_sim.inventory.models import ImportReceipt, InventoryBundle, InventorySnapshot
from art_sim.inventory.store import InventoryStore

if TYPE_CHECKING:
    from art_sim.billing.service import EntitlementService

DATA_SOURCE = "tenant-inventory"
MAX_PRIORITY_ITEMS = 200


class InventoryService:
    """Stores a tenant's inventory and ranks its findings. Never contacts the described assets."""

    def __init__(
        self,
        store: InventoryStore,
        intel: FileIntelSource | Callable[[], IntelSnapshot | None] | None = None,
        entitlements: EntitlementService | None = None,
    ) -> None:
        self._store = store
        self._intel = intel
        self._entitlements = entitlements

    @property
    def durable(self) -> bool:
        return bool(getattr(self._store, "durable", False))

    async def import_bundle(self, organization_id: str, bundle: InventoryBundle) -> ImportReceipt:
        """Merge a bundle, refusing it first when it would push the organization over its asset cap."""
        if self._entitlements is not None:
            current = await self._store.snapshot(organization_id)
            known = {asset.asset_id for asset in current.assets}
            prospective = len(known | {asset.asset_id for asset in bundle.assets})
            self._entitlements.require_asset_count(organization_id, prospective)
        receipt = await self._store.merge(organization_id, bundle)
        if self._entitlements is not None:
            self._entitlements.report_assets(organization_id, receipt.assets_total)
        return receipt

    async def delete_asset(self, organization_id: str, asset_id: UUID) -> bool:
        removed = await self._store.delete_asset(organization_id, asset_id)
        if removed and self._entitlements is not None:
            self._entitlements.report_assets(organization_id, await self._store.asset_count(organization_id))
        return removed

    async def summary(self, organization_id: str) -> dict[str, object]:
        snap = await self._store.snapshot(organization_id)
        return {
            "data_source": DATA_SOURCE,
            "durable": self.durable,
            "assets": len(snap.assets),
            "relationships": len(snap.relationships),
            "findings": len(snap.findings),
            "intel": self.intel_status(),
        }

    def intel_status(self) -> dict[str, object]:
        if isinstance(self._intel, FileIntelSource):
            return self._intel.status()
        return {"configured": self._intel is not None}

    def _snapshot_intel(self) -> IntelSnapshot | None:
        if self._intel is None:
            return None
        if isinstance(self._intel, FileIntelSource):
            return self._intel.snapshot()
        return self._intel()

    async def priorities(
        self,
        organization_id: str,
        *,
        limit: int = 50,
        weights: PrioritizationWeights | None = None,
    ) -> dict[str, object]:
        """Rank the organization's findings. CPU-bound analysis runs off the event loop."""
        if not 1 <= limit <= MAX_PRIORITY_ITEMS:
            raise ValueError(f"limit must be between 1 and {MAX_PRIORITY_ITEMS}")
        snap = await self._store.snapshot(organization_id)
        intel = self._snapshot_intel()
        return await asyncio.to_thread(self._rank, snap, intel, limit, weights)

    def _rank(
        self,
        snap: InventorySnapshot,
        intel: IntelSnapshot | None,
        limit: int,
        weights: PrioritizationWeights | None,
    ) -> dict[str, object]:
        assets = {asset.asset_id: asset for asset in snap.assets}
        path_share: dict[UUID, float] | None = None
        basis = "unavailable: no relationships or no internet entry point in the inventory"
        truncated = False
        if snap.assets and snap.relationships:
            graph = ExposureGraph.build(
                SimulatedAttackGraph(assets=snap.assets, relationships=snap.relationships),
                [f.vulnerability for f in snap.findings],
            )
            if graph.entry_points and graph.targets:
                path_share, truncated = route_mass_share(graph)
                basis = "route mass through the asset (entry points: INTERNET assets; targets: crown jewels)"
        findings = [
            Finding(f.vulnerability, f.status, f.evidence_refs) for f in snap.findings
        ]
        ranked = prioritize(findings, assets, intel=intel, path_share=path_share, weights=weights)
        return {
            "data_source": DATA_SOURCE,
            "assets": len(snap.assets),
            "relationships": len(snap.relationships),
            "findings": len(snap.findings),
            "attack_path_basis": basis,
            "attack_path_lower_bound": truncated,
            "intel": _intel_block(intel, self._intel),
            "items": [_item(entry) for entry in ranked[:limit]],
            "truncated": len(ranked) > limit,
        }


def _intel_block(
    snapshot: IntelSnapshot | None, source: FileIntelSource | Callable[[], IntelSnapshot | None] | None
) -> dict[str, object]:
    if snapshot is None:
        return {
            "available": False,
            "note": "No threat-intelligence feed is loaded: EPSS and KEV factors are excluded, not assumed.",
        }
    block: dict[str, object] = {
        "available": True,
        "kev_entries": len(snapshot.kev),
        "epss_entries": len(snapshot.epss),
        "age_days": snapshot.age_days(),
    }
    if isinstance(source, FileIntelSource):
        block["status"] = source.status()
    return block


def _item(entry: PrioritizedFinding) -> dict[str, object]:
    vuln = entry.finding.vulnerability
    return {
        "vulnerability_id": str(vuln.vulnerability_id),
        "cve_id": vuln.cve_id,
        "title": vuln.title,
        "asset_id": str(vuln.affected_asset_id),
        "asset_name": entry.asset_name,
        "status": entry.finding.status.value,
        "evidence_refs": list(entry.finding.evidence_refs),
        "cvss": vuln.cvss_score,
        "exploitability": entry.exploitability,
        "business_impact": entry.business_impact,
        "attack_path": entry.attack_path,
        "risk": entry.risk,
        "remediation_priority": entry.remediation_priority,
        "factors": [
            {"name": f.name, "value": f.value, "weight": f.weight, "detail": f.detail}
            for f in entry.factors
        ],
        "missing_factors": list(entry.missing_factors),
        "explanation": entry.explanation,
    }
