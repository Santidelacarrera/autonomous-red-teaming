"""Inventory use cases: bounded import, entitlement-checked size, and explainable prioritisation."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable
from typing import TYPE_CHECKING
from uuid import UUID

from art_sim.attack.simulated_graph import SimulatedAttackGraph
from art_sim.billing.models import Metric, QuotaExceededError
from art_sim.exposure.analysis import analyse_exposure
from art_sim.exposure.choke_points import ChokePointEngine, route_mass_share
from art_sim.exposure.graph import ExposureGraph
from art_sim.exposure.serialize import exposure_dict
from art_sim.intel.feeds import IntelSnapshot
from art_sim.intel.prioritization import (
    Finding,
    PrioritizationWeights,
    PrioritizedFinding,
    prioritize,
)
from art_sim.inventory.intel_source import FileIntelSource
from art_sim.inventory.models import (
    ImportReceipt,
    InventoryBundle,
    InventorySnapshot,
    PlanAssetLimitError,
)
from art_sim.inventory.store import InventoryStore

if TYPE_CHECKING:
    from art_sim.billing.service import EntitlementService

GRAPH_MAX_NODES = 400
GRAPH_MAX_EDGES = 1_500
DATA_SOURCE = "tenant-inventory"
MAX_PRIORITY_ITEMS = 200
# Threads cannot be cancelled: on timeout the caller gets an explanation while the abandoned thread
# finishes on its own, bounded by the step/work budgets in art_sim.exposure.
ANALYSIS_TIMEOUT_SECONDS = 20.0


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
        if entitlements is not None:  # billing reads the count from the shared store, never a per-replica copy
            entitlements.bind_asset_counter(store.asset_count)

    @property
    def durable(self) -> bool:
        return bool(getattr(self._store, "durable", False))

    async def import_bundle(self, organization_id: str, bundle: InventoryBundle) -> ImportReceipt:
        """Merge a bundle, refusing it first when it would push the organization over its asset cap."""
        if self._entitlements is None:
            return await self._store.merge(organization_id, bundle)
        # Counts only (no snapshot): which of the bundle's ids already exist decides how many are new.
        bundle_ids = tuple({asset.asset_id for asset in bundle.assets})
        held = await self._store.asset_count(organization_id)
        existing = await self._store.count_existing_assets(organization_id, bundle_ids)
        prospective = held + len(bundle_ids) - existing
        cap = self._entitlements.require_asset_count(organization_id, prospective).limit  # fast refusal on counts
        try:  # the store re-enforces the cap inside its write, so concurrent imports cannot overshoot it
            return await self._store.merge(organization_id, bundle, max_assets=cap)
        except PlanAssetLimitError as exc:
            self._entitlements.require_asset_count(organization_id, exc.count)  # raises the same quota error
            raise

    async def delete_asset(self, organization_id: str, asset_id: UUID) -> bool:
        return await self._store.delete_asset(organization_id, asset_id)

    async def summary(self, organization_id: str) -> dict[str, object]:
        assets, relationships, findings = await self._store.counts(organization_id)
        return {
            "data_source": DATA_SOURCE,
            "durable": self.durable,
            "assets": assets,
            "relationships": relationships,
            "findings": findings,
            "intel": self.intel_status(),
        }

    async def graph(self, organization_id: str) -> dict[str, object]:
        """The organization's own topology for drawing: assets, typed edges and finding counts (bounded)."""
        snap = await self._store.snapshot(organization_id)
        counts: dict[UUID, int] = {}
        for finding in snap.findings:
            key = finding.vulnerability.affected_asset_id
            counts[key] = counts.get(key, 0) + 1
        assets = snap.assets[:GRAPH_MAX_NODES]
        shown = {a.asset_id for a in assets}
        edges = [r for r in snap.relationships if r.source_asset_id in shown and r.target_asset_id in shown]
        return {
            "data_source": DATA_SOURCE,
            "truncated": len(snap.assets) > GRAPH_MAX_NODES or len(edges) > GRAPH_MAX_EDGES,
            "nodes": [
                {
                    "id": str(a.asset_id), "name": a.name, "type": a.asset_type.value, "criticality": a.criticality.value,
                    "environment": a.environment.value, "crown_jewel": a.is_crown_jewel, "entry": a.asset_type.value == "internet",
                    "findings": counts.get(a.asset_id, 0),
                }
                for a in assets
            ],
            "edges": [
                {"source": str(r.source_asset_id), "target": str(r.target_asset_id), "type": r.relationship_type.value}
                for r in edges[:GRAPH_MAX_EDGES]
            ],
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
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(self._rank, snap, intel, limit, weights), ANALYSIS_TIMEOUT_SECONDS
            )
        except TimeoutError:  # rank without the attack-path factor (cheap) instead of failing
            return await asyncio.to_thread(self._rank, snap, intel, limit, weights, False)

    async def exposure(self, organization_id: str) -> dict[str, object]:
        """Choke Points, minimum cut and single points of failure over the organization's OWN topology.

        Returns ``{"available": False, "reason": ...}`` instead of an empty analysis when the inventory
        has no internet entry point, no protected (crown-jewel) target or no relationships, so the
        absence of a result is never mistaken for the absence of risk. When billing is composed the
        ``choke_points`` feature is required and the analysis is counted once per distinct inventory
        (re-opening the page on unchanged data is not charged again).
        """
        snap = await self._store.snapshot(organization_id)
        digest = _digest(snap)
        event_id = ""
        if self._entitlements is not None:
            self._entitlements.require_feature(organization_id, "choke_points")
            # Entitlement first: an over-quota organization must not spend CPU on an analysis it cannot be charged for.
            decision = await self._entitlements.check(organization_id, Metric.EXPOSURE_ANALYSIS)
            period = decision.period_start.date().isoformat() if decision.period_start else "none"
            event_id = f"inventory-exposure:{period}:{digest}"  # per billing period: each period meters once
            # A replay of an already-charged analysis stays free even when the quota is now exhausted.
            if not decision.allowed and not await self._entitlements._ledger.contains(organization_id, event_id):
                raise QuotaExceededError(decision)
        try:
            result = await asyncio.wait_for(asyncio.to_thread(self._analyse, snap, digest), ANALYSIS_TIMEOUT_SECONDS)
        except TimeoutError:
            return {
                "available": False,
                "reason": "The exposure analysis exceeded its time budget for an inventory this size: reduce the topology or retry later.",
                "data_source": DATA_SOURCE,
            }
        if result.get("available") is True and self._entitlements is not None:
            await self._entitlements.consume(organization_id, Metric.EXPOSURE_ANALYSIS, event_id)
        return result

    def _analyse(self, snap: InventorySnapshot, digest: str) -> dict[str, object]:
        if not snap.assets or not snap.relationships:
            return {"available": False, "reason": "The inventory has no relationships: import them to analyse attack paths.", "data_source": DATA_SOURCE}
        graph = ExposureGraph.build(
            _topology(snap),
            [f.vulnerability for f in snap.findings],
        )
        if not graph.entry_points:
            return {"available": False, "reason": "No internet entry point: add an asset of type 'internet' with relationships to what it reaches.", "data_source": DATA_SOURCE}
        if not graph.targets:
            return {"available": False, "reason": "No protected target: flag at least one asset as a crown jewel.", "data_source": DATA_SOURCE}
        report = ChokePointEngine().analyse(graph)
        body = exposure_dict(graph, report, analyse_exposure(graph))
        return {"available": True, "data_source": DATA_SOURCE, "graph_version": f"inventory-{digest[:12]}", **body}

    def _rank(
        self,
        snap: InventorySnapshot,
        intel: IntelSnapshot | None,
        limit: int,
        weights: PrioritizationWeights | None,
        with_paths: bool = True,
    ) -> dict[str, object]:
        assets = {asset.asset_id: asset for asset in snap.assets}
        path_share: dict[UUID, float] | None = None
        basis = "unavailable: no relationships or no internet entry point in the inventory"
        truncated = False
        if not with_paths:
            basis = "unavailable: attack-path analysis exceeded its time budget for an inventory this size"
        elif snap.assets and snap.relationships:
            graph = ExposureGraph.build(
                _topology(snap),
                [f.vulnerability for f in snap.findings],
            )
            if graph.entry_points and graph.targets:
                path_share, truncated = route_mass_share(graph)
                basis = (
                    "route mass through the asset (entry points: INTERNET assets; targets: crown jewels)"
                    if path_share is not None
                    else "unavailable: the route search budget ran out before any route was found (exposure unknown)"
                )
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


def _topology(snap: InventorySnapshot) -> SimulatedAttackGraph:
    # The store already validated every row (up to 20k assets); the fixture's 1k/5k caps must not apply.
    return SimulatedAttackGraph.model_construct(assets=snap.assets, relationships=snap.relationships)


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


def _digest(snap: InventorySnapshot) -> str:
    """Content hash of the topology and findings: identical inventories share one analysis identity."""
    h = hashlib.sha256()
    for asset in sorted(snap.assets, key=lambda a: str(a.asset_id)):
        h.update(asset.model_dump_json().encode())
    for rel in sorted(snap.relationships, key=lambda r: (str(r.source_asset_id), str(r.target_asset_id), r.relationship_type.value)):
        h.update(rel.model_dump_json().encode())
    for finding in sorted(snap.findings, key=lambda f: str(f.finding_id)):
        h.update(finding.model_dump_json().encode())
    return h.hexdigest()
