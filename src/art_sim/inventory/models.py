"""Tenant inventory contracts: assets, relationships and findings supplied by the operator.

Nothing here discovers anything. The platform stores what the organization hands it (a
normalized export from its own scanners / CMDB) and analyses it; it never connects to the
described infrastructure. Every list is bounded so a request cannot be used to exhaust memory.
"""

from __future__ import annotations

from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from art_sim.domain.models import Asset, AssetRelationship, Vulnerability
from art_sim.intel.prioritization import FindingStatus

MAX_ASSETS_PER_IMPORT = 100
MAX_RELATIONSHIPS_PER_IMPORT = 200
MAX_FINDINGS_PER_IMPORT = 100
MAX_EVIDENCE_REFS = 10


class InventoryFinding(BaseModel):
    """A vulnerability on an inventoried asset plus how much evidence backs it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vulnerability: Vulnerability
    status: FindingStatus = FindingStatus.DETECTED
    evidence_refs: tuple[str, ...] = Field(default=(), max_length=MAX_EVIDENCE_REFS)

    @model_validator(mode="after")
    def _evidence(self) -> InventoryFinding:
        if any(not ref.strip() or len(ref) > 256 for ref in self.evidence_refs):
            raise ValueError("evidence references must be non-empty and at most 256 characters")
        if self.status is FindingStatus.CONFIRMED and not self.evidence_refs:
            raise ValueError("a CONFIRMED finding must reference its validation evidence")
        return self

    @property
    def finding_id(self) -> UUID:
        """The finding is identified by its vulnerability record."""
        return self.vulnerability.vulnerability_id


class InventoryBundle(BaseModel):
    """One bounded import request. Large inventories are sent as several bundles."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    assets: tuple[Asset, ...] = Field(default=(), max_length=MAX_ASSETS_PER_IMPORT)
    relationships: tuple[AssetRelationship, ...] = Field(
        default=(), max_length=MAX_RELATIONSHIPS_PER_IMPORT
    )
    findings: tuple[InventoryFinding, ...] = Field(default=(), max_length=MAX_FINDINGS_PER_IMPORT)

    @model_validator(mode="after")
    def _not_empty_and_unique(self) -> InventoryBundle:
        if not (self.assets or self.relationships or self.findings):
            raise ValueError("an import must contain at least one asset, relationship or finding")
        if len({a.asset_id for a in self.assets}) != len(self.assets):
            raise ValueError("duplicate asset_id in one import")
        # Same key as the store's ON CONFLICT target: a duplicate would otherwise fail inside PostgreSQL.
        edges = {(r.source_asset_id, r.target_asset_id, r.relationship_type) for r in self.relationships}
        if len(edges) != len(self.relationships):
            raise ValueError("duplicate relationship (source, target, type) in one import")
        if len({f.finding_id for f in self.findings}) != len(self.findings):
            raise ValueError("duplicate vulnerability_id in one import")
        return self


class InventoryIntegrityError(ValueError):
    """A relationship or finding references an asset that the organization does not hold."""


class InventoryLimitError(InventoryIntegrityError):
    """The import would push the organization's inventory past its size bound."""


class PlanAssetLimitError(InventoryLimitError):
    """The import would push the organization past its PLAN asset cap (``count`` assets would be held)."""

    def __init__(self, count: int) -> None:
        super().__init__("the import would exceed the plan's asset cap")
        self.count = count


class InventorySnapshot(BaseModel):
    """Everything one organization holds, read in a single consistent view."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    assets: tuple[Asset, ...]
    relationships: tuple[AssetRelationship, ...]
    findings: tuple[InventoryFinding, ...]


class ImportReceipt(BaseModel):
    """What an import changed, for the caller and the audit trail."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_id: UUID = Field(default_factory=uuid4)
    assets_total: int
    relationships_total: int
    findings_total: int
    assets_added: int
    relationships_added: int
    findings_added: int
