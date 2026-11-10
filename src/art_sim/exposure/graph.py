"""Weighted exposure graph derived from the simulated topology.

Every edge carries an *ease index* in (0, 1]: the relative ease with which an adversary who
holds the source can reach the target through that relationship. It is an **ordinal heuristic**
derived from the relationship type (the same table `RiskScorer` already uses) and from
vulnerability evidence on the target — it is NOT a calibrated probability of compromise and is
never presented as one. The additive traversal cost is ``-ln(ease)`` so that the sum of costs
along a path equals ``-ln`` of the product of eases; minimising cost therefore maximises the
product (the "most attainable" route).
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from uuid import UUID

from art_sim.attack.risk import RiskScorer
from art_sim.attack.simulated_graph import SimulatedAttackGraph
from art_sim.domain.models import Asset, AssetType, Criticality, RelationshipType, Vulnerability

# Multiplicative boost applied when the *target* of an edge carries a vulnerability with
# available exploit evidence. A pure CVE with no exploit evidence changes nothing: a CVE alone
# does not make an asset exploitable.
EXPLOIT_EVIDENCE_BOOST = 1.25
_MIN_EASE = 1e-6

CRITICALITY_VALUE: Mapping[Criticality, float] = {
    Criticality.LOW: 1.0,
    Criticality.MEDIUM: 2.0,
    Criticality.HIGH: 4.0,
    Criticality.CRITICAL: 8.0,
}


@dataclass(frozen=True, slots=True)
class Edge:
    """A directed, weighted edge of the exposure graph."""

    source: UUID
    target: UUID
    relationship: RelationshipType
    ease: float
    cost: float


@dataclass(frozen=True, slots=True)
class ExposureGraph:
    """Immutable weighted digraph plus the node metadata the analyses need."""

    assets: Mapping[UUID, Asset]
    edges: tuple[Edge, ...]
    entry_points: frozenset[UUID]
    targets: frozenset[UUID]
    _out: Mapping[UUID, tuple[Edge, ...]] = field(repr=False, default_factory=dict)
    _in: Mapping[UUID, tuple[Edge, ...]] = field(repr=False, default_factory=dict)

    @classmethod
    def build(
        cls,
        topology: SimulatedAttackGraph,
        vulnerabilities: Iterable[Vulnerability] = (),
        *,
        entry_points: Iterable[UUID] | None = None,
    ) -> ExposureGraph:
        """Build the graph; entry points default to every ``INTERNET`` asset."""
        assets = {asset.asset_id: asset for asset in topology.assets}
        exploitable = {
            vulnerability.affected_asset_id
            for vulnerability in vulnerabilities
            if vulnerability.is_exploit_available
        }
        edges: list[Edge] = []
        seen: set[tuple[UUID, UUID, RelationshipType]] = set()
        for relationship in topology.relationships:
            key = (relationship.source_asset_id, relationship.target_asset_id, relationship.relationship_type)
            if key in seen or relationship.source_asset_id not in assets or relationship.target_asset_id not in assets:
                continue
            seen.add(key)
            ease = RiskScorer._RELATIONSHIP_VALUES[relationship.relationship_type]
            if relationship.target_asset_id in exploitable:
                ease = min(1.0, ease * EXPLOIT_EVIDENCE_BOOST)
            ease = max(_MIN_EASE, ease)
            edges.append(
                Edge(
                    source=relationship.source_asset_id,
                    target=relationship.target_asset_id,
                    relationship=relationship.relationship_type,
                    ease=ease,
                    cost=-math.log(ease),
                )
            )
        edges.sort(key=lambda e: (str(e.source), str(e.target), e.relationship.value))
        outgoing: dict[UUID, list[Edge]] = {}
        incoming: dict[UUID, list[Edge]] = {}
        for edge in edges:
            outgoing.setdefault(edge.source, []).append(edge)
            incoming.setdefault(edge.target, []).append(edge)
        if entry_points is None:
            entries = frozenset(a.asset_id for a in assets.values() if a.asset_type is AssetType.INTERNET)
        else:
            entries = frozenset(entry_points) & assets.keys()
        targets = frozenset(a.asset_id for a in assets.values() if a.is_crown_jewel) - entries
        return cls(
            assets=assets,
            edges=tuple(edges),
            entry_points=entries,
            targets=targets,
            _out={k: tuple(v) for k, v in outgoing.items()},
            _in={k: tuple(v) for k, v in incoming.items()},
        )

    def out_edges(self, node: UUID) -> tuple[Edge, ...]:
        """Outgoing edges in deterministic order."""
        return self._out.get(node, ())

    def in_edges(self, node: UUID) -> tuple[Edge, ...]:
        """Incoming edges in deterministic order."""
        return self._in.get(node, ())

    @property
    def nodes(self) -> tuple[UUID, ...]:
        """Node ids in deterministic order."""
        return tuple(sorted(self.assets, key=str))

    def target_value(self, node: UUID) -> float:
        """Business weight of a target from its declared criticality (crown jewels count double)."""
        asset = self.assets[node]
        return CRITICALITY_VALUE[asset.criticality] * (2.0 if asset.is_crown_jewel else 1.0)

    def without(
        self,
        *,
        nodes: Iterable[UUID] = (),
        edges: Iterable[tuple[UUID, UUID, RelationshipType]] = (),
    ) -> ExposureGraph:
        """Return a what-if copy with nodes/edges removed. The original is never mutated."""
        dropped_nodes = frozenset(nodes)
        dropped_edges = frozenset(edges)
        kept = tuple(
            e
            for e in self.edges
            if e.source not in dropped_nodes
            and e.target not in dropped_nodes
            and (e.source, e.target, e.relationship) not in dropped_edges
        )
        outgoing: dict[UUID, list[Edge]] = {}
        incoming: dict[UUID, list[Edge]] = {}
        for edge in kept:
            outgoing.setdefault(edge.source, []).append(edge)
            incoming.setdefault(edge.target, []).append(edge)
        return ExposureGraph(
            assets={k: v for k, v in self.assets.items() if k not in dropped_nodes},
            edges=kept,
            entry_points=self.entry_points - dropped_nodes,
            targets=self.targets - dropped_nodes,
            _out={k: tuple(v) for k, v in outgoing.items()},
            _in={k: tuple(v) for k, v in incoming.items()},
        )
