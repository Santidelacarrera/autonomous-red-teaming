"""Verification must see routes longer than the default 8-hop search bound."""

from __future__ import annotations

import itertools
from uuid import UUID

from art_sim.attack.simulated_graph import SimulatedAttackGraph
from art_sim.domain.models import (
    Asset,
    AssetRelationship,
    AssetType,
    Criticality,
    Environment,
    RelationshipType,
)
from art_sim.remediation.models import NormalizedRemediation, RemediationAction, VerificationStatus
from art_sim.remediation.verification import RemediationVerifier

NET = RelationshipType.NETWORK_REACHABLE


def _chain_graph(lengths: tuple[int, ...]) -> tuple[SimulatedAttackGraph, UUID, UUID, UUID]:
    """source -> crown jewel by disjoint chains of the given hop counts; returns graph, source, first hop of chain 0."""
    counter = iter(range(1, 1_000))

    def make(name: str, crown: bool = False) -> Asset:
        return Asset(
            asset_id=UUID(int=next(counter)),
            name=name,
            asset_type=AssetType.DATABASE if crown else AssetType.COMPUTE,
            environment=Environment.SHADOW,
            criticality=Criticality.CRITICAL if crown else Criticality.MEDIUM,
            is_crown_jewel=crown,
            provider="aws",
        )

    source, jewel = make("source"), make("jewel", crown=True)
    assets = [source, jewel]
    relations: list[AssetRelationship] = []
    first_hop = jewel.asset_id
    for chain, hops in enumerate(lengths):
        middle = [make(f"c{chain}-{i}") for i in range(hops - 1)]
        assets.extend(middle)
        nodes = [source, *middle, jewel]
        relations.extend(
            AssetRelationship(source_asset_id=a.asset_id, target_asset_id=b.asset_id, relationship_type=NET)
            for a, b in itertools.pairwise(nodes)
        )
        if chain == 0:
            first_hop = nodes[1].asset_id
    return SimulatedAttackGraph(assets=tuple(assets), relationships=tuple(relations)), source.asset_id, first_hop, jewel.asset_id


def _cut(source: UUID, target: UUID) -> NormalizedRemediation:
    return NormalizedRemediation(
        action=RemediationAction.DISABLE_RELATIONSHIP,
        source_asset_id=source,
        target_asset_id=target,
        relationship_type=NET,
        resource="graph-edge:test",
        reason="cut the shortest route",
        expected_risk_reduction=10.0,
    )


def test_nine_hop_bypass_is_not_hidden_by_the_default_search_bound() -> None:
    graph, source, first_hop, _ = _chain_graph((8, 9))
    result = RemediationVerifier().verify(graph, source, _cut(source, first_hop))
    assert result.status is not VerificationStatus.VERIFIED
    assert result.remaining_paths >= 1


def test_cutting_the_only_route_is_still_verified() -> None:
    graph, source, first_hop, _ = _chain_graph((9,))
    result = RemediationVerifier().verify(graph, source, _cut(source, first_hop))
    assert result.status is VerificationStatus.VERIFIED and result.remaining_paths == 0


def test_route_beyond_the_32_hop_path_model_is_never_verified() -> None:
    graph, source, first_hop, _ = _chain_graph((4, 40))
    result = RemediationVerifier().verify(graph, source, _cut(source, first_hop))
    assert result.status is VerificationStatus.FAILED and result.remaining_paths == 1
    assert result.risk_after == result.risk_before
