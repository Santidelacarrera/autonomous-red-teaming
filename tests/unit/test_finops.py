"""Kubecost parsing, shared-cost attribution (no double counting) and honest impact reports."""

from __future__ import annotations

import json
from decimal import Decimal
from uuid import uuid4

import pytest

from art_sim.attack.simulated_graph import SimulatedAttackGraph
from art_sim.domain.models import (
    Asset,
    AssetRelationship,
    AssetType,
    Criticality,
    Environment,
    RelationshipType,
)
from art_sim.exposure import (
    Candidate,
    CandidateKind,
    ChokePointEngine,
    ExposureGraph,
    MitigationEstimate,
    StaticMitigationCatalog,
)
from art_sim.finops import (
    UNAVAILABLE,
    Allocation,
    CostError,
    CostKind,
    assess_impact,
    attribute_costs,
    parse_kubecost_allocation,
)

ALLOCATION = json.dumps(
    {
        "code": 200,
        "data": [
            {
                "payments": {"name": "payments", "minutes": 10080, "totalCost": 700.0},
                "shared-ns": {"name": "shared-ns", "minutes": 10080, "totalCost": 100.01},
                "__idle__": {"name": "__idle__", "minutes": 10080, "totalCost": 999.0},
            }
        ],
    }
)


def test_parse_allocation_skips_idle_and_labels_projection() -> None:
    allocations = parse_kubecost_allocation(ALLOCATION)
    assert set(allocations) == {"payments", "shared-ns"}
    assert allocations["payments"].measured().kind is CostKind.MEASURED
    projected = allocations["payments"].monthly_projection()
    assert projected.kind is CostKind.PROJECTED and projected.amount == Decimal("3000.00")  # 700/7d*30


@pytest.mark.parametrize(
    "raw",
    [
        "nope",
        json.dumps({"code": 500, "data": []}),
        json.dumps({"code": 200, "data": {}}),
        json.dumps({"code": 200, "data": [{"a": {"minutes": 60, "totalCost": -1}}]}),
        json.dumps({"code": 200, "data": [{"a": {"minutes": 60}}]}),
        json.dumps({"code": 200, "data": [{"a": {"minutes": 60, "totalCost": "NaN"}}]}),
    ],
)
def test_parse_allocation_rejects_bad_input(raw: str) -> None:
    with pytest.raises(CostError):
        parse_kubecost_allocation(raw)


def test_shared_allocation_is_split_without_double_counting() -> None:
    allocations = parse_kubecost_allocation(ALLOCATION)
    a, b, c, lone = (uuid4() for _ in range(4))
    mapping = {a: "shared-ns", b: "shared-ns", c: "shared-ns", lone: "payments"}
    attributed = attribute_costs(allocations, mapping)
    shared_total = sum((attributed[x].amount for x in (a, b, c)), Decimal(0))
    assert shared_total == Decimal("100.01")  # exact: remainder cent is assigned, not lost
    assert all(attributed[x].shared_with == 3 for x in (a, b, c))
    assert attributed[lone].amount == Decimal("700.00") and attributed[lone].shared_with == 1


def test_weighted_attribution_and_missing_data() -> None:
    allocations = parse_kubecost_allocation(ALLOCATION)
    a, b, unmapped, ghost = (uuid4() for _ in range(4))
    attributed = attribute_costs(
        allocations,
        {a: "payments", b: "payments", ghost: "not-in-kubecost"},
        weights={a: Decimal(3), b: Decimal(1)},
    )
    assert attributed[a].amount == Decimal("525.00") and attributed[b].amount == Decimal("175.00")
    assert unmapped not in attributed and ghost not in attributed  # no data is not zero cost
    with pytest.raises(CostError):
        attribute_costs(allocations, {a: "payments"}, weights={a: Decimal(0)})


def _scenario() -> tuple[ExposureGraph, dict[str, Asset]]:
    def mk(name: str, kind: AssetType = AssetType.COMPUTE, *, crown: bool = False) -> Asset:
        return Asset(
            name=name,
            asset_type=kind,
            environment=Environment.SHADOW,
            criticality=Criticality.CRITICAL if crown else Criticality.MEDIUM,
            is_crown_jewel=crown,
            provider="aws",
        )

    a = {
        "net": mk("internet", AssetType.INTERNET),
        "gw": mk("api-gateway"),
        "app": mk("app"),
        "db": mk("central-db", AssetType.DATABASE, crown=True),
    }
    links = [("net", "gw"), ("gw", "app"), ("app", "db")]
    topology = SimulatedAttackGraph(
        assets=tuple(a.values()),
        relationships=tuple(
            AssetRelationship(
                source_asset_id=a[s].asset_id,
                target_asset_id=a[t].asset_id,
                relationship_type=RelationshipType.NETWORK_REACHABLE,
            )
            for s, t in links
        ),
    )
    return ExposureGraph.build(topology), a


def test_impact_report_never_invents_missing_figures() -> None:
    graph, a = _scenario()
    gw_point = next(cp for cp in ChokePointEngine().analyse(graph).ranking if cp.label == "api-gateway")
    impact = assess_impact(gw_point, graph)
    text = impact.render_es()
    assert text.count(UNAVAILABLE) >= 4  # cost, mitigation cost, time, potential loss
    assert "coste de mitigación" in impact.gaps and "tiempo de implementación" in impact.gaps
    assert impact.affected_asset_monthly_cost is None and impact.potential_loss_usd is None
    assert "central-db" in text and "Rutas interrumpidas mediante mitigación: 1" in text
    del a


def test_impact_report_with_real_inputs() -> None:
    graph, a = _scenario()
    gw = Candidate(CandidateKind.NODE, node=a["gw"].asset_id)
    catalog = StaticMitigationCatalog({gw.key: MitigationEstimate(Decimal(0), 3, "operator-catalog")})
    point = next(cp for cp in ChokePointEngine(catalog).analyse(graph).ranking if cp.label == "api-gateway")
    allocations = parse_kubecost_allocation(ALLOCATION)
    costs = attribute_costs(
        allocations, {a["gw"].asset_id: "payments", a["db"].asset_id: "shared-ns"}
    )
    impact = assess_impact(point, graph, costs=costs, asset_loss_usd={a["db"].asset_id: Decimal(250000)})
    text = impact.render_es()
    assert "$3,000.00 USD mensuales (projected" in text
    assert "$0.00 USD" in text and "3 min" in text and "$250,000.00 USD" in text
    assert impact.gaps == ()
    assert impact.cost_per_percent_risk_reduced == Decimal("0.00")


def test_tiny_total_with_skewed_weights_never_goes_negative() -> None:
    a, b, c = sorted((uuid4() for _ in range(3)), key=str)
    allocations = {"k": Allocation("k", Decimal("0.0149"), Decimal(30))}
    attributed = attribute_costs(
        allocations, {a: "k", b: "k", c: "k"}, weights={a: Decimal("0.001"), b: Decimal(1), c: Decimal(1)}
    )
    amounts = [attributed[x].amount for x in (a, b, c)]
    assert all(x >= 0 for x in amounts) and sum(amounts, Decimal(0)) == Decimal("0.01")
    assert attributed[a].monthly_projection().amount >= 0
