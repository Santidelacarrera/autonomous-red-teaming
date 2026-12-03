"""Graph algorithms and Choke Point engine, verified against hand-computed values."""

from __future__ import annotations

import math
from decimal import Decimal
from uuid import UUID

from art_sim.attack.simulated_graph import SimulatedAttackGraph
from art_sim.domain.models import (
    Asset,
    AssetRelationship,
    AssetType,
    Criticality,
    Environment,
    RelationshipType,
    Vulnerability,
)
from art_sim.exposure import (
    Candidate,
    CandidateKind,
    ChokePointEngine,
    ExposureGraph,
    MitigationEstimate,
    StaticMitigationCatalog,
    analyse_exposure,
    enumerate_routes,
    simulate_mitigation,
)
from art_sim.exposure.algorithms import (
    betweenness_centrality,
    bfs_shortest_path,
    closeness_centrality,
    degree_centrality,
    detect_communities,
    minimum_cut,
    weighted_shortest_path,
)

NET = RelationshipType.NETWORK_REACHABLE
TRUST = RelationshipType.TRUSTS


def _asset(name: str, kind: AssetType = AssetType.COMPUTE, *, crown: bool = False) -> Asset:
    return Asset(
        name=name,
        asset_type=kind,
        environment=Environment.SHADOW,
        criticality=Criticality.CRITICAL if crown else Criticality.MEDIUM,
        is_crown_jewel=crown,
        provider="aws",
    )


def _graph(
    names: dict[str, Asset],
    links: list[tuple[str, str, RelationshipType]],
    vulns: list[Vulnerability] | None = None,
) -> ExposureGraph:
    topology = SimulatedAttackGraph(
        assets=tuple(names.values()),
        relationships=tuple(
            AssetRelationship(
                source_asset_id=names[s].asset_id,
                target_asset_id=names[t].asset_id,
                relationship_type=r,
            )
            for s, t, r in links
        ),
    )
    return ExposureGraph.build(topology, vulns or [])


def _gateway_scenario() -> tuple[dict[str, Asset], ExposureGraph]:
    """internet -> gateway -> {app1, app2} -> db   (everything converges on the gateway)."""
    a = {
        "net": _asset("internet", AssetType.INTERNET),
        "gw": _asset("gateway"),
        "app1": _asset("app1"),
        "app2": _asset("app2"),
        "db": _asset("central-db", AssetType.DATABASE, crown=True),
    }
    links = [
        ("net", "gw", NET),
        ("gw", "app1", TRUST),
        ("gw", "app2", TRUST),
        ("app1", "db", NET),
        ("app2", "db", NET),
    ]
    return a, _graph(a, links)


def _id(a: dict[str, Asset], key: str) -> UUID:
    return a[key].asset_id


# ------------------------------------------------------------------------------ algorithms
def test_betweenness_matches_hand_computation_on_path_and_diamond() -> None:
    # path a->b->c->d : b lies on (a,c),(a,d); c on (a,d),(b,d) => raw 2 each
    p = {k: _asset(k) for k in ("a", "b", "c", "d")}
    g = _graph(p, [("a", "b", NET), ("b", "c", NET), ("c", "d", NET)])
    raw = betweenness_centrality(g, normalized=False)
    assert raw[_id(p, "b")] == 2.0 and raw[_id(p, "c")] == 2.0
    assert raw[_id(p, "a")] == 0.0 and raw[_id(p, "d")] == 0.0
    # diamond a->{b,c}->d : each middle node carries half of the single a->d shortest paths
    d = {k: _asset(k) for k in ("a", "b", "c", "d")}
    g2 = _graph(d, [("a", "b", NET), ("a", "c", NET), ("b", "d", NET), ("c", "d", NET)])
    raw2 = betweenness_centrality(g2, normalized=False)
    assert math.isclose(raw2[_id(d, "b")], 0.5) and math.isclose(raw2[_id(d, "c")], 0.5)


def test_weighted_path_prefers_attainable_route_over_fewer_hops() -> None:
    a = {k: _asset(k) for k in ("s", "x", "y", "t")}
    # direct 1-hop over a low-ease network edge (0.35) vs 3 hops over credential/IAM edges
    links = [
        ("s", "t", NET),
        ("s", "x", RelationshipType.CREDENTIAL_ACCESS),
        ("x", "y", RelationshipType.IAM_ASSUME_ROLE),
        ("y", "t", RelationshipType.CREDENTIAL_ACCESS),
    ]
    g = _graph(a, links)
    hops = bfs_shortest_path(g, _id(a, "s"), _id(a, "t"))
    weighted = weighted_shortest_path(g, _id(a, "s"), _id(a, "t"))
    assert hops is not None and len(hops.edges) == 1
    assert weighted is not None and len(weighted.edges) == 3
    assert math.isclose(weighted.ease_index, 0.85 * 0.90 * 0.85, rel_tol=1e-9)


def test_degree_and_closeness_are_bounded_and_ordered() -> None:
    a, g = _gateway_scenario()
    degree = degree_centrality(g)
    closeness = closeness_centrality(g)
    assert all(0.0 <= v <= 1.0 for v in degree.values())
    assert degree[_id(a, "gw")] > degree[_id(a, "net")]
    assert closeness[_id(a, "net")] > closeness[_id(a, "db")] == 0.0


def test_minimum_cut_finds_convergence_point_and_counts_disjoint_routes() -> None:
    a, g = _gateway_scenario()
    cut = minimum_cut(g)
    assert cut.feasible and cut.value == 1.0 and cut.nodes == (_id(a, "gw"),)
    # a second, independent entry path -> two vertex-disjoint routes need two cuts
    a["bypass"] = _asset("bypass")
    g2 = _graph(
        a,
        [
            ("net", "gw", NET),
            ("gw", "app1", TRUST),
            ("app1", "db", NET),
            ("net", "bypass", NET),
            ("bypass", "db", NET),
        ],
    )
    cut2 = minimum_cut(g2)
    assert cut2.value == 2.0 and len(cut2.nodes) == 2


def test_minimum_cut_reports_infeasible_when_entry_touches_target_directly() -> None:
    a = {
        "net": _asset("internet", AssetType.INTERNET),
        "db": _asset("db", AssetType.DATABASE, crown=True),
    }
    g = _graph(a, [("net", "db", NET)])
    assert not minimum_cut(g).feasible
    edge_cut = minimum_cut(g, edge_cost=lambda _u, _v: 1.0)
    assert edge_cut.feasible and edge_cut.edges == ((_id(a, "net"), _id(a, "db")),)


def test_communities_split_two_clusters() -> None:
    a = {k: _asset(k) for k in ("a1", "a2", "a3", "b1", "b2", "b3")}
    pairs = (("a1", "a2"), ("a2", "a3"), ("a3", "a1"), ("b1", "b2"), ("b2", "b3"), ("b3", "b1"))
    links = [(x, y, NET) for x, y in pairs] + [("a3", "b1", NET)]
    groups = {frozenset(g) for g in detect_communities(_graph(a, links))}
    assert groups == {
        frozenset(_id(a, k) for k in ("a1", "a2", "a3")),
        frozenset(_id(a, k) for k in ("b1", "b2", "b3")),
    }


# ---------------------------------------------------------------------------- choke points
def test_gateway_is_the_choke_point_with_evidence() -> None:
    a, g = _gateway_scenario()
    report = ChokePointEngine().analyse(g)
    assert report.routes_total == 2
    top = report.ranking[0]
    assert top.label == "gateway"
    assert top.routes_interrupted == 2 and math.isclose(top.risk_reduction, 1.0)
    assert top.targets_isolated == (_id(a, "db"),) and top.alternative_routes_remaining == 0
    assert "interrupts 2 of 2" in top.explanation and "100.0%" in top.explanation
    assert report.min_cut_labels == ("gateway",)
    assert report.greedy_plan[0].cumulative_risk_reduction == 1.0
    # the plan never contradicts the ranking: same first pick when the evidence ties
    assert report.greedy_plan[0].label == top.label
    # one app only covers half the routes: strictly worse than the gateway
    app = next(c for c in report.ranking if c.label == "app1")
    assert math.isclose(app.risk_reduction, 0.5) and app.alternative_routes_remaining == 1


def test_highest_betweenness_is_not_automatically_the_best_choke_point() -> None:
    a = {
        "net": _asset("internet", AssetType.INTERNET),
        "p": _asset("proxy"),
        "db": _asset("central-db", AssetType.DATABASE, crown=True),
        "hub": _asset("internal-hub"),
        "x": _asset("hub-sink"),
    }
    links = [("net", "p", NET), ("p", "db", NET), ("hub", "x", NET)]
    for i in range(5):
        a[f"leaf{i}"] = _asset(f"leaf{i}")
        links.append((f"leaf{i}", "hub", NET))
    g = _graph(a, links)
    between = betweenness_centrality(g)
    assert max(between, key=lambda n: between[n]) == _id(a, "hub")  # hub dominates raw betweenness
    report = ChokePointEngine().analyse(g)
    assert report.ranking[0].label == "proxy"  # ...but only the proxy lies on attack routes
    assert all(cp.label != "internal-hub" for cp in report.ranking)
    assert report.ranking[0].betweenness_rank > 1


def test_alternative_route_lowers_residual_ranking() -> None:
    a = {
        "net": _asset("internet", AssetType.INTERNET),
        "m": _asset("main"),
        "alt": _asset("alt"),
        "db": _asset("db", AssetType.DATABASE, crown=True),
    }
    g = _graph(a, [("net", "m", NET), ("m", "db", NET), ("net", "alt", NET), ("alt", "db", NET)])
    report = ChokePointEngine().analyse(g)
    nodes = [cp for cp in report.ranking if cp.candidate.kind is CandidateKind.NODE]
    assert nodes and all(math.isclose(cp.risk_reduction, 0.5) for cp in nodes)
    assert all(cp.residual_risk > 0 and cp.targets_isolated == () for cp in report.ranking)
    assert report.min_cut.value == 2.0


def test_cost_is_unknown_by_default_and_never_zero() -> None:
    _, g = _gateway_scenario()
    report = ChokePointEngine().analyse(g)
    assert not report.ranking[0].mitigation.known
    assert report.ranking[0].mitigation.additional_infra_cost_usd is None
    assert any("UNKNOWN" in note for note in report.notes)


def test_partially_unknown_cost_ranks_after_fully_known_never_as_free() -> None:
    key = ChokePointEngine._cost_key
    effort_only = MitigationEstimate(None, 60, "operator-catalog")  # cost unknown: must not read as $0
    priced = MitigationEstimate(Decimal(500), 60, "operator-catalog")
    cost_only = MitigationEstimate(Decimal(500), None, "operator-catalog")
    assert key(priced) < key(effort_only)
    assert key(priced) < key(cost_only)  # effort unknown ranks after effort known at equal cost
    assert key(effort_only) < key(MitigationEstimate(None, None, "unknown"))
    assert key(MitigationEstimate(Decimal(0), 3, "x")) < key(priced)


def test_operator_catalog_provides_cost() -> None:
    a, g = _gateway_scenario()
    gw = Candidate(CandidateKind.NODE, node=_id(a, "gw"))
    engine = ChokePointEngine(
        StaticMitigationCatalog({gw.key: MitigationEstimate(Decimal(0), 3, "operator-catalog")})
    )
    top = engine.analyse(g).ranking[0]
    assert top.mitigation.known and top.mitigation.effort_minutes == 3
    assert top.mitigation.source == "operator-catalog"


def test_edge_candidates_cover_trust_relationship_removal() -> None:
    _, g = _gateway_scenario()
    report = ChokePointEngine().analyse(g)
    label = "internet -[NETWORK_REACHABLE]-> gateway"
    top_edge = next(c for c in report.ranking if c.label == label)
    assert top_edge.candidate.kind is CandidateKind.EDGE and math.isclose(top_edge.risk_reduction, 1.0)


def test_simulate_mitigation_agrees_with_ranked_reduction() -> None:
    a, g = _gateway_scenario()
    ranked = ChokePointEngine().analyse(g).ranking[0]
    sim = simulate_mitigation(g, nodes=(_id(a, "gw"),))
    assert sim["routes_before"] == 2 and sim["routes_after"] == 0
    assert math.isclose(float(sim["risk_reduction"]), ranked.risk_reduction)
    partial = simulate_mitigation(g, nodes=(_id(a, "app1"),))
    assert partial["routes_after"] == 1 and math.isclose(float(partial["risk_reduction"]), 0.5)


def test_cve_without_exploit_evidence_does_not_change_edge_ease() -> None:
    a, _ = _gateway_scenario()
    topology = SimulatedAttackGraph(
        assets=tuple(a.values()),
        relationships=(
            AssetRelationship(source_asset_id=_id(a, "net"), target_asset_id=_id(a, "gw"), relationship_type=NET),
        ),
    )
    plain = Vulnerability(
        cve_id="CVE-2024-0001",
        title="detected only",
        severity=Criticality.HIGH,
        cvss_score=8.0,
        affected_asset_id=_id(a, "gw"),
    )
    weaponised = plain.model_copy(update={"exploit_available": True})
    assert ExposureGraph.build(topology, [plain]).edges[0].ease == 0.35
    assert math.isclose(ExposureGraph.build(topology, [weaponised]).edges[0].ease, 0.35 * 1.25)


def test_bounds_and_truncation_are_explicit() -> None:
    _, g = _gateway_scenario()
    enum = enumerate_routes(g, max_routes=1)
    assert enum.truncated and len(enum.routes) == 1
    report = ChokePointEngine(max_routes=1).analyse(g)
    assert report.routes_truncated and any("lower bounds" in n for n in report.notes)
    assert enumerate_routes(g, max_hops=2).routes == ()  # db is 3 hops from the internet


def test_no_reachable_target_is_reported_not_faked() -> None:
    a = {
        "net": _asset("internet", AssetType.INTERNET),
        "db": _asset("db", AssetType.DATABASE, crown=True),
    }
    report = ChokePointEngine().analyse(_graph(a, []))
    assert report.ranking == () and any("No entry point" in n for n in report.notes)


def test_analysis_scenarios_and_determinism() -> None:
    a, g = _gateway_scenario()
    result = analyse_exposure(g)
    db = _id(a, "db")
    assert len(result.shortest_hops[db].edges) == 3
    assert result.single_points_of_failure == (_id(a, "gw"),)
    assert result.multi_route_nodes == {_id(a, "gw"): 2}
    links = {link.target: link for link in result.critical_paths[db].links}
    assert links[_id(a, "gw")].cost_increase is None  # no alternative exists
    assert result.min_cut_value == 1.0 and result.unreachable_targets == ()
    first = [c.label for c in ChokePointEngine().analyse(g).ranking]
    assert first == [c.label for c in ChokePointEngine().analyse(g).ranking]
