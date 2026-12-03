"""CPU bounds of the exposure analysis: step budget, work thresholds and the service timeout."""

from __future__ import annotations

import time
from itertools import pairwise, permutations
from uuid import UUID

import pytest
from test_exposure import NET, _asset, _gateway_scenario, _graph

from art_sim.domain.models import Asset, AssetType, Criticality, RelationshipType, Vulnerability
from art_sim.exposure import ChokePointEngine, ExposureGraph, analyse_exposure, enumerate_routes
from art_sim.exposure import algorithms as algorithms_module
from art_sim.exposure import choke_points as choke_points_module
from art_sim.exposure.serialize import exposure_dict
from art_sim.intel.prioritization import Finding, FindingStatus, prioritize
from art_sim.inventory import InMemoryInventoryStore, InventoryService
from art_sim.inventory import service as service_module


def _dense_unreachable(n: int = 12):  # type: ignore[no-untyped-def]
    """internet -> complete digraph of n nodes; the crown jewel has no inbound edge."""
    a = {f"n{i}": _asset(f"n{i}") for i in range(n)}
    a["net"] = _asset("internet", AssetType.INTERNET)
    a["db"] = _asset("db", AssetType.DATABASE, crown=True)
    links = [("net", "n0", NET), *((x, y, NET) for x, y in permutations([f"n{i}" for i in range(n)], 2))]
    return _graph(a, links)


def test_step_budget_stops_a_dense_graph_with_no_reachable_target() -> None:
    g = _dense_unreachable()
    start = time.monotonic()
    enum = enumerate_routes(g)  # default budget; unbounded this would walk ~10^8 simple paths
    assert time.monotonic() - start < 15
    assert enum.routes == () and enum.truncated and enum.steps_exhausted
    small = enumerate_routes(g, max_steps=1_000)
    assert small.steps_exhausted


def test_engine_reports_step_budget_instead_of_claiming_no_routes_are_possible() -> None:
    report = ChokePointEngine().analyse(_dense_unreachable())
    assert report.routes_truncated
    assert any("step budget" in n for n in report.notes)


def test_small_graph_is_not_truncated_by_the_step_budget() -> None:
    _, g = _gateway_scenario()
    enum = enumerate_routes(g)
    assert not enum.truncated and not enum.steps_exhausted and len(enum.routes) == 2


def test_large_graph_skips_quadratic_analyses_and_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    _, g = _gateway_scenario()
    full = analyse_exposure(g)
    assert full.skipped == () and full.betweenness and full.communities
    monkeypatch.setattr(algorithms_module, "QUADRATIC_MAX_WORK", 10)
    skipped = analyse_exposure(g)
    assert "betweenness" in skipped.skipped and "communities" in skipped.skipped
    assert skipped.betweenness == {} and skipped.communities == () and skipped.degree
    report = ChokePointEngine().analyse(g)
    assert "betweenness" in report.skipped and any("betweenness" in n for n in report.notes)
    assert report.ranking  # route-based ranking still produced
    body = exposure_dict(g, report, skipped)
    assert "betweenness" in body["skipped"]


def test_ranking_is_skipped_above_the_candidate_route_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    _, g = _gateway_scenario()
    monkeypatch.setattr(choke_points_module, "MAX_RANKING_WORK", 1)
    report = ChokePointEngine().analyse(g)
    assert "ranking" in report.skipped and report.ranking == () and report.greedy_plan == ()
    assert report.routes_total == 2 and report.min_cut.feasible


def test_small_graph_output_has_no_skipped_key() -> None:
    _, g = _gateway_scenario()
    assert "skipped" not in exposure_dict(g, ChokePointEngine().analyse(g), analyse_exposure(g))


async def test_exposure_timeout_returns_the_cannot_run_explanation(monkeypatch: pytest.MonkeyPatch) -> None:
    service = InventoryService(InMemoryInventoryStore())
    monkeypatch.setattr(service_module, "ANALYSIS_TIMEOUT_SECONDS", 0.05)

    def slow_analyse(snap: object, digest: str) -> dict[str, object]:
        time.sleep(0.5)
        return {"available": True}

    monkeypatch.setattr(service, "_analyse", slow_analyse)
    result = await service.exposure("acme")
    assert result["available"] is False and "time budget" in str(result["reason"])


async def test_priorities_timeout_falls_back_to_ranking_without_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    service = InventoryService(InMemoryInventoryStore())
    real_rank = service._rank

    def slow_rank(*args: object) -> dict[str, object]:
        if len(args) == 4:  # the attack-path attempt
            time.sleep(0.5)
        return real_rank(*args)  # type: ignore[arg-type]

    monkeypatch.setattr(service_module, "ANALYSIS_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(service, "_rank", slow_rank)
    result = await service.priorities("acme")
    assert "time budget" in str(result["attack_path_basis"])


def _cluster_sorted_before_real_path() -> ExposureGraph:
    """internet -> {dense cluster (sorted first), real -> db}; only the second branch reaches the target."""
    ids = {f"n{i}": UUID(int=i) for i in range(1, 13)} | {"real": UUID(int=0xFF), "net": UUID(int=0x1000), "db": UUID(int=0x2000)}
    assets = {name: _asset(name).model_copy(update={"asset_id": uid}) for name, uid in ids.items()}
    assets["net"] = _asset("internet", AssetType.INTERNET).model_copy(update={"asset_id": ids["net"]})
    assets["db"] = _asset("db", AssetType.DATABASE, crown=True).model_copy(update={"asset_id": ids["db"]})
    cluster = [f"n{i}" for i in range(1, 13)]
    links = [("net", "n1", NET), ("net", "real", NET), ("real", "db", NET), *((x, y, NET) for x, y in permutations(cluster, 2))]
    return _graph(assets, links)


def test_exhausted_budget_with_no_routes_is_unknown_exposure_not_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    g = _cluster_sorted_before_real_path()
    from art_sim.exposure.paths import enumerate_routes as real
    monkeypatch.setattr(choke_points_module, "enumerate_routes", lambda graph, **kw: real(graph, max_steps=1_000, **kw))
    report = ChokePointEngine().analyse(g)
    assert report.routes_total == 0 and report.routes_truncated
    assert "routes" in report.skipped
    assert not any("No entry point reaches" in n for n in report.notes)
    assert any("Exposure is unknown" in n for n in report.notes)
    # downstream consumers see "unavailable", not an empty/zero share
    shares, lower_bound = choke_points_module.route_mass_share(g)
    assert shares is None and lower_bound
    body = exposure_dict(g, report, analyse_exposure(g))
    assert "routes" in body["skipped"]


def _chain(hops: int) -> tuple[dict[str, Asset], list[tuple[str, str, RelationshipType]]]:
    """internet -> c1 -> ... -> db with exactly ``hops`` edges."""
    a = {f"c{i}": _asset(f"c{i}") for i in range(1, hops)}
    a["net"], a["db"] = _asset("internet", AssetType.INTERNET), _asset("db", AssetType.DATABASE, crown=True)
    names = ["net", *(f"c{i}" for i in range(1, hops)), "db"]
    return a, [(x, y, NET) for x, y in pairwise(names)]


def test_route_beyond_the_hop_bound_is_unknown_exposure_not_zero() -> None:
    a, links = _chain(9)  # 9 hops > default bound of 8
    g = _graph(a, links)
    enum = enumerate_routes(g)
    assert enum.routes == () and enum.truncated and not enum.steps_exhausted and enum.exposure_unknown
    shares, lower_bound = choke_points_module.route_mass_share(g)
    assert shares is None and lower_bound
    report = ChokePointEngine().analyse(g)
    assert "routes" in report.skipped and not any("No entry point reaches" in n for n in report.notes)
    vuln = Vulnerability(cve_id="CVE-2024-0001", title="x", severity=Criticality.HIGH, cvss_score=8.0,
                         affected_asset_id=a["c1"].asset_id)
    finding = Finding(vuln, FindingStatus.DETECTED)
    ranked = prioritize([finding], {x.asset_id: x for x in a.values()}, path_share=shares)[0]
    assert "attack_path" in ranked.missing_factors
    # a chain that fits the bound is still measured, not unknown
    ok_a, ok_links = _chain(8)
    ok = choke_points_module.route_mass_share(_graph(ok_a, ok_links))[0]
    assert ok is not None and ok[ok_a["db"].asset_id] == 1.0


def test_hop_bound_prunes_only_branches_that_could_reach_a_target() -> None:
    a = {"net": _asset("internet", AssetType.INTERNET), "db": _asset("db", AssetType.DATABASE, crown=True)}
    a |= {f"d{i}": _asset(f"d{i}") for i in range(1, 12)}  # long dead-end chain, never reaches the target
    names = ["net", *(f"d{i}" for i in range(1, 12))]
    g = _graph(a, [(x, y, NET) for x, y in pairwise(names)])
    enum = enumerate_routes(g)
    assert enum.routes == () and not enum.truncated  # genuinely no route: still reported as "none"


def test_isolation_is_not_claimed_when_a_longer_bypass_exists_beyond_the_hop_bound() -> None:
    a = {"net": _asset("internet", AssetType.INTERNET), "short": _asset("short"), "db": _asset("db", AssetType.DATABASE, crown=True)}
    a |= {f"b{i}": _asset(f"b{i}") for i in range(1, 10)}
    bypass = ["net", *(f"b{i}" for i in range(1, 10)), "db"]  # 10 hops
    links = [("net", "short", NET), ("short", "db", NET), *((x, y, NET) for x, y in pairwise(bypass))]
    g = _graph(a, links)
    report = ChokePointEngine().analyse(g)
    assert report.routes_total == 1 and report.routes_truncated and any("lower bounds" in n for n in report.notes)
    short = next(cp for cp in report.ranking if cp.label == "short" and cp.candidate.node is not None)
    assert short.risk_reduction == 1.0  # of the routes seen...
    assert short.targets_isolated == () and short.targets_still_reachable == (a["db"].asset_id,)
    assert "Fully isolates" not in short.explanation
    # control: without the bypass the same fix does isolate the target
    plain = ChokePointEngine().analyse(_graph(a, links[:2]))
    assert next(cp for cp in plain.ranking if cp.label == "short").targets_isolated == (a["db"].asset_id,)


def test_isolation_is_not_claimed_when_a_path_runs_through_another_crown_jewel() -> None:
    # Route enumeration stops at every crown jewel, so E -> T1 -> X -> T2 is never listed even when complete.
    a = {"net": _asset("internet", AssetType.INTERNET), "e": _asset("e"), "c": _asset("c"), "x": _asset("x"),
         "t1": _asset("t1", AssetType.DATABASE, crown=True), "t2": _asset("t2", AssetType.DATABASE, crown=True)}
    links = [("net", "e", NET), ("e", "t1", NET), ("t1", "x", NET), ("x", "t2", NET), ("e", "c", NET), ("c", "t2", NET)]
    report = ChokePointEngine().analyse(_graph(a, links))
    assert not report.routes_truncated
    c = next(cp for cp in report.ranking if cp.label == "c" and cp.candidate.node is not None)
    assert c.targets_isolated == () and a["t2"].asset_id in c.targets_still_reachable


def test_genuinely_unreachable_target_still_reports_no_exposure() -> None:
    a = {"net": _asset("internet", AssetType.INTERNET), "web": _asset("web"), "db": _asset("db", AssetType.DATABASE, crown=True)}
    report = ChokePointEngine().analyse(_graph(a, [("net", "web", NET)]))
    assert report.skipped == () and any("No entry point reaches" in n for n in report.notes)
