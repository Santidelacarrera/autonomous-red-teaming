"""CPU bounds of the exposure analysis: step budget, work thresholds and the service timeout."""

from __future__ import annotations

import time
from itertools import permutations
from uuid import UUID

import pytest
from test_exposure import NET, _asset, _gateway_scenario, _graph

from art_sim.domain.models import AssetType
from art_sim.exposure import ChokePointEngine, ExposureGraph, analyse_exposure, enumerate_routes
from art_sim.exposure import algorithms as algorithms_module
from art_sim.exposure import choke_points as choke_points_module
from art_sim.exposure.serialize import exposure_dict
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


def test_genuinely_unreachable_target_still_reports_no_exposure() -> None:
    a = {"net": _asset("internet", AssetType.INTERNET), "web": _asset("web"), "db": _asset("db", AssetType.DATABASE, crown=True)}
    report = ChokePointEngine().analyse(_graph(a, [("net", "web", NET)]))
    assert report.skipped == () and any("No entry point reaches" in n for n in report.notes)
