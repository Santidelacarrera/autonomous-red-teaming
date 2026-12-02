"""Round 6: the inventory exposure path must not 500 above 1,000 assets nor run entries x targets searches."""

from __future__ import annotations

import time
from itertools import pairwise

import pytest
from test_exposure import NET, _asset, _graph

from art_sim.domain.models import Asset, AssetRelationship, AssetType
from art_sim.exposure import algorithms as algorithms_module
from art_sim.exposure import analyse_exposure
from art_sim.exposure import analysis as analysis_module
from art_sim.inventory import InMemoryInventoryStore, InventoryService
from art_sim.inventory import service as service_module
from art_sim.inventory.models import InventoryBundle


async def test_inventory_above_the_fixture_cap_still_analyses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_module, "ANALYSIS_TIMEOUT_SECONDS", 120.0)  # the per-node sweeps are slow under CI load
    store = InMemoryInventoryStore()
    net = _asset("internet", AssetType.INTERNET)
    chain = [_asset(f"hop{i}") for i in range(3)]
    db = _asset("db", AssetType.DATABASE, crown=True)
    filler = [_asset(f"filler{i}") for i in range(996)]  # 1,001 assets > SimulatedAttackGraph's 1,000
    assets: list[Asset] = [net, *chain, db, *filler]
    for i in range(0, len(assets), 100):
        await store.merge("acme", InventoryBundle(assets=tuple(assets[i : i + 100])))
    path = [net, *chain, db]
    rels = tuple(
        AssetRelationship(source_asset_id=a.asset_id, target_asset_id=b.asset_id, relationship_type=NET)
        for a, b in pairwise(path)
    )
    await store.merge("acme", InventoryBundle(relationships=rels))
    service = InventoryService(store)

    exposure = await service.exposure("acme")
    assert exposure["available"] is True
    priorities = await service.priorities("acme")
    assert priorities["assets"] == 1_001 and "unavailable" not in str(priorities["attack_path_basis"])


def _fan(n: int = 40):  # type: ignore[no-untyped-def]
    """n internet entries -> one hub -> n crown jewels."""
    a = {f"e{i}": _asset(f"e{i}", AssetType.INTERNET) for i in range(n)}
    a["hub"] = _asset("hub")
    a.update({f"t{i}": _asset(f"t{i}", AssetType.DATABASE, crown=True) for i in range(n)})
    links = [(f"e{i}", "hub", NET) for i in range(n)] + [("hub", f"t{i}", NET) for i in range(n)]
    return _graph(a, links)


def test_path_search_work_is_not_entries_times_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    g = _fan()
    calls = {"single": 0, "bfs": 0}

    def count(name: str, fn):  # type: ignore[no-untyped-def]
        def wrapper(*args, **kwargs):  # type: ignore[no-untyped-def]
            calls[name] += 1
            return fn(*args, **kwargs)

        return wrapper

    for name in ("bfs_shortest_path", "weighted_shortest_path"):
        monkeypatch.setattr(algorithms_module, name, count("single", getattr(algorithms_module, name)))
    monkeypatch.setattr(analysis_module, "multi_source_bfs", count("bfs", algorithms_module.multi_source_bfs))
    start = time.monotonic()
    result = analyse_exposure(g)
    assert time.monotonic() - start < 10
    assert len(result.shortest_hops) == len(result.weighted_paths) == len(result.critical_paths) == 40
    assert calls == {"single": 0, "bfs": 1}


def test_critical_paths_are_skipped_above_the_work_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    g = _fan(3)
    assert analyse_exposure(g).critical_paths
    monkeypatch.setattr(algorithms_module, "QUADRATIC_MAX_WORK", 10)
    result = analyse_exposure(g)
    assert result.critical_paths == {} and "critical_paths" in result.skipped
    assert len(result.weighted_paths) == 3  # the cheap best-path answers are still produced
