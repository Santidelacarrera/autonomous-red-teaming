"""Inventory summary and import pre-check use counts, never a whole-inventory snapshot."""

from __future__ import annotations

from typing import Any

import pytest

from art_sim.billing import (
    EntitlementService,
    InMemoryUsageLedger,
    Metric,
    Plan,
    QuotaExceededError,
    SubscriptionRegistry,
)
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle, InventoryService


def _asset(name: str) -> Asset:
    return Asset(name=name, asset_type=AssetType.COMPUTE, environment=Environment.PRODUCTION, provider="aws")


class _NoSnapshotStore(InMemoryInventoryStore):
    async def snapshot(self, organization_id: str) -> Any:
        raise AssertionError("the whole inventory must not be loaded here")


async def test_summary_uses_counts_not_a_snapshot() -> None:
    store = _NoSnapshotStore()
    service = InventoryService(store)
    await service.import_bundle("acme", InventoryBundle(assets=(_asset("a"), _asset("b"))))
    summary = await service.summary("acme")
    assert (summary["assets"], summary["relationships"], summary["findings"]) == (2, 0, 0)
    assert (await service.summary("other"))["assets"] == 0


async def test_import_precheck_counts_only_new_assets_without_a_snapshot() -> None:
    plans = (Plan("p", "P", {Metric.ASSETS_MONITORED: 3}, frozenset()),)
    ent = EntitlementService(plans, SubscriptionRegistry(development_default_plan_id="p"), InMemoryUsageLedger())
    service = InventoryService(_NoSnapshotStore(), entitlements=ent)
    a, b, c, d = (_asset(n) for n in "abcd")
    await service.import_bundle("acme", InventoryBundle(assets=(a, b)))
    # One existing + one new -> 3 assets: inside the cap. Re-sending an existing asset adds nothing.
    await service.import_bundle("acme", InventoryBundle(assets=(a, b, c)))
    await service.import_bundle("acme", InventoryBundle(assets=(a, b, c)))
    with pytest.raises(QuotaExceededError):
        await service.import_bundle("acme", InventoryBundle(assets=(a, d)))
    assert await service.summary("acme") == {**(await service.summary("acme")), "assets": 3}


async def test_count_existing_assets_is_tenant_scoped() -> None:
    store = InMemoryInventoryStore()
    a, b = _asset("a"), _asset("b")
    await store.merge("acme", InventoryBundle(assets=(a,)))
    await store.merge("globex", InventoryBundle(assets=(b,)))
    ids = (a.asset_id, b.asset_id)
    assert await store.count_existing_assets("acme", ids) == 1
    assert await store.count_existing_assets("globex", ids) == 1
    assert await store.count_existing_assets("acme", ()) == 0
