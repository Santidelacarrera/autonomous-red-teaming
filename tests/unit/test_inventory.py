"""Inventory store, service, entitlement cap and threat-intel file source."""

from __future__ import annotations

import gzip
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from art_sim.billing import (
    EntitlementService,
    InMemoryUsageLedger,
    Metric,
    Plan,
    QuotaExceededError,
    SubscriptionRegistry,
)
from art_sim.domain.models import (
    Asset,
    AssetRelationship,
    AssetType,
    Criticality,
    Environment,
    RelationshipType,
    Vulnerability,
)
from art_sim.intel.prioritization import FindingStatus
from art_sim.inventory import (
    FileIntelSource,
    InMemoryInventoryStore,
    InventoryBundle,
    InventoryFinding,
    InventoryIntegrityError,
    InventoryService,
)


def _asset(name: str, kind: AssetType = AssetType.COMPUTE, *, jewel: bool = False, crit: Criticality = Criticality.MEDIUM) -> Asset:
    return Asset(name=name, asset_type=kind, environment=Environment.PRODUCTION, provider="aws", criticality=crit, is_crown_jewel=jewel)


def _rel(a: Asset, b: Asset, kind: RelationshipType = RelationshipType.NETWORK_REACHABLE) -> AssetRelationship:
    return AssetRelationship(source_asset_id=a.asset_id, target_asset_id=b.asset_id, relationship_type=kind)


def _finding(asset: Asset, cve: str | None, cvss: float, status: FindingStatus = FindingStatus.DETECTED, refs: tuple[str, ...] = ()) -> InventoryFinding:
    return InventoryFinding(
        vulnerability=Vulnerability(cve_id=cve, title=f"issue on {asset.name}", severity=Criticality.HIGH, cvss_score=cvss, affected_asset_id=asset.asset_id),
        status=status,
        evidence_refs=refs,
    )


@pytest.fixture
def topology() -> tuple[Asset, Asset, Asset, Asset]:
    internet = _asset("internet", AssetType.INTERNET)
    web = _asset("web", crit=Criticality.HIGH)
    side = _asset("side-service", crit=Criticality.LOW)
    db = _asset("customer-db", AssetType.DATABASE, jewel=True, crit=Criticality.CRITICAL)
    return internet, web, side, db


def _bundle(topology: tuple[Asset, Asset, Asset, Asset], findings: tuple[InventoryFinding, ...] = ()) -> InventoryBundle:
    internet, web, side, db = topology
    return InventoryBundle(
        assets=topology,
        relationships=(_rel(internet, web), _rel(web, db), _rel(internet, side)),
        findings=findings,
    )


# ------------------------------------------------------------------ bundle validation


def test_empty_bundle_and_duplicates_are_rejected(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    with pytest.raises(ValueError):
        InventoryBundle()
    with pytest.raises(ValueError, match="duplicate asset_id"):
        InventoryBundle(assets=(topology[0], topology[0]))


def test_duplicate_relationship_key_is_rejected(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    edge = AssetRelationship(
        source_asset_id=topology[0].asset_id,
        target_asset_id=topology[1].asset_id,
        relationship_type=RelationshipType.ACCESS,
    )
    with pytest.raises(ValueError, match="duplicate relationship"):
        InventoryBundle(assets=topology[:2], relationships=(edge, edge.model_copy(update={"properties": {"k": "v"}})))


def test_confirmed_finding_requires_evidence(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    with pytest.raises(ValueError, match="CONFIRMED"):
        _finding(topology[1], "CVE-2024-0001", 9.0, FindingStatus.CONFIRMED)
    assert _finding(topology[1], "CVE-2024-0001", 9.0, FindingStatus.CONFIRMED, ("bas:run-1",)).status is FindingStatus.CONFIRMED


# ------------------------------------------------------------------ store


async def test_merge_is_idempotent_and_counts_additions(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    store = InMemoryInventoryStore()
    first = await store.merge("acme", _bundle(topology))
    again = await store.merge("acme", _bundle(topology))
    assert (first.assets_added, first.relationships_added) == (4, 3)
    assert (again.assets_added, again.relationships_added, again.assets_total) == (0, 0, 4)


async def test_merge_is_atomic_when_integrity_fails(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    store = InMemoryInventoryStore()
    ghost = _asset("ghost")
    bad = InventoryBundle(assets=(topology[0],), relationships=(_rel(topology[0], ghost),))
    with pytest.raises(InventoryIntegrityError):
        await store.merge("acme", bad)
    assert await store.asset_count("acme") == 0  # nothing from the failed bundle was kept


async def test_findings_must_reference_known_assets(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    store = InMemoryInventoryStore()
    await store.merge("acme", InventoryBundle(assets=(topology[0],)))
    with pytest.raises(InventoryIntegrityError):
        await store.merge("acme", InventoryBundle(findings=(_finding(topology[1], "CVE-2024-0002", 5.0),)))


async def test_tenants_never_see_each_other(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    store = InMemoryInventoryStore()
    await store.merge("acme", _bundle(topology))
    # The same asset ids under another tenant are independent rows, not an overwrite.
    await store.merge("globex", InventoryBundle(assets=(topology[1],)))
    assert await store.asset_count("globex") == 1
    assert await store.asset_count("acme") == 4
    assert (await store.snapshot("initech")).assets == ()
    assert await store.delete_asset("globex", topology[3].asset_id) is False  # not globex's asset
    assert await store.asset_count("acme") == 4


async def test_delete_cascades_to_relationships_and_findings(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    store = InMemoryInventoryStore()
    await store.merge("acme", _bundle(topology, (_finding(topology[1], "CVE-2024-0003", 7.0),)))
    assert await store.delete_asset("acme", topology[1].asset_id) is True
    snap = await store.snapshot("acme")
    assert len(snap.assets) == 3 and len(snap.findings) == 0
    assert all(topology[1].asset_id not in (r.source_asset_id, r.target_asset_id) for r in snap.relationships)
    assert await store.delete_asset("acme", topology[1].asset_id) is False


# ------------------------------------------------------------------ prioritisation


def _write_feeds(tmp_path: Path, kev_cves: list[str], epss: dict[str, float]) -> tuple[Path, Path]:
    kev = tmp_path / "kev.json"
    kev.write_text(
        json.dumps(
            {
                "dateReleased": "2026-11-09T00:00:00.000Z",
                "vulnerabilities": [
                    {"cveID": c, "dateAdded": "2026-10-01", "knownRansomwareCampaignUse": "Unknown"} for c in kev_cves
                ],
            }
        ),
        encoding="utf-8",
    )
    rows = "\n".join(f"{c},{v},0.5" for c, v in epss.items())
    epss_file = tmp_path / "epss.csv.gz"
    epss_file.write_bytes(gzip.compress(f"#model_version:v1,score_date:2026-11-09\ncve,epss,percentile\n{rows}\n".encode()))
    return kev, epss_file


async def test_priorities_rank_by_exposure_and_explain_factors(
    tmp_path: Path, topology: tuple[Asset, Asset, Asset, Asset]
) -> None:
    _internet, web, side, _db = topology
    kev, epss = _write_feeds(tmp_path, ["CVE-2024-1111"], {"CVE-2024-1111": 0.9, "CVE-2024-2222": 0.01})
    store = InMemoryInventoryStore()
    # Same CVSS on a path asset (web) and a dead-end asset (side): web must outrank side.
    await store.merge(
        "acme",
        _bundle(topology, (_finding(web, "CVE-2024-1111", 8.0), _finding(side, "CVE-2024-2222", 8.0))),
    )
    service = InventoryService(store, FileIntelSource(kev, epss))
    result = await service.priorities("acme")
    items = result["items"]
    assert isinstance(items, list) and [i["asset_name"] for i in items] == ["web", "side-service"]
    top = items[0]
    assert top["attack_path"] > items[1]["attack_path"] == 0.0
    assert {f["name"] for f in top["factors"]} >= {"cvss", "epss", "kev"}
    assert top["missing_factors"] == ["mitigation_cost"]
    assert result["intel"]["available"] is True  # type: ignore[index]
    assert "route mass" in str(result["attack_path_basis"])


async def test_priorities_without_intel_or_topology_say_what_is_missing(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    store = InMemoryInventoryStore()
    await store.merge("acme", InventoryBundle(assets=(topology[1],), findings=(_finding(topology[1], "CVE-2024-3333", 6.0),)))
    result = await InventoryService(store).priorities("acme")
    item = result["items"][0]  # type: ignore[index]
    assert {"epss", "kev"} <= set(item["missing_factors"])
    assert result["intel"]["available"] is False  # type: ignore[index]
    assert "unavailable" in str(result["attack_path_basis"])


async def test_priorities_limit_is_bounded(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    service = InventoryService(InMemoryInventoryStore())
    for bad in (0, 201):
        with pytest.raises(ValueError):
            await service.priorities("acme", limit=bad)


# ------------------------------------------------------------------ intel source


def test_intel_source_reloads_on_change_and_keeps_last_good_on_a_bad_file(tmp_path: Path) -> None:
    kev, epss = _write_feeds(tmp_path, ["CVE-2024-1111"], {"CVE-2024-1111": 0.5})
    source = FileIntelSource(kev, epss)
    snap = source.snapshot()
    assert snap is not None and set(snap.kev) == {"CVE-2024-1111"} and "CVE-2024-1111" in snap.epss

    kev.write_text("{not json", encoding="utf-8")
    os.utime(kev, (datetime.now(UTC).timestamp() + 5, datetime.now(UTC).timestamp() + 5))
    snap = source.snapshot()
    assert snap is not None and set(snap.kev) == {"CVE-2024-1111"}  # last good data survives
    status = source.status()
    assert status["kev"]["error"] == "feed rejected: FeedError"  # type: ignore[index]
    assert status["epss"]["error"] is None  # type: ignore[index]

    _write_feeds(tmp_path, ["CVE-2024-9999"], {"CVE-2024-1111": 0.5})
    os.utime(kev, (datetime.now(UTC).timestamp() + 10, datetime.now(UTC).timestamp() + 10))
    snap = source.snapshot()
    assert snap is not None and set(snap.kev) == {"CVE-2024-9999"}
    assert source.status()["kev"]["error"] is None  # type: ignore[index]


def test_intel_source_missing_files_are_reported_not_fatal(tmp_path: Path) -> None:
    source = FileIntelSource(tmp_path / "absent.json", None)
    assert source.snapshot() is None
    assert source.status()["kev"]["error"] == "feed file is not readable"  # type: ignore[index]
    assert FileIntelSource().snapshot() is None


def test_gzip_bomb_is_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from art_sim.inventory import intel_source

    monkeypatch.setattr(intel_source, "MAX_FEED_BYTES", 1024)
    bomb = tmp_path / "epss.csv.gz"
    bomb.write_bytes(gzip.compress(b"cve,epss,percentile\n" + b"x" * 100_000))
    source = FileIntelSource(None, bomb)
    assert source.snapshot() is None
    assert source.status()["epss"]["error"] == "feed rejected: FeedError"  # type: ignore[index]


# ------------------------------------------------------------------ entitlement cap


def _plan(limit: int | None) -> tuple[Plan, ...]:
    return (Plan("p", "P", {Metric.ASSETS_MONITORED: limit}, frozenset()),)


async def test_asset_cap_refuses_an_import_that_would_exceed_it(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    entitlements = EntitlementService(_plan(3), SubscriptionRegistry(development_default_plan_id="p"), InMemoryUsageLedger())
    service = InventoryService(InMemoryInventoryStore(), entitlements=entitlements)
    with pytest.raises(QuotaExceededError):
        await service.import_bundle("acme", _bundle(topology))  # 4 assets > cap 3
    assert await service._store.asset_count("acme") == 0
    ok = InventoryBundle(assets=topology[:3])
    receipt = await service.import_bundle("acme", ok)
    assert receipt.assets_total == 3 and await entitlements.assets_monitored("acme") == 3
    # Re-sending known assets does not count twice; one new asset does.
    await service.import_bundle("acme", ok)
    with pytest.raises(QuotaExceededError):
        await service.import_bundle("acme", InventoryBundle(assets=(topology[3],)))
    # Deleting frees quota and updates the gauge.
    assert await service.delete_asset("acme", topology[0].asset_id)
    assert await entitlements.assets_monitored("acme") == 2
    await service.import_bundle("acme", InventoryBundle(assets=(topology[3],)))


async def test_billing_counts_assets_from_the_shared_store_not_a_per_replica_copy(
    topology: tuple[Asset, Asset, Asset, Asset],
) -> None:
    shared = InMemoryInventoryStore()

    def replica() -> tuple[InventoryService, EntitlementService]:
        ent = EntitlementService(_plan(None), SubscriptionRegistry(development_default_plan_id="p"), InMemoryUsageLedger())
        return InventoryService(shared, entitlements=ent), ent

    (writer, _), (_, other_ent) = replica(), replica()
    await writer.import_bundle("acme", InventoryBundle(assets=topology[:3]))
    other = await other_ent.summary("acme")  # this replica never saw the import
    assert other["assets_monitored"] == 3 and other["usage"]["assets_monitored"]["used"] == 3  # type: ignore[index]


async def test_no_subscription_denies_inventory(topology: tuple[Asset, Asset, Asset, Asset]) -> None:
    entitlements = EntitlementService(_plan(None), SubscriptionRegistry(), InMemoryUsageLedger())
    service = InventoryService(InMemoryInventoryStore(), entitlements=entitlements)
    with pytest.raises(QuotaExceededError):
        await service.import_bundle("acme", InventoryBundle(assets=(topology[0],)))


async def test_exposure_is_counted_once_per_distinct_inventory_and_needs_the_feature(
    topology: tuple[Asset, Asset, Asset, Asset],
) -> None:
    from art_sim.billing import FeatureNotInPlanError

    plans = (
        Plan("full", "Full", {Metric.EXPOSURE_ANALYSIS: 1, Metric.ASSETS_MONITORED: None}, frozenset({"choke_points"})),
        Plan("bare", "Bare", {Metric.EXPOSURE_ANALYSIS: 1, Metric.ASSETS_MONITORED: None}),
    )
    internet, web, _side, db = topology
    jewel = db.model_copy(update={"is_crown_jewel": True})
    bundle = InventoryBundle(assets=(internet, web, jewel), relationships=(_rel(internet, web), _rel(web, jewel)))

    entitlements = EntitlementService(plans, SubscriptionRegistry(development_default_plan_id="full"), InMemoryUsageLedger())
    service = InventoryService(InMemoryInventoryStore(), entitlements=entitlements)
    await service.import_bundle("acme", bundle)
    first = await service.exposure("acme")
    assert first["available"] is True
    assert (await service.exposure("acme"))["available"] is True  # same inventory: replay, not charged
    assert (await entitlements.summary("acme"))["usage"]["exposure_analysis"]["used"] == 1  # type: ignore[index]
    await service.import_bundle("acme", InventoryBundle(assets=(_asset("extra"),)))  # a changed inventory is a new analysis
    with pytest.raises(QuotaExceededError):
        await service.exposure("acme")

    bare = EntitlementService(plans, SubscriptionRegistry(development_default_plan_id="bare"), InMemoryUsageLedger())
    with pytest.raises(FeatureNotInPlanError):
        await InventoryService(InMemoryInventoryStore(), entitlements=bare).exposure("acme")
