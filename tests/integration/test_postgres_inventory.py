"""PostgreSQL inventory store against a real server, as an unprivileged role under row-level security."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from uuid import uuid4

import asyncpg
import pytest

from art_sim.adapters.postgres_inventory import PostgresInventoryStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.domain.models import (
    Asset,
    AssetRelationship,
    AssetType,
    Criticality,
    Environment,
    RelationshipType,
    Vulnerability,
)
from art_sim.inventory import (
    InventoryBundle,
    InventoryFinding,
    InventoryIntegrityError,
    InventoryService,
)
from art_sim.platform.sqlite import OperationalStoreError

pytest_plugins = ["pg_role_plugin"]


def _asset(name: str, kind: AssetType = AssetType.COMPUTE, *, jewel: bool = False) -> Asset:
    return Asset(name=name, asset_type=kind, environment=Environment.PRODUCTION, provider="aws", is_crown_jewel=jewel,
                 criticality=Criticality.CRITICAL if jewel else Criticality.MEDIUM)


def _chain() -> tuple[Asset, Asset, Asset, InventoryBundle]:
    net, web, db = _asset("internet", AssetType.INTERNET), _asset("web"), _asset("db", AssetType.DATABASE, jewel=True)
    finding = InventoryFinding(
        vulnerability=Vulnerability(cve_id="CVE-2024-5555", title="rce", severity=Criticality.CRITICAL, cvss_score=9.0, affected_asset_id=web.asset_id)
    )
    rels = (
        AssetRelationship(source_asset_id=net.asset_id, target_asset_id=web.asset_id, relationship_type=RelationshipType.NETWORK_REACHABLE),
        AssetRelationship(source_asset_id=web.asset_id, target_asset_id=db.asset_id, relationship_type=RelationshipType.ACCESS),
    )
    return net, web, db, InventoryBundle(assets=(net, web, db), relationships=rels, findings=(finding,))


@pytest.fixture
async def store(rls_database: tuple[str, str]) -> AsyncGenerator[PostgresInventoryStore]:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=4)
    try:
        yield PostgresInventoryStore(pool)
    finally:
        await pool.close()


async def test_round_trip_and_idempotent_merge(store: PostgresInventoryStore) -> None:
    *_, bundle = _chain()
    await store.health_check()
    first = await store.merge("acme", bundle)
    again = await store.merge("acme", bundle)
    assert (first.assets_added, first.relationships_added, first.findings_added) == (3, 2, 1)
    assert (again.assets_added, again.relationships_added, again.findings_added) == (0, 0, 0)
    snap = await store.snapshot("acme")
    assert (len(snap.assets), len(snap.relationships), len(snap.findings)) == (3, 2, 1)
    assert {a.name for a in snap.assets} == {"internet", "web", "db"}
    assert await store.asset_count("acme") == 3


async def test_composite_foreign_keys_reject_dangling_references_atomically(store: PostgresInventoryStore) -> None:
    net, web, _, _ = _chain()
    ghost = _asset("ghost")
    bad = InventoryBundle(
        assets=(net,),
        relationships=(AssetRelationship(source_asset_id=net.asset_id, target_asset_id=ghost.asset_id, relationship_type=RelationshipType.ACCESS),),
    )
    with pytest.raises(InventoryIntegrityError):
        await store.merge("acme", bad)
    assert await store.asset_count("acme") == 0  # the valid asset in the same bundle was rolled back
    # A tenant cannot attach a finding to ANOTHER tenant's asset, even knowing its UUID.
    await store.merge("globex", InventoryBundle(assets=(web,)))
    cross = InventoryBundle(
        findings=(InventoryFinding(vulnerability=Vulnerability(title="x", severity=Criticality.LOW, cvss_score=1.0, affected_asset_id=web.asset_id)),)
    )
    with pytest.raises(InventoryIntegrityError):
        await store.merge("acme", cross)


async def test_tenants_are_isolated_even_with_identical_asset_ids(store: PostgresInventoryStore) -> None:
    _, web, db, bundle = _chain()
    await store.merge("acme", bundle)
    await store.merge("globex", InventoryBundle(assets=(web,)))  # same UUID, other tenant: its own row
    assert await store.asset_count("globex") == 1 and await store.asset_count("acme") == 3
    assert (await store.snapshot("initech")).assets == ()
    assert await store.delete_asset("globex", db.asset_id) is False
    assert await store.delete_asset("globex", web.asset_id) is True
    assert await store.asset_count("acme") == 3  # acme's identically-numbered asset untouched


async def test_delete_cascades_inside_the_organization(store: PostgresInventoryStore) -> None:
    _, web, _, bundle = _chain()
    await store.merge("acme", bundle)
    assert await store.delete_asset("acme", web.asset_id) is True
    snap = await store.snapshot("acme")
    assert (len(snap.assets), len(snap.relationships), len(snap.findings)) == (2, 0, 0)
    assert await store.delete_asset("acme", web.asset_id) is False


async def test_the_database_blocks_an_unscoped_or_foreign_reader(rls_database: tuple[str, str], store: PostgresInventoryStore) -> None:
    *_, bundle = _chain()
    await store.merge("acme", bundle)
    unscoped = await asyncpg.connect(rls_database[1])  # the app's own credentials, no scope declared
    try:
        for table in ("inventory_assets", "inventory_relationships", "inventory_findings"):
            assert await unscoped.fetchval(f"SELECT count(*) FROM {table}") == 0  # nosec B608 - constants
        async with unscoped.transaction():
            await unscoped.execute("SELECT set_config('app.scope','tenant',true), set_config('app.organization_id','globex',true)")
            assert await unscoped.fetchval("SELECT count(*) FROM inventory_assets") == 0
            with pytest.raises(asyncpg.PostgresError):  # WITH CHECK: cannot write into another tenant
                await unscoped.execute(
                    "INSERT INTO inventory_assets (organization_id, asset_id, payload) VALUES ('acme', gen_random_uuid(), '{}')"
                )
    finally:
        await unscoped.close()


async def test_a_pool_without_the_coordinator_scope_fails_readiness(rls_database: tuple[str, str]) -> None:
    pool = await asyncpg.create_pool(rls_database[1], min_size=1, max_size=1)
    assert pool is not None
    try:
        with pytest.raises(OperationalStoreError, match="coordinator scope"):
            await PostgresInventoryStore(pool).health_check()
    finally:
        await pool.close()


async def test_concurrent_imports_for_one_tenant_converge(store: PostgresInventoryStore) -> None:
    *_, bundle = _chain()
    results = await asyncio.gather(*(store.merge("acme", bundle) for _ in range(6)))
    assert sum(r.assets_added for r in results) == 3  # exactly one writer inserted each asset
    assert await store.asset_count("acme") == 3


async def test_service_prioritises_from_the_durable_store(store: PostgresInventoryStore) -> None:
    *_, bundle = _chain()
    service = InventoryService(store)
    await service.import_bundle("acme", bundle)
    result = await service.priorities("acme")
    assert service.durable is True
    assert result["items"][0]["cve_id"] == "CVE-2024-5555"  # type: ignore[index]
    assert result["items"][0]["attack_path"] > 0  # type: ignore[index]
    assert (await service.priorities("globex"))["items"] == []
    assert uuid4()  # ids are random per run, so the test never depends on fixed values


async def test_counts_and_existing_asset_count_match_the_snapshot_and_stay_scoped(store: PostgresInventoryStore) -> None:
    net, web, _db, bundle = _chain()
    await store.merge("acme", bundle)
    assert await store.counts("acme") == (3, 2, 1)
    assert await store.counts("other") == (0, 0, 0)
    assert await store.count_existing_assets("acme", (net.asset_id, web.asset_id, uuid4())) == 2
    assert await store.count_existing_assets("other", (net.asset_id,)) == 0
    assert await store.count_existing_assets("acme", ()) == 0


async def test_counts_and_existence_checks_are_scoped_to_the_organization_and_can_use_its_key(
    store: PostgresInventoryStore,
) -> None:
    _, web, _, bundle = _chain()
    await store.merge("acme", bundle)
    await store.merge("globex", InventoryBundle(assets=(web,)))  # same asset id in another tenant
    assert await store.counts("acme") == (3, 2, 1) and await store.counts("globex") == (1, 0, 0)
    assert await store.count_existing_assets("globex", (web.asset_id, uuid4())) == 1
    assert await store.count_existing_assets("initech", (web.asset_id,)) == 0
    assert (await store.merge("acme", bundle)).assets_total == 3  # merge totals are per organization too

    async with store._pool.acquire() as conn, conn.transaction():
        await conn.execute("SET LOCAL enable_seqscan = off")
        plan = " ".join(
            row[0] for row in await conn.fetch("EXPLAIN SELECT payload FROM inventory_assets WHERE organization_id = $1", "acme")
        )
    assert "inventory_assets_pkey" in plan
