"""Real PostgreSQL pages and targeted intake preserve tenant scope and transaction ownership."""
from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from uuid import uuid4

import asyncpg
import pytest

from art_sim.adapters import postgres_inventory as module
from art_sim.adapters.postgres_detection import PostgresDetectionStore
from art_sim.adapters.postgres_inventory import PostgresInventoryStore
from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.detection import DetectionService, EventBatch, TelemetryEvent
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.domain.models import Asset, AssetType, Criticality, Environment, Vulnerability
from art_sim.inventory import InventoryBundle, InventoryFinding

pytest_plugins = ["pg_role_plugin"]


def asset(name: str) -> Asset:
    return Asset(name=name, asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")


def finding(owner: Asset, title: str) -> InventoryFinding:
    return InventoryFinding(vulnerability=Vulnerability(title=title, severity=Criticality.CRITICAL,
        cvss_score=9.0, affected_asset_id=owner.asset_id, cve_id="CVE-2026-12345"), evidence_refs=("export:retained-finding",))


@pytest.fixture
async def pool(rls_database: tuple[str, str]) -> AsyncGenerator[asyncpg.Pool]:
    connection_pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=4)
    try:
        yield connection_pool
    finally:
        await connection_pool.close()


async def test_page_total_lookup_filters_and_tenant_ids_match_without_snapshot(pool: asyncpg.Pool, monkeypatch: pytest.MonkeyPatch) -> None:
    store = PostgresInventoryStore(pool)
    first, other = asset("first"), asset("other")
    rows = (finding(first, "Literal 100%_configuration"), finding(first, "Authentication evidence"), finding(other, "Other evidence"))
    await store.merge("acme", InventoryBundle(assets=(first, other), findings=rows))
    foreign = InventoryFinding.model_validate({**rows[0].model_dump(), "vulnerability": {
        **rows[0].vulnerability.model_dump(), "title": "Foreign confidential finding",
    }})
    await store.merge("foreign", InventoryBundle(assets=(first,), findings=(foreign,)))

    async def forbidden(*args: object) -> None:
        raise AssertionError("Finding lookup must not read the whole inventory")

    monkeypatch.setattr(store, "snapshot", forbidden)
    page, total = await store.findings_page("acme", asset_id=first.asset_id, limit=1)
    second, second_total = await store.findings_page("acme", asset_id=first.asset_id, limit=1, offset=1)
    assert total == second_total == 2 and {r.finding_id for r in (*page, *second)} == {r.finding_id for r in rows[:2]}
    assert await store.findings_page("acme", asset_id=first.asset_id, offset=200_000) == ([], 2)
    assert await store.findings_page("acme", asset_id=uuid4()) == ([], 0)
    assert await store.findings_page("empty") == ([], 0)
    for query, expected in (("%", 1), ("_", 1), ("100%_", 1), ("CONFIGURATION", 1), (" cve-2026-12345 ", 3), ("' OR true --", 0), ("foreign confidential", 0)):
        matches, count = await store.findings_page("acme", query=query)
        assert len(matches) == count == expected
    assert (await store.findings_page("acme", query=str(rows[0].finding_id)))[0] == [rows[0]]
    assert await store.get_findings("acme", (rows[0].finding_id, rows[0].finding_id, uuid4())) == {rows[0].finding_id: rows[0]}
    assert await store.get_findings("foreign", (rows[0].finding_id, rows[1].finding_id)) == {foreign.finding_id: foreign}
    assert await store.get_findings("acme", ()) == {}
    with pytest.raises(ValueError, match="100 UUIDs"):
        await store.get_findings("acme", tuple(uuid4() for _ in range(101)))


async def test_borrowed_one_connection_page_and_vulnerability_intake_do_not_deadlock(
    rls_database: tuple[str, str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool = await create_coordinator_pool(rls_database[1], min_size=1, max_size=1)
    detections = PostgresDetectionStore(pool)
    inventory = PostgresInventoryStore(pool, borrowed_connection=detections.connection_for_inventory)
    owner = asset("one-connection")
    existing = finding(owner, "Critical retained finding")
    await inventory.merge("acme", InventoryBundle(assets=(owner,), findings=(existing,)))

    async def forbidden(*args: object) -> None:
        raise AssertionError("Vulnerability intake must resolve only its submitted finding IDs")

    monkeypatch.setattr(inventory, "snapshot", forbidden)
    now = datetime.now(UTC)
    service = DetectionService(detections, inventory, clock=lambda: now)
    event = TelemetryEvent.model_validate({"event_id": uuid4(), "asset_id": owner.asset_id, "occurred_at": now,
        "source": "approved-export", "category": "vulnerability", "vulnerability_id": existing.finding_id,
        "evidence_refs": ["export:critical-observation"]})
    try:
        async with asyncio.timeout(15):
            async with detections.lock("acme"):
                assert await inventory.get_findings("acme", (existing.finding_id,)) == {existing.finding_id: existing}
                assert await inventory.findings_page("acme", asset_id=owner.asset_id) == ([existing], 1)
            receipt = await service.ingest("acme", EventBatch(events=(event,)), "collector")
            assert receipt.accepted == receipt.detections_created == receipt.incidents_created == 1
    finally:
        await pool.close()


@pytest.mark.parametrize("borrowed", [False, True])
async def test_page_and_total_share_one_snapshot_during_a_concurrent_commit(
    pool: asyncpg.Pool, monkeypatch: pytest.MonkeyPatch, borrowed: bool,
) -> None:
    # The page deliberately pauses inside its one SELECT while another connection
    # commits a second match. Its count and rows must both reflect the older snapshot.
    coordinator = PostgresDetectionStore(pool)
    store = PostgresInventoryStore(pool, borrowed_connection=coordinator.connection_for_inventory if borrowed else None)
    writer_store = PostgresInventoryStore(pool)
    owner = asset("concurrent-read")
    original, additional = finding(owner, "Original"), finding(owner, "Additional")
    await store.merge("acme", InventoryBundle(assets=(owner,), findings=(original,)))
    delayed = module._FINDINGS_PAGE.replace("WITH matches AS NOT MATERIALIZED (",
        "WITH barrier AS MATERIALIZED (SELECT pg_sleep(0.3)), matches AS NOT MATERIALIZED (")
    delayed = delayed.replace("FROM inventory_findings\n", "FROM inventory_findings CROSS JOIN barrier\n")
    monkeypatch.setattr(module, "_FINDINGS_PAGE", delayed)

    async def writer() -> None:
        await asyncio.sleep(0.05)
        await writer_store.merge("acme", InventoryBundle(findings=(additional,)))

    writing = asyncio.create_task(writer())
    try:
        async with coordinator.lock("acme"):
            rows, total = await store.findings_page("acme")
        await writing
        assert (rows, total) == ([original], 1)
        assert (await store.findings_page("acme"))[1] == 2
    finally:
        if not writing.done():
            writing.cancel()
            await asyncio.gather(writing, return_exceptions=True)


@pytest.mark.parametrize("method", ["page", "lookup"])
async def test_corrupted_finding_binding_fails_closed_without_payload_in_error(pool: asyncpg.Pool, method: str) -> None:
    store = PostgresInventoryStore(pool)
    owner = asset("binding-check")
    row = finding(owner, "Private finding title")
    await store.merge("acme", InventoryBundle(assets=(owner,), findings=(row,)))
    changed = row.model_dump(mode="json")
    changed["vulnerability"]["vulnerability_id"] = str(uuid4())
    invalid = InventoryFinding.model_validate(changed)
    async with store._connection("acme") as conn:
        await conn.execute("UPDATE inventory_findings SET payload=$1 WHERE organization_id=$2 AND finding_id=$3",
                           invalid.model_dump_json(), "acme", row.finding_id)
    with pytest.raises(DependencyUnavailableError, match="evidence is invalid") as caught:
        if method == "page":
            await store.findings_page("acme")
        else:
            await store.get_findings("acme", (row.finding_id,))
    assert "Private finding title" not in str(caught.value)
