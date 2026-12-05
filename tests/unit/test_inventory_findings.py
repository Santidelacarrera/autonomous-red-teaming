"""Bounded finding discovery and evidence intake never need a full inventory snapshot."""
from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.detection import (
    DetectionService,
    DetectionValidationError,
    EventBatch,
    InMemoryDetectionStore,
    TelemetryEvent,
)
from art_sim.domain.models import Asset, AssetType, Criticality, Environment, Vulnerability
from art_sim.inventory import (
    InMemoryInventoryStore,
    InventoryBundle,
    InventoryFinding,
    InventoryService,
)
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore


def asset(name: str) -> Asset:
    return Asset(name=name, asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")


def finding(owner: Asset, title: str, *, identifier: UUID | None = None) -> InventoryFinding:
    return InventoryFinding(vulnerability=Vulnerability(vulnerability_id=identifier or uuid4(),
        title=title, severity=Criticality.CRITICAL, cvss_score=9.0, affected_asset_id=owner.asset_id,
        cve_id="CVE-2026-12345"), evidence_refs=("export:existing-finding",))


@pytest.fixture
async def inventory() -> tuple[InMemoryInventoryStore, Asset, Asset, tuple[InventoryFinding, ...]]:
    store = InMemoryInventoryStore()
    first, other = asset("first"), asset("other")
    rows = (finding(first, "Literal 100%_configuration"), finding(first, "Authentication evidence"), finding(other, "Other evidence"))
    await store.merge("acme", InventoryBundle(assets=(first, other), findings=rows))
    # Identical IDs do not join an adjacent tenant's metadata into the caller's page.
    await store.merge("foreign", InventoryBundle(assets=(first,), findings=(finding(first, "Foreign confidential title", identifier=rows[0].finding_id),)))
    return store, first, other, rows


async def test_page_lookup_and_total_are_scoped_bounded_and_copied(
    inventory: tuple[InMemoryInventoryStore, Asset, Asset, tuple[InventoryFinding, ...]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, first, other, original = inventory

    async def forbidden(*args: object) -> None:
        raise AssertionError("Finding discovery must not load the inventory snapshot")

    monkeypatch.setattr(store, "snapshot", forbidden)
    rows, total = await store.findings_page("acme", asset_id=first.asset_id, limit=1)
    assert total == 2 and len(rows) == 1 and rows[0].vulnerability.affected_asset_id == first.asset_id
    next_rows, next_total = await store.findings_page("acme", asset_id=first.asset_id, limit=1, offset=1)
    assert next_total == total and {row.finding_id for row in (*rows, *next_rows)} == {row.finding_id for row in original[:2]}
    assert (await store.findings_page("acme", asset_id=first.asset_id, offset=200_000)) == ([], 2)
    assert (await store.findings_page("acme", asset_id=uuid4())) == ([], 0)
    assert (await store.findings_page("empty")) == ([], 0)
    got = await store.get_findings("acme", (original[0].finding_id, original[0].finding_id, uuid4()))
    assert list(got) == [original[0].finding_id] and got[original[0].finding_id] == original[0]
    assert got[original[0].finding_id] is not original[0]
    assert got[original[0].finding_id].vulnerability is not original[0].vulnerability
    assert (await store.get_findings("foreign", (original[1].finding_id,))) == {}
    assert await store.get_findings("acme", ()) == {}
    assert (await store.findings_page("acme", asset_id=other.asset_id))[1] == 1


@pytest.mark.parametrize("query,expected", [("100%_", 1), ("%", 1), ("_", 1), ("CONFIGURATION", 1),
    (" cve-2026-12345 ", 3), ("' OR 1=1 --", 0), ("foreign confidential", 0), ("", 3)])
async def test_search_is_literal_case_insensitive_and_tenant_scoped(
    inventory: tuple[InMemoryInventoryStore, Asset, Asset, tuple[InventoryFinding, ...]], query: str, expected: int,
) -> None:
    store, _, _, _ = inventory
    rows, total = await store.findings_page("acme", query=query)
    assert len(rows) == total == expected


@pytest.mark.parametrize("options", [{"limit": 0}, {"limit": 101}, {"limit": True}, {"offset": -1},
    {"offset": 200_001}, {"offset": True}, {"query": "x" * 129}, {"query": "private\nvalue"}, {"query": "\x7f"}])
async def test_invalid_page_arguments_fail_without_a_query(options: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        await InMemoryInventoryStore().findings_page("acme", **options)  # type: ignore[arg-type]


async def test_lookup_is_limited_to_one_intake_batch() -> None:
    with pytest.raises(ValueError, match="100 UUIDs"):
        await InMemoryInventoryStore().get_findings("acme", tuple(uuid4() for _ in range(101)))


async def test_vulnerability_intake_resolves_only_submitted_finding_ids(
    inventory: tuple[InMemoryInventoryStore, Asset, Asset, tuple[InventoryFinding, ...]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, first, other, rows = inventory
    detections = InMemoryDetectionStore()
    now = datetime.now(UTC)
    service = DetectionService(detections, store, clock=lambda: now)

    async def forbidden(*args: object) -> None:
        raise AssertionError("Vulnerability intake must not read the complete inventory")

    monkeypatch.setattr(store, "snapshot", forbidden)
    event = TelemetryEvent.model_validate({"event_id": uuid4(), "asset_id": first.asset_id, "occurred_at": now,
        "source": "approved-export", "category": "vulnerability", "vulnerability_id": rows[0].finding_id,
        "evidence_refs": ["export:critical-observation"]})
    receipt = await service.ingest("acme", EventBatch(events=(event,)), "collector")
    assert receipt.accepted == receipt.detections_created == receipt.incidents_created == 1
    before = await detections.snapshot("acme")
    bad = TelemetryEvent.model_validate({**event.model_dump(), "event_id": uuid4(), "asset_id": other.asset_id})
    with pytest.raises(DetectionValidationError, match="this asset"):
        await service.ingest("acme", EventBatch(events=(bad,)), "collector")
    missing = TelemetryEvent.model_validate({**event.model_dump(), "event_id": uuid4(), "vulnerability_id": uuid4()})
    with pytest.raises(DetectionValidationError):
        await service.ingest("acme", EventBatch(events=(missing,)), "collector")
    assert await detections.snapshot("acme") == before


@pytest.fixture
async def client(
    inventory: tuple[InMemoryInventoryStore, Asset, Asset, tuple[InventoryFinding, ...]], tmp_path: Path,
) -> AsyncGenerator[httpx.AsyncClient]:
    store, _, _, _ = inventory
    operations = SqliteOperationalStore(tmp_path / "finding-api.sqlite3")
    await operations.initialize()
    app = create_app(SimulationService(operations, ScenarioCatalog(("shadow-demo",))), ApprovalService(operations),
        HealthService({}), DevelopmentHeaderAuthenticator(enabled=True), inventory_service=InventoryService(store))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as caller:
        yield caller


async def test_api_finding_ids_round_trip_and_query_organization_cannot_override_identity(
    client: httpx.AsyncClient, inventory: tuple[InMemoryInventoryStore, Asset, Asset, tuple[InventoryFinding, ...]],
) -> None:
    _, first, _, rows = inventory
    response = await client.get("/api/v1/inventory/findings", params={"asset_id": str(first.asset_id),
        "query": "100%_", "organization_id": "foreign"}, headers={"Authorization": "Bearer development:viewer:reader#acme"})
    assert response.status_code == 200
    body = response.json()
    assert (body["total"], body["limit"], body["offset"]) == (1, 50, 0)
    item = body["items"][0]
    assert item["finding_id"] == item["vulnerability"]["vulnerability_id"] == str(rows[0].finding_id)
    assert item["evidence_refs"] == ["export:existing-finding"] and "Foreign" not in response.text
    assert (await client.get("/api/v1/inventory/findings")).status_code == 401
    assert (await client.get("/api/v1/inventory/findings", headers={"Authorization": "Bearer development:collector:source#acme"})).status_code == 403


@pytest.mark.parametrize("parameters", [{"asset_id": "not-a-uuid"}, {"query": "x" * 129}, {"limit": 101}, {"offset": 200_001}, {"query": "secret\nvalue"}])
async def test_api_rejects_invalid_lookup_without_reflecting_query(client: httpx.AsyncClient, parameters: dict[str, object]) -> None:
    response = await client.get("/api/v1/inventory/findings", params=parameters, headers={"Authorization": "Bearer development:viewer:reader#acme"})  # type: ignore[arg-type]
    assert response.status_code == 422 and "secret\nvalue" not in response.text
