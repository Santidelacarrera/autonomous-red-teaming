"""The graph endpoint: the tenant's own topology, typed edges, finding counts, bounds and isolation."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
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
    InMemoryInventoryStore,
    InventoryBundle,
    InventoryFinding,
    InventoryService,
)
from art_sim.inventory import service as inventory_service_module
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.worker.fixtures import shadow_scenario_catalog

VIEWER = {"Authorization": "Bearer development:viewer:vera#acme"}
OPERATOR = {"Authorization": "Bearer development:operator:alice#acme"}
OTHER = {"Authorization": "Bearer development:viewer:mallory#globex"}


def _asset(name: str, kind: AssetType = AssetType.COMPUTE, jewel: bool = False) -> Asset:
    return Asset(name=name, asset_type=kind, environment=Environment.PRODUCTION, provider="aws",
                 criticality=Criticality.HIGH if jewel else Criticality.MEDIUM, is_crown_jewel=jewel)


def _bundle() -> InventoryBundle:
    net, web, db = _asset("internet", AssetType.INTERNET), _asset("web"), _asset("db", AssetType.DATABASE, jewel=True)
    finding = InventoryFinding(vulnerability=Vulnerability(
        cve_id="CVE-2021-44228", title="log4j", severity=Criticality.HIGH, cvss_score=9.8, affected_asset_id=web.asset_id))
    rels = (
        AssetRelationship(source_asset_id=net.asset_id, target_asset_id=web.asset_id, relationship_type=RelationshipType.EXPOSES),
        AssetRelationship(source_asset_id=web.asset_id, target_asset_id=db.asset_id, relationship_type=RelationshipType.TRUSTS),
    )
    return InventoryBundle(assets=(net, web, db), relationships=rels, findings=(finding,))


async def _client(tmp_path: Path) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "graph.sqlite3")
    await store.initialize()
    scenarios = shadow_scenario_catalog()
    service = InventoryService(InMemoryInventoryStore())
    app = create_app(
        SimulationService(store, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
        ApprovalService(store), HealthService({}), DevelopmentHeaderAuthenticator(enabled=True), inventory_service=service,
    )
    client = TestClient(app)
    assert client.post("/api/v1/inventory/import", headers=OPERATOR, json=_bundle().model_dump(mode="json")).status_code == 201
    return client


async def test_graph_returns_the_tenants_topology_with_entry_jewel_and_finding_counts(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    body = client.get("/api/v1/inventory/graph", headers=VIEWER).json()
    nodes = {n["name"]: n for n in body["nodes"]}
    assert body["data_source"] == "tenant-inventory" and body["truncated"] is False
    assert nodes["internet"]["entry"] is True and nodes["db"]["crown_jewel"] is True
    assert nodes["web"]["findings"] == 1 and nodes["db"]["findings"] == 0
    ids = {n["id"]: n["name"] for n in body["nodes"]}
    assert sorted((ids[e["source"]], ids[e["target"]], e["type"]) for e in body["edges"]) == [
        ("internet", "web", "EXPOSES"), ("web", "db", "TRUSTS")]


async def test_graph_is_tenant_scoped_and_authenticated(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    assert client.get("/api/v1/inventory/graph", headers=OTHER).json()["nodes"] == []
    assert client.get("/api/v1/inventory/graph").status_code == 401


async def test_graph_is_bounded_and_says_so(tmp_path: Path, monkeypatch: object) -> None:
    client = await _client(tmp_path)
    monkeypatch.setattr(inventory_service_module, "GRAPH_MAX_NODES", 2)  # type: ignore[attr-defined]
    body = client.get("/api/v1/inventory/graph", headers=VIEWER).json()
    assert len(body["nodes"]) == 2 and body["truncated"] is True
    shown = {n["id"] for n in body["nodes"]}
    assert all(e["source"] in shown and e["target"] in shown for e in body["edges"])  # no dangling edges
