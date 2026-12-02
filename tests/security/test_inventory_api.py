"""HTTP boundary of the tenant inventory: authorization, tenant isolation, bounds and audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.billing import (
    EntitlementService,
    InMemoryUsageLedger,
    Metric,
    Plan,
    SubscriptionRegistry,
)
from art_sim.inventory import InMemoryInventoryStore, InventoryLimitError, InventoryService
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import OperationalStoreError, SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink, SecurityEventType


def bearer(role: str, subject: str, tenant: str) -> dict[str, str]:
    return {"Authorization": f"Bearer development:{role}:{subject}#{tenant}"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


def _payload() -> dict[str, Any]:
    internet, web, db = str(uuid4()), str(uuid4()), str(uuid4())

    def asset(asset_id: str, name: str, kind: str, **extra: Any) -> dict[str, Any]:
        return {"asset_id": asset_id, "name": name, "asset_type": kind, "environment": "production", "provider": "aws", **extra}

    return {
        "assets": [
            asset(internet, "internet", "internet"),
            asset(web, "web", "compute", criticality="high"),
            asset(db, "db", "database", criticality="critical", is_crown_jewel=True),
        ],
        "relationships": [
            {"source_asset_id": internet, "target_asset_id": web, "relationship_type": "NETWORK_REACHABLE"},
            {"source_asset_id": web, "target_asset_id": db, "relationship_type": "ACCESS"},
        ],
        "findings": [
            {
                "vulnerability": {
                    "vulnerability_id": str(uuid4()),
                    "cve_id": "CVE-2024-4242",
                    "title": "remote code execution",
                    "severity": "critical",
                    "cvss_score": 9.8,
                    "affected_asset_id": web,
                }
            }
        ],
    }


@pytest.fixture
async def api(tmp_path: Path) -> Any:
    store = SqliteOperationalStore(tmp_path / "inv.sqlite3")
    await store.initialize()
    audit = InMemorySecurityAuditSink()
    entitlements = EntitlementService(
        (Plan("p", "P", {Metric.ASSETS_MONITORED: 5, Metric.EXPOSURE_ANALYSIS: None}, frozenset({"choke_points"})),),
        SubscriptionRegistry(development_default_plan_id="p"),
        InMemoryUsageLedger(),
    )
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_audit=audit,
        inventory_service=InventoryService(InMemoryInventoryStore(), entitlements=entitlements),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t.invalid") as client:
        client.audit = audit  # type: ignore[attr-defined]
        yield client


async def test_operator_imports_and_reads_ranked_priorities(api: httpx.AsyncClient) -> None:
    sent = await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=_payload())
    assert sent.status_code == 201
    assert sent.json()["assets_total"] == 3 and sent.json()["findings_added"] == 1

    summary = await api.get("/api/v1/inventory", headers=bearer("viewer", "v", "acme"))
    assert summary.status_code == 200 and summary.json()["assets"] == 3
    assert summary.json()["durable"] is False

    priorities = await api.get("/api/v1/inventory/priorities", headers=bearer("viewer", "v", "acme"))
    assert priorities.status_code == 200
    item = priorities.json()["items"][0]
    assert item["cve_id"] == "CVE-2024-4242" and item["risk"] > 0 and item["attack_path"] > 0
    assert "mitigation_cost" in item["missing_factors"]

    events = [e.event_type for e in await api.audit.recent(200, organization_id="acme")]  # type: ignore[attr-defined]
    assert SecurityEventType.INVENTORY_CHANGED in events


async def test_viewer_cannot_write_and_anonymous_cannot_read(api: httpx.AsyncClient) -> None:
    assert (await api.post("/api/v1/inventory/import", headers=bearer("viewer", "v", "acme"), json=_payload())).status_code == 403
    assert (await api.delete(f"/api/v1/inventory/assets/{uuid4()}", headers=bearer("viewer", "v", "acme"))).status_code == 403
    assert (await api.get("/api/v1/inventory")).status_code == 401
    assert (await api.get("/api/v1/inventory/priorities")).status_code == 401
    assert (await api.post("/api/v1/inventory/import", json=_payload())).status_code == 401


async def test_tenants_cannot_read_or_delete_each_others_inventory(api: httpx.AsyncClient) -> None:
    body = _payload()
    assert (await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=body)).status_code == 201

    other = await api.get("/api/v1/inventory", headers=bearer("viewer", "v", "globex"))
    assert other.json()["assets"] == 0
    assert (await api.get("/api/v1/inventory/priorities", headers=bearer("viewer", "v", "globex"))).json()["items"] == []
    victim_asset = body["assets"][1]["asset_id"]
    assert (await api.delete(f"/api/v1/inventory/assets/{victim_asset}", headers=bearer("operator", "op", "globex"))).status_code == 404
    assert (await api.get("/api/v1/inventory", headers=bearer("viewer", "v", "acme"))).json()["assets"] == 3
    # Another tenant importing the same asset ids creates its own rows; acme is unaffected.
    assert (await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "globex"), json=body)).status_code == 201
    assert (await api.get("/api/v1/inventory", headers=bearer("viewer", "v", "acme"))).json()["assets"] == 3


async def test_organization_cannot_be_chosen_from_the_body(api: httpx.AsyncClient) -> None:
    body = _payload() | {"organization_id": "globex"}
    rejected = await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=body)
    assert rejected.status_code == 422  # unknown field: the tenant only ever comes from the token


async def test_dangling_references_are_a_422_and_change_nothing(api: httpx.AsyncClient) -> None:
    body = _payload()
    body["relationships"][0]["target_asset_id"] = str(uuid4())
    bad = await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=body)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "INVENTORY_INTEGRITY"
    assert (await api.get("/api/v1/inventory", headers=bearer("viewer", "v", "acme"))).json()["assets"] == 0


async def test_duplicate_relationship_in_one_bundle_is_a_422(api: httpx.AsyncClient) -> None:
    body = _payload()
    body["relationships"].append({**body["relationships"][0], "properties": {"note": "dup"}})
    bad = await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=body)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "INVALID_REQUEST"


async def test_plan_cap_is_enforced_with_a_generic_402(api: httpx.AsyncClient) -> None:
    body = _payload()
    extra = [
        {"asset_id": str(uuid4()), "name": f"extra-{i}", "asset_type": "compute", "environment": "production", "provider": "aws"}
        for i in range(3)
    ]
    body["assets"] += extra  # 6 > cap of 5
    refused = await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=body)
    assert refused.status_code == 402 and refused.json()["error"]["code"] == "QUOTA_EXCEEDED"


async def test_bounds_and_malformed_input_are_rejected(api: httpx.AsyncClient) -> None:
    op = bearer("operator", "op", "acme")
    assert (await api.post("/api/v1/inventory/import", headers=op, json={})).status_code == 422
    too_many = {"assets": [{"name": f"a{i}", "asset_type": "compute", "environment": "production", "provider": "x"} for i in range(101)]}
    assert (await api.post("/api/v1/inventory/import", headers=op, json=too_many)).status_code in (413, 422)
    bad_cve = _payload()
    bad_cve["findings"][0]["vulnerability"]["cve_id"] = "CVE-1; DROP TABLE"
    assert (await api.post("/api/v1/inventory/import", headers=op, json=bad_cve)).status_code == 422
    for limit in ("0", "201", "abc"):
        assert (await api.get(f"/api/v1/inventory/priorities?limit={limit}", headers=bearer("viewer", "v", "acme"))).status_code == 422
    assert (await api.delete("/api/v1/inventory/assets/not-a-uuid", headers=op)).status_code == 422


async def test_delete_removes_the_asset_and_dependents(api: httpx.AsyncClient) -> None:
    body = _payload()
    await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=body)
    web = body["assets"][1]["asset_id"]
    assert (await api.delete(f"/api/v1/inventory/assets/{web}", headers=bearer("operator", "op", "acme"))).status_code == 204
    summary = (await api.get("/api/v1/inventory", headers=bearer("viewer", "v", "acme"))).json()
    assert (summary["assets"], summary["relationships"], summary["findings"]) == (2, 0, 0)
    assert (await api.delete(f"/api/v1/inventory/assets/{web}", headers=bearer("operator", "op", "acme"))).status_code == 404


async def test_exposure_analyses_the_callers_own_topology_only(api: httpx.AsyncClient) -> None:
    body = _payload()
    await api.post("/api/v1/inventory/import", headers=bearer("operator", "op", "acme"), json=body)
    result = await api.get("/api/v1/inventory/exposure", headers=bearer("viewer", "v", "acme"))
    assert result.status_code == 200
    data = result.json()
    assert data["available"] is True and data["data_source"] == "tenant-inventory"
    assert data["graph_version"].startswith("inventory-") and data["routes_total"] >= 1
    top = data["choke_points"][0]
    assert top["label"] == "web" and top["risk_reduction"] > 0  # the only intermediate on internet -> web -> db
    # Another tenant sees nothing of it, and an anonymous caller is refused.
    other = (await api.get("/api/v1/inventory/exposure", headers=bearer("viewer", "v", "globex"))).json()
    assert other["available"] is False
    assert (await api.get("/api/v1/inventory/exposure")).status_code == 401


async def test_exposure_says_why_it_cannot_run_instead_of_returning_an_empty_analysis(api: httpx.AsyncClient) -> None:
    viewer, operator = bearer("viewer", "v", "acme"), bearer("operator", "op", "acme")
    assert "no relationships" in (await api.get("/api/v1/inventory/exposure", headers=viewer)).json()["reason"]
    body = _payload()
    no_jewel = {**body, "assets": [{**a, "is_crown_jewel": False} for a in body["assets"]]}
    await api.post("/api/v1/inventory/import", headers=operator, json=no_jewel)
    assert "crown jewel" in (await api.get("/api/v1/inventory/exposure", headers=viewer)).json()["reason"]
    no_entry = {"assets": [a for a in body["assets"] if a["asset_type"] != "internet"], "relationships": body["relationships"][1:]}
    other = bearer("operator", "op2", "initech")
    await api.post("/api/v1/inventory/import", headers=other, json={**no_entry, "assets": [{**a, "is_crown_jewel": a["asset_type"] == "database"} for a in no_entry["assets"]]})
    assert "internet entry point" in (await api.get("/api/v1/inventory/exposure", headers=bearer("viewer", "v", "initech"))).json()["reason"]


async def test_store_failures_are_503_not_a_run_conflict_and_size_limits_are_422(
    api: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    op = bearer("operator", "op", "acme")

    async def broken(*_: Any, **__: Any) -> Any:
        raise OperationalStoreError("Inventory could not be written")

    async def full(*_: Any, **__: Any) -> Any:
        raise InventoryLimitError("the organization inventory size bound would be exceeded")

    monkeypatch.setattr(InMemoryInventoryStore, "merge", broken)
    monkeypatch.setattr(InMemoryInventoryStore, "delete_asset", broken)
    imported = await api.post("/api/v1/inventory/import", headers=op, json=_payload())
    assert imported.status_code == 503 and imported.json()["error"]["code"] == "INVENTORY_STORE_UNAVAILABLE"
    deleted = await api.delete(f"/api/v1/inventory/assets/{uuid4()}", headers=op)
    assert deleted.status_code == 503 and deleted.json()["error"]["code"] == "INVENTORY_STORE_UNAVAILABLE"

    monkeypatch.setattr(InMemoryInventoryStore, "merge", full)
    limited = await api.post("/api/v1/inventory/import", headers=op, json=_payload())
    assert limited.status_code == 422 and limited.json()["error"]["code"] == "INVENTORY_SIZE_LIMIT"
