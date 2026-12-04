"""Tenant-wide reporting, advisory imports and defensive HTTP error boundaries."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.billing import EntitlementService, InMemoryUsageLedger, Plan, SubscriptionRegistry
from art_sim.billing.models import Subscription
from art_sim.inventory import InMemoryInventoryStore, InventoryService
from art_sim.inventory.workload import AnalysisBusyError
from art_sim.platform.health import HealthService
from art_sim.platform.models import SimulationRun, SimulationRunStatus
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.remediation.models import VerificationStatus


def bearer(role: str = "admin", tenant: str = "acme") -> dict[str, str]:
    return {"Authorization": f"Bearer development:{role}:tester#{tenant}"}


async def client_for(tmp_path: Path) -> tuple[httpx.AsyncClient, SqliteOperationalStore, InventoryService]:
    store = SqliteOperationalStore(tmp_path / "launch.sqlite3")
    await store.initialize()
    inventory = InventoryService(InMemoryInventoryStore())
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))), ApprovalService(store),
        HealthService({}), DevelopmentHeaderAuthenticator(enabled=True), inventory_service=inventory,
    )
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test"), store, inventory


async def seed_summary(store: SqliteOperationalStore) -> None:
    # More records than a dashboard page; the foreign tenant's records must never count.
    for index in range(25):
        await store.create_run(SimulationRun(
            scenario_id="shadow-demo", graph_version="v1", workflow_version="v1",
            created_by="tester", organization_id="acme", risk_before=0 if index == 0 else None,
        ))
    for tenant, status, before, after in (
        ("acme", SimulationRunStatus.SUCCEEDED, 60, 20),
        ("acme", SimulationRunStatus.COMPLETED, 10, 30),  # a regression is not clamped to zero
        ("acme", SimulationRunStatus.FAILED, 100, 0),
        ("acme", SimulationRunStatus.SUCCEEDED, 99, None),  # unpaired is excluded
        ("other", SimulationRunStatus.SUCCEEDED, 100, 0),
    ):
        await store.create_run(SimulationRun(
            scenario_id="shadow-demo", graph_version="v1", workflow_version="v1", created_by="tester",
            organization_id=tenant, status=status, risk_before=before, risk_after=after,
            verification_status=VerificationStatus.VERIFIED,
        ))


async def test_summary_covers_all_retained_runs_and_only_paired_verified_outcomes(tmp_path: Path) -> None:
    client, store, _ = await client_for(tmp_path)
    await seed_summary(store)
    async with client:
        assert (await client.get("/api/v1/simulations/summary")).status_code == 401
        response = await client.get("/api/v1/simulations/summary", headers=bearer("viewer"))
        assert response.status_code == 200
        summary = response.json()
        assert summary["total"] == 29
        assert summary["active"] == 25
        assert summary["completed"] == 3
        assert summary["failed"] == 1
        assert summary["risk_assessed"] == 5  # a score of 0 is a measurement
        assert summary["verified_comparisons"] == 2
        assert summary["average_risk_before"] == 35
        assert summary["average_risk_after"] == 25
        assert summary["average_risk_reduction"] == 10
        assert sum(summary["status_counts"].values()) == 29
        empty = (await client.get("/api/v1/simulations/summary", headers=bearer(tenant="empty"))).json()
        assert empty["total"] == 0 and empty["average_risk_reduction"] is None
        assert (await client.get("/api/v1/simulations/summary", headers=bearer("platform_admin"))).status_code == 403


async def test_preview_writes_nothing_and_normalized_retry_preserves_generated_ids(tmp_path: Path) -> None:
    client, _, inventory = await client_for(tmp_path)
    payload = {"assets": [{"name": "web", "asset_type": "compute", "environment": "shadow", "provider": "example"}]}
    async with client:
        assert (await client.post("/api/v1/inventory/validate", headers=bearer("viewer"), json=payload)).status_code == 403
        preview = await client.post("/api/v1/inventory/validate", headers=bearer(), json=payload)
        assert preview.status_code == 200
        assert (await inventory.summary("acme"))["assets"] == 0
        normalized = preview.json()["normalized_bundle"]
        assert normalized["assets"][0]["asset_id"]
        assert preview.json()["assets_added"] == 1 and preview.json()["warnings"]
        first = await client.post("/api/v1/inventory/import", headers=bearer(), json=normalized)
        again = await client.post("/api/v1/inventory/import", headers=bearer(), json=normalized)
        assert first.status_code == again.status_code == 201
        assert first.json()["assets_added"] == 1 and again.json()["assets_added"] == 0
        updated = await client.post("/api/v1/inventory/validate", headers=bearer(), json=normalized)
        assert updated.json()["assets_updated"] == 1
        assert (await inventory.summary("other"))["assets"] == 0


async def test_preview_cannot_reference_a_foreign_tenants_asset(tmp_path: Path) -> None:
    client, _, _ = await client_for(tmp_path)
    a, b = str(uuid4()), str(uuid4())
    payload = {"assets": [{"asset_id": a, "name": "foreign", "asset_type": "compute", "environment": "shadow", "provider": "example"}]}
    async with client:
        assert (await client.post("/api/v1/inventory/import", headers=bearer(tenant="other"), json=payload)).status_code == 201
        payload["assets"][0]["asset_id"] = b
        request = {**payload, "relationships": [{"source_asset_id": a, "target_asset_id": b, "relationship_type": "ACCESS"}]}
        response = await client.post("/api/v1/inventory/validate", headers=bearer(), json=request)
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "INVENTORY_INTEGRITY"
        assert a not in response.text and b not in response.text


@pytest.mark.parametrize("value,expected", [("9" * 5000, 413), ("-1", 400), ("1, 1", 400), ("bad", 400)])
async def test_untrusted_content_length_is_bounded_without_integer_conversion_crashes(tmp_path: Path, value: str, expected: int) -> None:
    client, _, _ = await client_for(tmp_path)
    async with client:
        result = await client.get("/health", headers={"Content-Length": value})
        assert result.status_code == expected
        assert result.headers["Cache-Control"] == "no-store"
        assert result.headers["X-Request-ID"] == result.json()["error"]["request_id"]


@pytest.mark.parametrize("headers", [
    [("Authorization", "Bearer development:admin:a"), ("Authorization", "Bearer development:admin:b")],
    [("Content-Length", "0"), ("Content-Length", "1")],
    [("Content-Length", "0"), ("Transfer-Encoding", "chunked")],
])
async def test_ambiguous_identity_or_framing_headers_are_rejected(tmp_path: Path, headers: list[tuple[str, str]]) -> None:
    client, _, _ = await client_for(tmp_path)
    async with client:
        assert (await client.get("/api/v1/identity", headers=headers)).status_code == 400


async def test_unhandled_failures_have_safe_correlated_errors_and_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, store, _ = await client_for(tmp_path)

    async def broken(_: str) -> object:
        raise RuntimeError("secret-vendor-password-and-private-stack")

    monkeypatch.setattr(store, "simulation_summary", broken)
    async with client:
        result = await client.get("/api/v1/simulations/summary", headers=bearer())
        assert result.status_code == 500
        assert result.json()["error"]["code"] == "INTERNAL_ERROR"
        assert "secret-vendor" not in result.text
        assert result.headers["X-Content-Type-Options"] == "nosniff"
        assert result.headers["X-Request-ID"] == result.json()["error"]["request_id"]


async def test_analysis_overload_is_retryable_and_not_a_fake_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, inventory = await client_for(tmp_path)

    async def busy(_: str) -> dict[str, object]:
        raise AnalysisBusyError()

    monkeypatch.setattr(inventory, "exposure", busy)
    async with client:
        result = await client.get("/api/v1/inventory/exposure", headers=bearer())
        assert result.status_code == 503 and result.json()["error"]["code"] == "ANALYSIS_BUSY"
        assert result.headers["Retry-After"] == "2"


def test_future_subscription_does_not_grant_features_before_activation() -> None:
    now = datetime.now(UTC)
    service = EntitlementService(
        (Plan("team", "Team", {}, frozenset({"choke_points"})),),
        SubscriptionRegistry((Subscription("acme", "team", now + timedelta(days=1)),)),
        InMemoryUsageLedger(), clock=lambda: now,
    )
    assert not service.feature_enabled("acme", "choke_points")


async def test_economics_is_admin_only_validates_decimal_strings_and_does_not_create_runs(tmp_path: Path) -> None:
    client, store, _ = await client_for(tmp_path)
    scenario = {
        "monthly_price": "499", "infrastructure_per_customer": "20", "runs_per_customer": 100,
        "cost_per_run": "0.10", "support_hours_per_customer": "1", "support_hourly_cost": "40",
        "payment_fee_percent": "3", "payment_fee_per_customer": "0.30",
        "fixed_monthly_cost": "5000", "paying_customers": 20,
    }
    async with client:
        for role in ("viewer", "operator", "platform_admin"):
            assert (await client.post("/api/v1/billing/unit-economics", headers=bearer(role), json=scenario)).status_code == 403
        result = await client.post("/api/v1/billing/unit-economics", headers=bearer(), json=scenario)
        assert result.status_code == 200
        assert result.json()["basis"] == "operator-supplied-scenario"
        assert result.json()["break_even_customers"] == 13
        assert result.json()["simplified_contribution_ltv"] is None
        rejected = await client.post("/api/v1/billing/unit-economics", headers=bearer(), json={**scenario, "cost_per_run": True})
        assert rejected.status_code == 422 and "cost_per_run" not in rejected.text
        assert (await store.simulation_summary("acme")).total == 0
