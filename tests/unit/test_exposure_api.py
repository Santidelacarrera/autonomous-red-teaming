"""HTTP contract of the exposure endpoint: content, honesty labels and tenant isolation."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import (
    ApprovalService,
    ExposureService,
    ScenarioCatalog,
    SimulationService,
)
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.worker.fixtures import shadow_scenario_catalog


async def _healthy() -> None:
    """Deterministic readiness dependency."""


async def _client(tmp_path: Path, *, with_exposure: bool = True) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "exposure.sqlite3")
    await store.initialize()
    scenarios = shadow_scenario_catalog()
    app = create_app(
        SimulationService(store, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        exposure_service=ExposureService(scenarios) if with_exposure else None,
    )
    return TestClient(app)


def _create(client: TestClient, headers: dict[str, str], scenario: str = "shadow-hybrid-chain") -> str:
    response = client.post("/api/v1/simulations", headers=headers, json={"scenario_id": scenario})
    assert response.status_code == 202
    return str(response.json()["run_id"])


async def test_exposure_reports_choke_points_with_honesty_labels(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    headers = {"Authorization": "Bearer development:viewer:bob"}
    operator = {"Authorization": "Bearer development:operator:alice"}
    run_id = _create(client, operator)
    response = client.get(f"/api/v1/simulations/{run_id}/exposure", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["data_source"] == "shadow-scenario-fixture"
    assert "not a probability" in body["methodology"]
    assert body["routes_total"] == 1 and body["routes_truncated"] is False
    top = body["choke_points"][0]
    assert top["risk_reduction"] == 1.0 and top["routes_interrupted"] == 1
    # no cost catalog is configured: cost and time are explicit nulls, never zero
    assert top["mitigation"]["additional_infra_cost_usd"] is None
    assert top["mitigation"]["effort_minutes"] is None
    assert body["min_cut"]["feasible"] is True and body["min_cut"]["size"] == 1.0
    assert any("UNKNOWN" in note for note in body["notes"])


async def test_exposure_requires_authentication(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    run_id = _create(client, {"Authorization": "Bearer development:operator:alice"})
    assert client.get(f"/api/v1/simulations/{run_id}/exposure").status_code == 401


async def test_exposure_without_service_is_unavailable(tmp_path: Path) -> None:
    client = await _client(tmp_path, with_exposure=False)
    headers = {"Authorization": "Bearer development:operator:alice"}
    run_id = _create(client, headers)
    response = client.get(f"/api/v1/simulations/{run_id}/exposure", headers=headers)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "RESULT_NOT_AVAILABLE"


async def test_exposure_is_tenant_isolated(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    owner = {"Authorization": "Bearer development:operator:alice#org-a"}
    intruder = {"Authorization": "Bearer development:admin:mallory#org-b"}
    run_id = _create(client, owner)
    assert client.get(f"/api/v1/simulations/{run_id}/exposure", headers=owner).status_code == 200
    denied = client.get(f"/api/v1/simulations/{run_id}/exposure", headers=intruder)
    unknown = client.get(
        "/api/v1/simulations/00000000-0000-4000-8000-00000000dead/exposure", headers=intruder
    )
    assert denied.status_code == unknown.status_code == 404  # indistinguishable: no enumeration
    assert denied.json()["error"]["code"] == unknown.json()["error"]["code"]
