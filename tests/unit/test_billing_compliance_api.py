"""HTTP contract of billing and compliance: admin-only, tenant-scoped, quota-enforced, honest."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import (
    ApprovalService,
    ComplianceService,
    ExposureService,
    ScenarioCatalog,
    SimulationService,
)
from art_sim.billing import (
    EntitlementService,
    InMemoryUsageLedger,
    Metric,
    Plan,
    Subscription,
    SubscriptionRegistry,
)
from art_sim.compliance import ComplianceEngine, FilesystemInspector
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.config import SecuritySettings
from art_sim.worker.fixtures import shadow_scenario_catalog

REPO = Path(__file__).resolve().parents[2]
OWNER = {"Authorization": "Bearer development:operator:alice#org-a"}
ADMIN_A = {"Authorization": "Bearer development:admin:root#org-a"}
ADMIN_B = {"Authorization": "Bearer development:admin:root#org-b"}
ADMIN_C = {"Authorization": "Bearer development:admin:root#org-c"}
PLATFORM_ADMIN = {"Authorization": "Bearer development:admin:root#platform"}
OWNER_C = {"Authorization": "Bearer development:operator:carol#org-c"}
VIEWER = {"Authorization": "Bearer development:viewer:bob#org-a"}
PLATFORM = {"Authorization": "Bearer development:platform_admin:ops#platform"}
_FEATURES = frozenset({"choke_points"})


async def _healthy() -> None:
    """Deterministic readiness dependency."""


async def _client(tmp_path: Path, *, billing: bool = True, compliance: bool = True) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "bc.sqlite3")
    await store.initialize()
    scenarios = shadow_scenario_catalog()
    anchor = datetime(2026, 1, 1, tzinfo=UTC)
    entitlements = EntitlementService(
        (
            Plan("tiny", "Tiny", {Metric.SIMULATION_RUN: 2, Metric.EXPOSURE_ANALYSIS: 1}, _FEATURES),
            Plan("big", "Big", {Metric.SIMULATION_RUN: None, Metric.EXPOSURE_ANALYSIS: None}, _FEATURES),
            Plan("bare", "Bare", {Metric.SIMULATION_RUN: None, Metric.EXPOSURE_ANALYSIS: None}),
        ),
        SubscriptionRegistry(
            [
                Subscription("org-a", "tiny", anchor),
                Subscription("org-b", "big", anchor),
                Subscription("org-c", "bare", anchor),
            ]
        ),
        InMemoryUsageLedger(),
    )
    app = create_app(
        SimulationService(store, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=SecuritySettings(platform_organization_id="platform"),
        exposure_service=ExposureService(scenarios),
        entitlements=entitlements if billing else None,
        compliance_service=ComplianceService(ComplianceEngine(FilesystemInspector(REPO))) if compliance else None,
    )
    return TestClient(app)


def _create(client: TestClient, headers: dict[str, str]):  # type: ignore[no-untyped-def]
    return client.post("/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-hybrid-chain"})


async def test_quota_is_enforced_with_402_and_replayed_creates_are_not_charged(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    key = {**OWNER, "Idempotency-Key": "same-key-1234"}
    first = _create(client, key)
    replay = _create(client, key)  # idempotent replay: same run, must not consume quota
    assert first.status_code == replay.status_code == 202
    assert first.json()["run_id"] == replay.json()["run_id"]
    assert _create(client, OWNER).status_code == 202  # second distinct run: quota now at 2/2
    blocked = _create(client, OWNER)
    assert blocked.status_code == 402
    assert blocked.json()["error"]["code"] == "QUOTA_EXCEEDED"
    usage = client.get("/api/v1/billing/usage", headers=ADMIN_A).json()
    assert usage["usage"]["simulation_run"] == {"used": 2, "limit": 2, "remaining": 0}


async def test_batch_that_exceeds_quota_is_refused_before_creating_anything(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    response = client.post(
        "/api/v1/simulations/batch",
        headers={**OWNER, "Idempotency-Key": "batch-key-1234"},
        json={"scenario_ids": ["shadow-hybrid-chain"], "count": 3},
    )
    assert response.status_code == 402
    assert client.get("/api/v1/billing/usage", headers=ADMIN_A).json()["usage"]["simulation_run"]["used"] == 0


def _batch(client: TestClient, key: str, count: int):  # type: ignore[no-untyped-def]
    return client.post(
        "/api/v1/simulations/batch",
        headers={**OWNER, "Idempotency-Key": key},
        json={"scenario_ids": ["shadow-hybrid-chain"], "count": count},
    )


def _used(client: TestClient) -> int:
    return int(client.get("/api/v1/billing/usage", headers=ADMIN_A).json()["usage"]["simulation_run"]["used"])


async def test_replay_at_full_quota_returns_the_original_run_and_is_not_metered_again(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    key = {**OWNER, "Idempotency-Key": "replay-key-1234"}
    first = _create(client, key)
    assert _create(client, OWNER).status_code == 202  # quota now 2/2
    assert _create(client, OWNER).status_code == 402  # a genuinely new run is refused
    replay = _create(client, key)
    assert replay.status_code == 202 and replay.json()["run_id"] == first.json()["run_id"]
    assert replay.json()["created"] is False
    assert _used(client) == 2


async def test_batch_replay_at_full_quota_is_not_refused_or_metered_again(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    first = _batch(client, "batch-replay-1234", 2)  # fills the 2-run quota
    assert first.status_code == 202
    assert _create(client, OWNER).status_code == 402
    replay = _batch(client, "batch-replay-1234", 2)
    assert replay.status_code == 202
    assert [i["run_id"] for i in replay.json()["items"]] == [i["run_id"] for i in first.json()["items"]]
    assert _used(client) == 2
    assert _batch(client, "batch-other-12345", 1).status_code == 402  # a new batch is still refused


async def test_concurrent_creates_at_limit_minus_one_admit_exactly_one(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    assert _create(client, OWNER).status_code == 202  # 1/2: one slot left
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=client.app), base_url="http://t") as http:
        results = await asyncio.gather(
            *(http.post("/api/v1/simulations", headers=OWNER, json={"scenario_id": "shadow-hybrid-chain"}) for _ in range(5))
        )
    assert sorted(r.status_code for r in results) == [202, 402, 402, 402, 402]
    assert _used(client) == 2


async def test_concurrent_batches_at_limit_minus_one_admit_at_most_the_remaining_quota(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    assert _create(client, OWNER).status_code == 202  # 1/2
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=client.app), base_url="http://t") as http:
        results = await asyncio.gather(
            *(
                http.post(
                    "/api/v1/simulations/batch",
                    headers={**OWNER, "Idempotency-Key": f"batch-race-{i}-1234"},
                    json={"scenario_ids": ["shadow-hybrid-chain"], "count": 1},
                )
                for i in range(5)
            )
        )
    assert sorted(r.status_code for r in results) == [202, 402, 402, 402, 402]
    assert _used(client) == 2


async def test_exposure_analysis_is_metered_once_per_run(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    run_id = _create(client, OWNER).json()["run_id"]
    for _ in range(3):  # re-opening the tab must not burn the 1-analysis quota
        assert client.get(f"/api/v1/simulations/{run_id}/exposure", headers=OWNER).status_code == 200
    other = _create(client, OWNER).json()["run_id"]
    blocked = client.get(f"/api/v1/simulations/{other}/exposure", headers=OWNER)
    assert blocked.status_code == 402 and blocked.json()["error"]["code"] == "QUOTA_EXCEEDED"


async def test_billing_usage_is_admin_only_tenant_scoped_and_labels_unknown_price(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    _create(client, OWNER)
    assert client.get("/api/v1/billing/usage").status_code == 401
    assert client.get("/api/v1/billing/usage", headers=VIEWER).status_code == 403
    assert client.get("/api/v1/billing/usage", headers=OWNER).status_code == 403
    a = client.get("/api/v1/billing/usage", headers=ADMIN_A).json()
    b = client.get("/api/v1/billing/usage", headers=ADMIN_B).json()
    assert a["subscription"]["plan_id"] == "tiny" and a["usage"]["simulation_run"]["used"] == 1
    assert b["subscription"]["plan_id"] == "big" and b["usage"]["simulation_run"]["used"] == 0
    assert a["invoice_preview"]["amount"] is None  # no price configured: unknown, never 0
    assert any("unknown, not zero" in line for line in a["invoice_preview"]["basis"])
    assert a["ledger_durable"] is False


async def test_billing_and_compliance_unconfigured_answer_409(tmp_path: Path) -> None:
    client = await _client(tmp_path, billing=False, compliance=False)
    for path, headers in (("/api/v1/billing/usage", ADMIN_A), ("/api/v1/compliance/report", PLATFORM)):
        response = client.get(path, headers=headers)
        assert response.status_code == 409 and response.json()["error"]["code"] == "RESULT_NOT_AVAILABLE"
    # with billing disabled nothing is metered or blocked
    assert _create(client, OWNER).status_code == 202


async def test_compliance_report_contract(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    assert client.get("/api/v1/compliance/report").status_code == 401
    assert client.get("/api/v1/compliance/report", headers=OWNER).status_code == 403
    body = client.get("/api/v1/compliance/report?framework=soc2-tsc", headers=PLATFORM).json()
    assert body["data_source"] == "repository-artifacts+operator-attestations"
    assert {c["framework"] for c in body["controls"]} == {"soc2-tsc"}
    assert any("not an audit opinion" in d for d in body["disclaimers"])
    assert body["test_results_supplied"] is False
    statuses = {c["control_id"]: c["status"] for c in body["controls"]}
    assert statuses["CC7.4"] == "out_of_platform_scope" and statuses["CC6.7"] == "partial_evidence"
    assert client.get("/api/v1/compliance/report?framework=nope", headers=PLATFORM).status_code == 422
    assert client.get("/api/v1/compliance/report?format=docx", headers=PLATFORM).status_code == 422
    md = client.get("/api/v1/compliance/report?format=markdown", headers=PLATFORM).json()
    assert md["format"] == "markdown" and md["content"].startswith("# Control evidence report")


async def test_features_not_in_the_plan_answer_402_without_consuming_quota(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    run_id = _create(client, OWNER_C).json()["run_id"]
    blocked = client.get(f"/api/v1/simulations/{run_id}/exposure", headers=OWNER_C)
    assert blocked.status_code == 402 and blocked.json()["error"]["code"] == "FEATURE_NOT_IN_PLAN"
    usage = client.get("/api/v1/billing/usage", headers=ADMIN_C).json()
    assert usage["usage"]["exposure_analysis"]["used"] == 0


async def test_batch_replay_is_not_counted_or_audited_again(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    org_b = {"Authorization": "Bearer development:operator:bea#org-b"}
    body = {"scenario_ids": ["shadow-hybrid-chain"], "count": 2}
    headers = {**org_b, "Idempotency-Key": "batch-replay-1234"}
    first = client.post("/api/v1/simulations/batch", headers=headers, json=body)
    replay = client.post("/api/v1/simulations/batch", headers=headers, json=body)
    assert first.status_code == replay.status_code == 202
    assert first.json()["items"] == replay.json()["items"]
    status = client.get("/api/v1/security/status", headers=PLATFORM_ADMIN).json()
    assert status["metrics"]["simulation_created_total"] == 2  # the replay created nothing new
    assert "metrics" not in client.get("/api/v1/security/status", headers=ADMIN_B).json()  # tenant admins never see global counters
