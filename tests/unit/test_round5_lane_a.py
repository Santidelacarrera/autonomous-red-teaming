"""Regression tests for the round-5 review fixes: inventory cap, exposure metering, mesh audit, auth, retries."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from art_sim.adapters.jsonl_audit_sink import JsonlDurableSecurityAuditSink
from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.billing import EntitlementService, InMemoryUsageLedger, Metric, Plan, QuotaExceededError, SubscriptionRegistry
from art_sim.domain.models import Asset, AssetRelationship, AssetType, Environment, RelationshipType
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle, InventoryService
from art_sim.inventory.models import PlanAssetLimitError
from art_sim.mesh.lab import LAB_ASSET, lab_orchestrator
from art_sim.mesh.service import MeshService
from art_sim.mesh.store import InMemoryMeshStore
from art_sim.platform.health import HealthService
from art_sim.platform.models import SimulationRunStatus
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.remediation.models import ApprovalStatus
from art_sim.security.audit import (
    AuditRetentionPolicy,
    InMemorySecurityAuditSink,
    SecurityAuditEvent,
    SecurityEventType,
)
from art_sim.security.config import SecuritySettings
from art_sim.worker.broker import BrokerHealth, BrokerProvider
from art_sim.worker.dispatcher import BrokerSimulationDispatcher
from art_sim.worker.jobs import SimulationJobV1
from art_sim.worker.retry import RetryPolicy, TransientAdapterError

OPERATOR = {"Authorization": "Bearer development:operator:alice#org-a"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


def _asset(name: str, kind: AssetType = AssetType.COMPUTE, *, jewel: bool = False) -> Asset:
    return Asset(name=name, asset_type=kind, environment=Environment.PRODUCTION, provider="aws", is_crown_jewel=jewel)


def _rel(a: Asset, b: Asset) -> AssetRelationship:
    return AssetRelationship(source_asset_id=a.asset_id, target_asset_id=b.asset_id, relationship_type=RelationshipType.NETWORK_REACHABLE)


# ---------------------------------------------------------------- 1. plan asset cap inside the store write


async def test_store_enforces_the_plan_cap_on_the_in_transaction_count() -> None:
    store = InMemoryInventoryStore()
    await store.merge("acme", InventoryBundle(assets=tuple(_asset(f"a{i}") for i in range(3))), max_assets=4)
    with pytest.raises(PlanAssetLimitError):
        await store.merge("acme", InventoryBundle(assets=(_asset("x"), _asset("y"))), max_assets=4)
    assert await store.asset_count("acme") == 3  # rolled back


async def test_service_maps_a_store_side_plan_violation_to_the_quota_error() -> None:
    class _RacyStore(InMemoryInventoryStore):  # the snapshot looked fine, but a concurrent import filled the plan first
        async def snapshot(self, organization_id: str) -> Any:
            snap = await super().snapshot(organization_id)
            await super().merge(organization_id, InventoryBundle(assets=(_asset("rival1"), _asset("rival2"))))
            return snap

    plans = (Plan("p", "P", {Metric.ASSETS_MONITORED: 2}, frozenset()),)
    ent = EntitlementService(plans, SubscriptionRegistry(development_default_plan_id="p"), InMemoryUsageLedger())
    service = InventoryService(_RacyStore(), entitlements=ent)
    with pytest.raises(QuotaExceededError):
        await service.import_bundle("acme", InventoryBundle(assets=(_asset("mine"),)))


# ---------------------------------------------------------------- 2. exposure: entitlement before the analysis


async def test_exposure_over_quota_never_starts_the_analysis(monkeypatch: pytest.MonkeyPatch) -> None:
    plans = (Plan("full", "Full", {Metric.EXPOSURE_ANALYSIS: 1, Metric.ASSETS_MONITORED: None}, frozenset({"choke_points"})),)
    ent = EntitlementService(plans, SubscriptionRegistry(development_default_plan_id="full"), InMemoryUsageLedger())
    service = InventoryService(InMemoryInventoryStore(), entitlements=ent)
    net, web, db = _asset("internet", AssetType.INTERNET), _asset("web"), _asset("db", jewel=True)
    await service.import_bundle("acme", InventoryBundle(assets=(net, web, db), relationships=(_rel(net, web), _rel(web, db))))
    calls: list[str] = []
    real = service._analyse

    def spy(snap: Any, digest: str) -> dict[str, object]:
        calls.append(digest)
        return real(snap, digest)

    monkeypatch.setattr(service, "_analyse", spy)
    assert (await service.exposure("acme"))["available"] is True
    assert (await service.exposure("acme"))["available"] is True  # replay of the charged event: served even over quota
    assert len(calls) == 2
    await service.import_bundle("acme", InventoryBundle(assets=(_asset("extra"),)))  # new digest, quota exhausted
    with pytest.raises(QuotaExceededError):
        await service.exposure("acme")
    assert len(calls) == 2  # the engine was not started


# ---------------------------------------------------------------- shared API harness


async def _app(
    tmp_path: Path, *, dispatcher: Any = None, mesh: bool = False
) -> tuple[TestClient, InMemorySecurityAuditSink, SqliteOperationalStore]:
    store = SqliteOperationalStore(tmp_path / "r5.sqlite3")
    await store.initialize()
    audit = InMemorySecurityAuditSink()
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",)), dispatcher=dispatcher),
        ApprovalService(store, dispatcher),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=SecuritySettings(platform_organization_id="platform"),
        security_audit=audit,
        mesh_service=MeshService(InMemoryMeshStore(), lab_orchestrator) if mesh else None,
    )
    return TestClient(app), audit, store


# ---------------------------------------------------------------- 3. mesh refusal is audited as denied


async def test_refused_mesh_approval_is_denied_not_succeeded(tmp_path: Path) -> None:
    client, audit, _ = await _app(tmp_path, mesh=True)
    scan = client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json()
    tls = next(i for i in scan["incidents"] if i["finding"]["rule_id"] == "LAB-TLS")
    wrong = client.post(f"/api/v1/mesh/incidents/{tls['incident_id']}/approve", headers=OPERATOR, json={"artifact_sha256": "0" * 64})
    assert wrong.status_code == 409
    approved = [e for e in await audit.recent(limit=200) if e.event_type is SecurityEventType.MESH_APPROVED]
    assert [e.result for e in approved] == ["denied"]


# ---------------------------------------------------------------- 4. the address bucket is spent by failures only


async def test_valid_tokens_are_not_capped_by_the_per_address_bucket(tmp_path: Path) -> None:
    client, _, _ = await _app(tmp_path)
    assert {client.get("/api/v1/scenarios", headers=OPERATOR).status_code for _ in range(61)} == {200}
    bad = [client.get("/api/v1/scenarios", headers={"Authorization": "Bearer nope"}).status_code for _ in range(62)]
    assert bad[0] == 401 and bad[-1] == 429  # brute force is still throttled


# ---------------------------------------------------------------- 5. X-Request-ID is ASCII-only


async def test_non_ascii_request_id_is_replaced_and_the_run_is_accepted(tmp_path: Path) -> None:
    client, _, _ = await _app(tmp_path)
    resp = client.post("/api/v1/simulations", headers={**OPERATOR, "X-Request-ID": "é"}, json={"scenario_id": "shadow-demo"})
    assert resp.status_code == 202
    assert resp.headers["X-Request-ID"].isascii()


async def test_job_correlation_id_falls_back_to_the_run_id_for_a_foreign_request_id(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "job.sqlite3")
    await store.initialize()
    run, _ = await SimulationService(store, ScenarioCatalog(("shadow-demo",))).create("shadow-demo", "alice", request_id="é")
    assert SimulationJobV1.for_run(run, 1).correlation_id == str(run.run_id)


# ---------------------------------------------------------------- 6. approval retry after a broker outage


class _FlakyTransport:
    provider: ClassVar[BrokerProvider] = BrokerProvider.REDIS_STREAMS

    def __init__(self) -> None:
        self.fail = False
        self.published: set[str] = set()

    async def publish(self, job: SimulationJobV1, deduplication_key: str) -> bool:
        if self.fail:
            raise TransientAdapterError("broker down")
        new = deduplication_key not in self.published
        self.published.add(deduplication_key)
        return new

    async def publish_cancellation(self, run_id: UUID, correlation_id: str) -> bool:
        return True

    async def health_check(self) -> BrokerHealth:
        return BrokerHealth(provider=self.provider, ready=True)

    async def close(self) -> None:
        return None


async def test_approval_is_retryable_after_the_dispatch_failed(tmp_path: Path) -> None:
    store = SqliteOperationalStore(tmp_path / "r5.sqlite3")
    await store.initialize()
    transport = _FlakyTransport()
    dispatcher = BrokerSimulationDispatcher(store, transport, retry_policy=RetryPolicy(max_attempts=1))
    client, _, _ = await _app(tmp_path, dispatcher=dispatcher)  # same sqlite file as `store`
    run_id = UUID(client.post("/api/v1/simulations", headers=OPERATOR, json={"scenario_id": "shadow-demo"}).json()["run_id"])
    claim = await store.acquire_execution(run_id, "w", uuid4())
    assert claim is not None
    await store.mark_waiting_approval(run_id, "w", claim.fencing_token)
    transport.published.clear()
    transport.fail = True
    body = {"decision": "approved", "reason": "Reviewed the simulated countermeasure evidence."}
    url = f"/api/v1/simulations/{run_id}/approval"
    assert client.post(url, headers=OPERATOR, json=body).status_code == 503
    run = await store.get_run(run_id)
    assert run.status is SimulationRunStatus.RESUMING and run.approval_status is ApprovalStatus.APPROVED
    transport.fail = False
    assert client.post(url, headers=OPERATOR, json=body).status_code == 200
    assert len(transport.published) == 1
    other = {"Authorization": "Bearer development:operator:carol#org-a"}
    assert client.post(url, headers=other, json=body).status_code == 409  # a different actor cannot ride the retry


# ---------------------------------------------------------------- 7. audit tail read


def _line(i: int, org: str) -> str:
    event = SecurityAuditEvent(
        event_type=SecurityEventType.AUTHENTICATION_SUCCESS, subject=f"u{i}", organization_id=org, request_id=f"r{i}", result="succeeded"
    )
    return json.dumps(event.model_dump(mode="json"), separators=(",", ":"))  # legacy bare-event line, accepted by the reader


async def test_recent_reads_the_newest_events_of_a_large_file(tmp_path: Path) -> None:
    path = tmp_path / "audit" / "events.jsonl"
    sink = JsonlDurableSecurityAuditSink(path, AuditRetentionPolicy(retention_days=365, archive_after_days=90))
    # ~3 MB: many read blocks; every 50th line belongs to the quiet tenant; the last line is torn.
    lines = [_line(i, "quiet" if i % 50 == 0 else "busy") for i in range(15_000)]
    path.write_text("\n".join(lines) + '\n{"torn":', encoding="utf-8")
    assert path.stat().st_size > 1_000_000
    newest = await sink.recent(limit=5)
    assert [e.request_id for e in newest] == [f"r{i}" for i in (14_999, 14_998, 14_997, 14_996, 14_995)]
    quiet = await sink.recent(limit=3, organization_id="quiet")
    assert [e.request_id for e in quiet] == ["r14950", "r14900", "r14850"]
