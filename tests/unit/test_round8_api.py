"""Round 8 API fixes: dispatch failure after commit, analysis limit on the graph, padded reasons, replay audit, readiness."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.inventory import InMemoryInventoryStore, InventoryService
from art_sim.platform.health import HealthService
from art_sim.platform.models import SimulationRunStatus
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink, SecurityEventType
from art_sim.security.config import SecuritySettings
from art_sim.security.rate_limit import InMemoryRateLimiter
from art_sim.worker.broker import BrokerUnavailableError

OPERATOR = {"Authorization": "Bearer development:operator:alice"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


class _FailingDispatcher:
    def __init__(self) -> None:
        self.calls = 0

    async def dispatch(self, run_id: UUID) -> object:
        self.calls += 1
        raise BrokerUnavailableError("broker down")

    async def cancel(self, run_id: UUID) -> object:
        raise BrokerUnavailableError("broker down")


async def _client(
    tmp_path: Path,
    *,
    dispatcher: object | None = None,
    audit: InMemorySecurityAuditSink | None = None,
    settings: SecuritySettings | None = None,
    inventory: bool = False,
) -> tuple[TestClient, SqliteOperationalStore]:
    store = SqliteOperationalStore(tmp_path / "r8.sqlite3")
    await store.initialize()
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",)), dispatcher=dispatcher),  # type: ignore[arg-type]
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_audit=audit,
        security_settings=settings,
        rate_limiter=InMemoryRateLimiter(),
        inventory_service=InventoryService(InMemoryInventoryStore()) if inventory else None,
    )
    return TestClient(app), store


@pytest.mark.parametrize("with_key", [True, False])
async def test_broker_outage_after_commit_still_answers_202_and_audits(tmp_path: Path, with_key: bool) -> None:
    audit = InMemorySecurityAuditSink()
    dispatcher = _FailingDispatcher()
    client, store = await _client(tmp_path, dispatcher=dispatcher, audit=audit)
    headers = {**OPERATOR, **({"Idempotency-Key": "outage-key-0001"} if with_key else {})}

    response = client.post("/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-demo"})

    assert response.status_code == 202 and response.json()["created"] is True
    assert dispatcher.calls == 1
    run = await store.get_run(UUID(response.json()["run_id"]))
    assert run.status is SimulationRunStatus.CREATED  # durable; the worker's reconciler publishes it
    events = [e.event_type for e in await audit.recent(limit=50)]
    assert SecurityEventType.SIMULATION_CREATED in events


async def test_graph_endpoint_has_the_analysis_rate_limit(tmp_path: Path) -> None:
    settings = SecuritySettings(analysis_requests_per_minute=2, user_requests_per_minute=1000, auth_requests_per_minute=1000)
    client, _ = await _client(tmp_path, settings=settings, inventory=True)
    codes = [client.get("/api/v1/inventory/graph", headers=OPERATOR).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


async def test_whitespace_padded_reason_is_a_422_not_a_misleading_409(tmp_path: Path) -> None:
    client, store = await _client(tmp_path)
    run_id = client.post("/api/v1/simulations", headers=OPERATOR, json={"scenario_id": "shadow-demo"}).json()["run_id"]
    claim = await store.acquire_execution(UUID(run_id), "api-test", UUID(int=1))
    assert claim is not None
    await store.mark_waiting_approval(UUID(run_id), "api-test", claim.fencing_token)

    padded = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers=OPERATOR,
        json={"decision": "approved", "reason": "          x"},
    )
    assert padded.status_code == 422 and padded.json()["error"]["code"] == "INVALID_REQUEST"

    ok = client.post(
        f"/api/v1/simulations/{run_id}/approval",
        headers=OPERATOR,
        json={"decision": "approved", "reason": "   Reviewed simulated evidence.   "},
    )
    assert ok.status_code == 200 and ok.json()["approval_status"] == "approved"


async def test_replayed_create_is_audited_only_once(tmp_path: Path) -> None:
    audit = InMemorySecurityAuditSink()
    client, _ = await _client(tmp_path, audit=audit)
    headers = {**OPERATOR, "Idempotency-Key": "replay-key-0001"}
    first = client.post("/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-demo"})
    second = client.post("/api/v1/simulations", headers=headers, json={"scenario_id": "shadow-demo"})
    assert first.json()["created"] is True and second.json()["created"] is False
    created = [e for e in await audit.recent(limit=200) if e.event_type is SecurityEventType.SIMULATION_CREATED]
    assert len(created) == 1


async def test_readiness_tolerates_an_unavailable_optional_probe_but_not_a_required_one() -> None:
    async def down() -> None:
        raise OSError("collector restarting")

    tolerant = await HealthService({"database": _healthy, "telemetry": down}, optional=frozenset({"telemetry"})).readiness()
    assert tolerant.status == "ok" and tolerant.checks == {"database": "ok", "telemetry": "degraded"}

    strict = await HealthService({"database": down, "telemetry": _healthy}, optional=frozenset({"telemetry"})).readiness()
    assert strict.status == "not_ready" and strict.checks["database"] == "unavailable"
    assert (await HealthService({"telemetry": down}).readiness()).status == "not_ready"  # required by default


def test_production_composition_marks_only_telemetry_optional() -> None:
    import inspect

    from art_sim.api import production

    source = inspect.getsource(production)
    assert 'optional=frozenset({"telemetry"})' in source
