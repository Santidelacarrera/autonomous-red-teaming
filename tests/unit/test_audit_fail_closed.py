"""Audit outages: refuse before a state change, never fail a change that is already committed."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.billing import (
    EntitlementService,
    InMemoryUsageLedger,
    Metric,
    Plan,
    Subscription,
    SubscriptionRegistry,
)
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.mesh.lab import LAB_ASSET, lab_orchestrator
from art_sim.mesh.service import MeshService
from art_sim.mesh.store import InMemoryMeshStore
from art_sim.observability.telemetry import MetricsRegistry
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink, SecurityAuditEvent, SecurityEventType
from art_sim.security.config import SecuritySettings

OPERATOR = {"Authorization": "Bearer development:operator:alice#org-a"}
ADMIN = {"Authorization": "Bearer development:admin:root#org-a"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


class _FlakyAudit(InMemorySecurityAuditSink):
    """Append fails for chosen event types; ``health_check`` fails while ``down``."""

    def __init__(self) -> None:
        super().__init__()
        self.failing: set[SecurityEventType] = set()
        self.down = False

    async def append(self, event: SecurityAuditEvent) -> None:
        if self.down or event.event_type in self.failing:
            raise DependencyUnavailableError("Audit storage is unavailable")
        await super().append(event)

    async def health_check(self) -> None:
        if self.down:
            raise DependencyUnavailableError("Audit storage is unavailable")


async def _client(tmp_path: Path, audit: _FlakyAudit, metrics: MetricsRegistry) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "audit.sqlite3")
    await store.initialize()
    entitlements = EntitlementService(
        (Plan("p", "P", {Metric.SIMULATION_RUN: 10}),),
        SubscriptionRegistry([Subscription("org-a", "p", datetime(2026, 1, 1, tzinfo=UTC))]),
        InMemoryUsageLedger(),
    )
    app = create_app(
        SimulationService(store, ScenarioCatalog(("shadow-demo",))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=SecuritySettings(platform_organization_id="platform"),
        security_audit=audit,
        security_metrics=metrics,
        entitlements=entitlements,
        mesh_service=MeshService(InMemoryMeshStore(), lab_orchestrator),
    )
    return TestClient(app)


def _used(client: TestClient) -> int:
    return int(client.get("/api/v1/billing/usage", headers=ADMIN).json()["usage"]["simulation_run"]["used"])


def _runs(client: TestClient) -> int:
    return len(client.get("/api/v1/simulations", headers=OPERATOR).json()["items"])


async def test_post_commit_audit_failure_returns_the_real_result_without_double_billing(tmp_path: Path) -> None:
    audit, metrics = _FlakyAudit(), MetricsRegistry()
    client = await _client(tmp_path, audit, metrics)
    audit.failing = {SecurityEventType.SIMULATION_CREATED}

    response = client.post("/api/v1/simulations", headers=OPERATOR, json={"scenario_id": "shadow-demo"})

    assert response.status_code == 202 and response.json()["created"] is True
    assert (_runs(client), _used(client)) == (1, 1)
    assert metrics.snapshot()["audit_append_failed_total"] == 1


async def test_post_commit_audit_failure_on_batch_still_answers_202(tmp_path: Path) -> None:
    audit, metrics = _FlakyAudit(), MetricsRegistry()
    client = await _client(tmp_path, audit, metrics)
    audit.failing = {SecurityEventType.SIMULATION_CREATED}

    response = client.post(
        "/api/v1/simulations/batch",
        headers={**OPERATOR, "Idempotency-Key": "batch-key-0001"},
        json={"scenario_ids": ["shadow-demo"], "count": 2},
    )

    assert response.status_code == 202 and response.json()["count"] == 2
    assert (_runs(client), _used(client)) == (2, 2)
    assert metrics.snapshot()["audit_append_failed_total"] == 2


async def test_unwritable_audit_refuses_before_anything_is_created_or_charged(tmp_path: Path) -> None:
    audit, metrics = _FlakyAudit(), MetricsRegistry()
    client = await _client(tmp_path, audit, metrics)
    audit.down = True

    single = client.post("/api/v1/simulations", headers=OPERATOR, json={"scenario_id": "shadow-demo"})
    batch = client.post(
        "/api/v1/simulations/batch",
        headers={**OPERATOR, "Idempotency-Key": "batch-key-0002"},
        json={"scenario_ids": ["shadow-demo"], "count": 2},
    )

    assert single.status_code == batch.status_code == 503
    audit.down = False
    assert (_runs(client), _used(client)) == (0, 0)


async def test_mesh_action_is_refused_before_execution_and_reported_applied_after_commit(tmp_path: Path) -> None:
    audit, metrics = _FlakyAudit(), MetricsRegistry()
    client = await _client(tmp_path, audit, metrics)

    audit.down = True
    refused = client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    audit.down = False
    assert refused.status_code == 503
    assert client.get("/api/v1/mesh/incidents", headers=OPERATOR).json()["total"] == 0

    audit.failing = {SecurityEventType.MESH_SCANNED}
    applied = client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    assert applied.status_code == 200
    assert client.get("/api/v1/mesh/incidents", headers=OPERATOR).json()["total"] > 0
    assert metrics.snapshot()["audit_append_failed_total"] == 1


@pytest.mark.parametrize("value", ["secretariat@corp.com", "https://idp.example.com/credentials-realm"])
def test_identity_words_that_merely_mention_a_secret_are_kept(value: str) -> None:
    event = SecurityAuditEvent(
        event_type=SecurityEventType.APPROVAL_APPROVED, subject=value, issuer=value, request_id="r-1", result="succeeded"
    )
    assert (event.subject, event.issuer) == (value, value)


@pytest.mark.parametrize(
    "value",
    ["Bearer eyJhbGciOi.eyJzdWIi.c2ln", "eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl", "password=hunter2", "Cookie: sid=1"],
)
def test_credential_shaped_identity_is_still_redacted(value: str) -> None:
    event = SecurityAuditEvent(
        event_type=SecurityEventType.AUTHENTICATION_FAILURE, subject=value, issuer=value, request_id="r-1", result="failed"
    )
    assert (event.subject, event.issuer) == ("[REDACTED]", "[REDACTED]")


def test_other_audit_fields_keep_the_strict_word_redaction() -> None:
    event = SecurityAuditEvent(
        event_type=SecurityEventType.AUTHENTICATION_FAILURE, request_id="secret-req", result="failed"
    )
    assert event.request_id == "[REDACTED]"


def test_revocation_ttl_covers_lifetime_plus_leeway_on_both_sides() -> None:
    from art_sim.api.production import revocation_ttl_seconds
    from art_sim.security.providers.oidc import OidcSettings

    settings = OidcSettings.model_construct(max_token_lifetime_seconds=3600, clock_skew_seconds=30)
    assert revocation_ttl_seconds(settings) == 3600 + 2 * 30
