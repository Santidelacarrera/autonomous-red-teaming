"""Billing HTTP mediation uses tenant identities, MFA and signed raw webhook bytes."""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.billing import Metric, Plan
from art_sim.billing.reconciliation import (
    Assessment,
    BillingBinding,
    BillingService,
    InMemoryBillingStore,
)
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink
from art_sim.security.config import SecuritySettings
from art_sim.security.identity import AuthenticationStrength, Identity

NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)
SECRET = "whsec_fixtureonly123456789"
ADMIN = {"Authorization": "Bearer development:admin:mfa#acme"}
NO_MFA = {"Authorization": "Bearer development:admin:plain#acme"}
VIEWER = {"Authorization": "Bearer development:viewer:reader#acme"}
FOREIGN = {"Authorization": "Bearer development:admin:mfa#foreign"}
BINDING = {"customer_id": "cus_a", "subscription_id": "sub_a", "price_id": "price_a", "plan_id": "paid",
           "period_anchor": "2026-12-01T00:00:00+00:00", "expected_version": 0}


class IdentityFixture(DevelopmentHeaderAuthenticator):
    async def authenticate(self, authorization: str | None) -> Identity:
        identity = await super().authenticate(authorization)
        return identity.model_copy(update={"authentication": identity.authentication.model_copy(update={
            "mfa_satisfied": identity.subject == "mfa", "strength": AuthenticationStrength.MFA if identity.subject == "mfa" else AuthenticationStrength.STANDARD})})


class Provider:
    async def validate_binding(self, organization: str, binding: BillingBinding, *, livemode: bool) -> None:
        pass

    async def assess(self, binding: BillingBinding, *, livemode: bool, now: datetime) -> Assessment:
        return Assessment(status="active", reason="paid-and-verified", paid_until=NOW+timedelta(days=1), currency="USD")


async def client(tmp_path: Path, configured: bool = True) -> tuple[TestClient, BillingService]:
    store = SqliteOperationalStore(tmp_path / "live-billing.sqlite3"); await store.initialize()
    async def healthy() -> None:
        pass
    service = BillingService(InMemoryBillingStore(), Provider(), [Plan("paid", "Fixture", {Metric.SIMULATION_RUN: 2})], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)
    app = create_app(SimulationService(store, ScenarioCatalog(("shadow-demo",))), ApprovalService(store), HealthService({"store": healthy}),
        IdentityFixture(enabled=True), security_settings=SecuritySettings(mfa_required_for_sensitive_actions=True),
        security_audit=InMemorySecurityAuditSink(), billing_service=service if configured else None)
    return TestClient(app), service


async def test_binding_requires_admin_mfa_and_cannot_select_other_tenant(tmp_path: Path) -> None:
    http, service = await client(tmp_path)
    assert http.post("/api/v1/billing/binding", headers=VIEWER, json=BINDING).status_code == 403
    assert http.post("/api/v1/billing/binding", headers=NO_MFA, json=BINDING).status_code == 403
    assert (await service.state("acme"))["state"] is None
    assert http.post("/api/v1/billing/binding", headers=ADMIN, json=BINDING | {"organization_id": "foreign"}).status_code == 422
    assert http.post("/api/v1/billing/binding", headers=ADMIN, json=BINDING).status_code == 200
    assert http.get("/api/v1/billing/state", headers=FOREIGN).json()["state"] is None
    assert http.get("/api/v1/billing/state", headers=VIEWER).status_code == 403
    assert http.post("/api/v1/billing/binding", headers=ADMIN, json=BINDING).status_code == 409


async def test_signed_webhook_works_without_bearer_but_not_without_valid_signature(tmp_path: Path) -> None:
    http, _ = await client(tmp_path)
    http.post("/api/v1/billing/binding", headers=ADMIN, json=BINDING)
    raw = json.dumps({"id": "evt_fixture", "object": "event", "livemode": False, "type": "invoice.paid", "data": {"object": {"customer": "cus_a"}}}).encode()
    stamp = str(int(NOW.timestamp())); signature = f"t={stamp},v1="+hmac.new(SECRET.encode(), stamp.encode()+b"."+raw, hashlib.sha256).hexdigest()
    headers = {"Stripe-Signature": signature, "Content-Type": "application/json"}
    assert http.post("/api/v1/billing/stripe/webhook/acme", content=raw).status_code == 400
    assert http.post("/api/v1/billing/stripe/webhook/foreign", content=raw, headers=headers).status_code == 400
    assert http.post("/api/v1/billing/stripe/webhook/acme", content=raw, headers=headers).status_code == 200
    replay = http.post("/api/v1/billing/stripe/webhook/acme", content=raw, headers=headers)
    assert replay.status_code == 200 and replay.json()["duplicate"] is True
    state = http.get("/api/v1/billing/state", headers=ADMIN).json()["state"]
    assert state["status"] == "active"
    assert http.post("/api/v1/billing/reconcile", headers=NO_MFA, json={"expected_version": state["version"]}).status_code == 403
    assert http.post("/api/v1/billing/reconcile", headers=ADMIN, json={"expected_version": state["version"]}).status_code == 200


async def test_disabled_provider_does_not_expose_a_webhook(tmp_path: Path) -> None:
    http, _ = await client(tmp_path, configured=False)
    assert http.post("/api/v1/billing/stripe/webhook/acme", content=b"{}").status_code == 404
    assert http.get("/api/v1/billing/state", headers=ADMIN).status_code == 409
