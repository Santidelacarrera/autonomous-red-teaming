"""Real API flow: scoped observations -> immutable detection -> investigation -> evidence-bound closure."""

import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.detection import DetectionService, InMemoryDetectionStore
from art_sim.domain.models import Asset, AssetType, Environment
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle, InventoryService
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.config import SecuritySettings


def headers(role: str = "admin", tenant: str = "acme", subject: str = "analyst") -> dict[str, str]:
    return {"Authorization": f"Bearer development:{role}:{subject}#{tenant}"}


@pytest.fixture
async def lab(tmp_path: Path, request: pytest.FixtureRequest):  # type: ignore[no-untyped-def]
    inventory_store = InMemoryInventoryStore()
    asset = Asset(name="payments", asset_type=AssetType.COMPUTE, environment=Environment.PRODUCTION, provider="example")
    await inventory_store.merge("acme", InventoryBundle(assets=(asset,)))
    operations = SqliteOperationalStore(tmp_path / "operations.sqlite3")
    await operations.initialize()
    now = datetime.now(UTC)
    detection = DetectionService(InMemoryDetectionStore(), inventory_store, clock=lambda: now)
    app = create_app(
        SimulationService(operations, ScenarioCatalog(("shadow-demo",))), ApprovalService(operations),
        HealthService({}), DevelopmentHeaderAuthenticator(enabled=True),
        inventory_service=InventoryService(inventory_store), detection_service=detection,
        security_settings=SecuritySettings(mfa_required_for_sensitive_actions=getattr(request, "param", False)),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        yield client, asset, now


def observation(asset: Asset, now: datetime, **overrides: object) -> dict[str, object]:
    return {
        "event_id": str(uuid4()), "asset_id": str(asset.asset_id), "occurred_at": (now - timedelta(minutes=3)).isoformat(),
        "source": "edr-export", "category": "configuration", "control": "public_access",
        "configuration_state": "insecure", "severity": "high", "evidence_refs": ["log:observation-1"],
        **overrides,
    }


async def test_end_to_end_plan_verification_resolution_and_regression(lab):  # type: ignore[no-untyped-def]
    client, asset, now = lab
    event = observation(asset, now)
    result = await client.post("/api/v1/telemetry/events", headers=headers("collector", subject="collector-a"), json={"events": [event]})
    assert result.status_code == 202 and result.json()["incidents_created"] == 1
    incident_id = result.json()["incident_ids"][0]
    replay = await client.post("/api/v1/telemetry/events", headers=headers("collector", subject="collector-a"), json={"events": [event]})
    assert replay.json()["duplicates"] == 1 and replay.json()["detections_created"] == 0
    plan = await client.post(f"/api/v1/incidents/{incident_id}/playbooks", headers=headers("operator"), json={"expected_version": 1, "playbook_id": "incident-triage"})
    assert plan.status_code == 200, plan.text
    assert plan.json()["version"] == 2 and len(plan.json()["playbook_runs"]) == 1
    assert not plan.json()["playbook_runs"][0]["automatic_execution"]
    assert plan.json()["playbook_runs"][0]["status"] == "partial"  # no threat intel is falsely claimed
    resolve = {"expected_version": 2, "status": "resolved", "reason": "Reviewed the post-change evidence."}
    assert (await client.post(f"/api/v1/incidents/{incident_id}/update", headers=headers("operator"), json=resolve)).status_code == 409
    verification = observation(asset, now, category="verification", configuration_state=None, outcome="success", occurred_at=(now - timedelta(seconds=1)).isoformat())
    assert (await client.post("/api/v1/telemetry/events", headers=headers("collector", subject="collector-a"), json={"events": [verification]})).status_code == 202
    evidence = (await client.get(f"/api/v1/incidents/{incident_id}/evidence", headers=headers("viewer"))).json()
    assert evidence["verification_candidates"][0]["event"]["event_id"] == verification["event_id"]
    review = await client.post(f"/api/v1/incidents/{incident_id}/playbooks", headers=headers("operator"), json={"expected_version": 2, "playbook_id": "verification-review"})
    assert review.status_code == 200 and review.json()["playbook_runs"][-1]["status"] == "completed"
    resolved = await client.post(f"/api/v1/incidents/{incident_id}/update", headers=headers("operator"), json={**resolve, "expected_version": 3, "verification_event_id": verification["event_id"]})
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"
    closed = await client.post(f"/api/v1/incidents/{incident_id}/update", headers=headers("operator"), json={"expected_version": 4, "status": "closed", "reason": "Closed after source-attested verification."})
    assert closed.status_code == 200
    regression = await client.post("/api/v1/telemetry/events", headers=headers("collector", subject="collector-a"), json={"events": [observation(asset, now, occurred_at=now.isoformat())]})
    assert regression.json()["incidents_created"] == 1
    assert regression.json()["incident_ids"][0] != incident_id
    summary = (await client.get("/api/v1/operations/summary", headers=headers("viewer"))).json()
    assert summary["incidents"] == 2 and summary["active_incidents"] == 1
    assert summary["inventory"]["assets"] == 1
    assert (await client.delete(f"/api/v1/inventory/assets/{asset.asset_id}", headers=headers())).status_code == 409


async def test_collectors_cannot_read_or_operate_and_tenants_cannot_cross(lab):  # type: ignore[no-untyped-def]
    client, asset, now = lab
    result = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [observation(asset, now)]})
    incident = result.json()["incident_ids"][0]
    for route in ("/api/v1/operations/summary", "/api/v1/incidents", f"/api/v1/incidents/{incident}", "/api/v1/simulations", "/api/v1/security/status"):
        assert (await client.get(route, headers=headers("collector"))).status_code == 403
    assert (await client.post("/api/v1/telemetry/events", headers=headers("viewer"), json={"events": [observation(asset, now)]})).status_code == 403
    for suffix in ("", "/evidence"):
        assert (await client.get(f"/api/v1/incidents/{incident}{suffix}", headers=headers(tenant="foreign"))).status_code == 404
    foreign = await client.post("/api/v1/telemetry/events", headers=headers(tenant="foreign"), json={"events": [observation(asset, now)]})
    assert foreign.status_code == 422 and str(asset.asset_id) not in foreign.text


async def test_conflicting_ids_are_atomic_and_collector_identity_cannot_be_spoofed(lab):  # type: ignore[no-untyped-def]
    client, asset, now = lab
    original = observation(asset, now)
    first = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [original]})
    incident = first.json()["incident_ids"][0]
    conflict = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [observation(asset, now), {**original, "severity": "critical"}]})
    assert conflict.status_code == 409
    assert (await client.get("/api/v1/operations/summary", headers=headers())).json()["events"] == 1
    verification = observation(asset, now, category="verification", configuration_state=None, outcome="success", occurred_at=(now - timedelta(seconds=1)).isoformat())
    assert (await client.post("/api/v1/telemetry/events", headers=headers(subject="forged-other-collector"), json={"events": [verification]})).status_code == 202
    resolved = await client.post(f"/api/v1/incidents/{incident}/update", headers=headers("operator"), json={"expected_version": 1, "status": "resolved", "reason": "Attempt to spoof the original source.", "verification_event_id": verification["event_id"]})
    assert resolved.status_code == 409


@pytest.mark.parametrize("extra", [{"organization_id": "foreign"}, {"actor": "admin"}, {"password": "never-store-this"}])
async def test_untrusted_scope_and_credential_fields_are_rejected(lab, extra: dict[str, str]):  # type: ignore[no-untyped-def]
    client, asset, now = lab
    response = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [{**observation(asset, now), **extra}]})
    assert response.status_code == 422 and "never-store-this" not in response.text


@pytest.mark.parametrize("lab", [True], indirect=True)
async def test_sensitive_incident_transitions_require_configured_mfa(lab):  # type: ignore[no-untyped-def]
    client, asset, now = lab
    created = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [observation(asset, now)]})
    incident = created.json()["incident_ids"][0]
    verification = observation(asset, now, category="verification", configuration_state=None, outcome="success", occurred_at=(now - timedelta(seconds=1)).isoformat())
    assert (await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [verification]})).status_code == 202
    response = await client.post(f"/api/v1/incidents/{incident}/update", headers=headers("operator"), json={"expected_version": 1, "status": "resolved", "reason": "Valid evidence still requires MFA assurance.", "verification_event_id": verification["event_id"]})
    assert response.status_code == 403 and response.json()["error"]["code"] == "MFA_REQUIRED"
    retained = await client.get(f"/api/v1/incidents/{incident}", headers=headers("viewer"))
    assert retained.json()["status"] == "open" and retained.json()["version"] == 1


@pytest.mark.parametrize("later_category", ["configuration", "verification"])
async def test_cooldown_does_not_hide_evidence_contradicting_a_verification(lab, later_category: str):  # type: ignore[no-untyped-def]
    client, asset, now = lab
    initial = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [observation(asset, now)]})
    incident = initial.json()["incident_ids"][0]
    old = observation(asset, now, category="verification", configuration_state=None, outcome="success", occurred_at=(now-timedelta(seconds=30)).isoformat())
    await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [old]})
    negative = observation(asset, now, occurred_at=(now-timedelta(seconds=20)).isoformat(), **(
        {"category": "verification", "configuration_state": None, "outcome": "failure"} if later_category == "verification" else {}
    ))
    result = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [negative]})
    assert result.status_code == 202 and result.json()["detections_created"] == 0
    update = {"expected_version": 1, "status": "resolved", "reason": "Review the last collector evidence.", "verification_event_id": old["event_id"]}
    assert (await client.post(f"/api/v1/incidents/{incident}/update", headers=headers("operator"), json=update)).status_code == 409
    proof = (await client.get(f"/api/v1/incidents/{incident}/evidence", headers=headers())).json()
    assert proof["verification_candidates"] == []
    new = {**old, "event_id": str(uuid4()), "occurred_at": (now-timedelta(seconds=10)).isoformat()}
    await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [new]})
    assert (await client.post(f"/api/v1/incidents/{incident}/update", headers=headers("operator"), json={**update, "verification_event_id": new["event_id"]})).status_code == 200


async def test_case_archive_is_complete_integrity_bound_and_tenant_scoped(lab):  # type: ignore[no-untyped-def]
    client, asset, now = lab
    event = observation(asset, now)
    initial = await client.post("/api/v1/telemetry/events", headers=headers(), json={"events": [event]})
    incident = initial.json()["incident_ids"][0]
    url = f"/api/v1/incidents/{incident}/export"
    result = await client.get(url, headers=headers("viewer"))
    assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
    assert result.headers["Content-Disposition"] == f'attachment; filename="incident-{incident}.json"'
    archive = result.json()
    assert sha256(archive["content"].encode("utf-8")).hexdigest() == archive["sha256"]
    payload = json.loads(archive["content"])
    assert payload["organization_id"] == "acme" and payload["incident"]["incident_id"] == incident
    assert payload["events"][0]["event"]["event_id"] == event["event_id"]
    assert payload["detections"][0]["event_ids"] == [event["event_id"]]
    assert len(payload["events"]) == len(payload["detections"]) == 1
    assert (await client.get(url, headers=headers("collector"))).status_code == 403
    assert (await client.get(url, headers=headers(tenant="foreign"))).status_code == 404


async def test_collector_can_bind_a_checkpoint_to_its_verified_identity_only(lab):  # type: ignore[no-untyped-def]
    client, _, _ = lab
    identity = await client.get("/api/v1/telemetry/identity?organization_id=foreign", headers=headers("collector", subject="machine-1"))
    assert identity.status_code == 200
    assert identity.json() == {"organization_id": "acme", "collector_id": sha256(b"art-sim-development\x00machine-1").hexdigest()}
    assert (await client.get("/api/v1/telemetry/identity", headers=headers("viewer"))).status_code == 403
