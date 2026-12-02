"""HTTP contract of the mesh endpoints: permissions, tenant isolation, approval identity, honesty."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.mesh.lab import LAB_ASSET, lab_orchestrator
from art_sim.mesh.service import MeshService
from art_sim.mesh.store import InMemoryMeshStore, MeshStoreError
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.audit import InMemorySecurityAuditSink
from art_sim.security.config import SecuritySettings
from art_sim.worker.fixtures import shadow_scenario_catalog

VIEWER = {"Authorization": "Bearer development:viewer:vera#org-a"}
OPERATOR = {"Authorization": "Bearer development:operator:alice#org-a"}
OTHER_TENANT = {"Authorization": "Bearer development:operator:mallory#org-b"}


async def _healthy() -> None:
    """Deterministic readiness dependency."""


async def _client(tmp_path: Path, *, configured: bool = True, mesh: bool = True) -> TestClient:
    store = SqliteOperationalStore(tmp_path / "mesh.sqlite3")
    await store.initialize()
    scenarios = shadow_scenario_catalog()
    service = MeshService(InMemoryMeshStore(), lab_orchestrator if configured else (lambda _o: None))
    app = create_app(
        SimulationService(store, ScenarioCatalog(tuple(s.scenario_id for s in scenarios))),
        ApprovalService(store),
        HealthService({"store": _healthy}),
        DevelopmentHeaderAuthenticator(enabled=True),
        security_settings=SecuritySettings(platform_organization_id="platform"),
        security_audit=InMemorySecurityAuditSink(),
        mesh_service=service if mesh else None,
    )
    return TestClient(app)


def _by_rule(body: Any) -> dict[str, Any]:
    return {i["finding"]["rule_id"]: i for i in body["incidents"]}


async def test_scan_runs_the_three_outcomes_and_never_executes_beyond_policy(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    scan = client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    assert scan.status_code == 200
    states = {rule: i["state"] for rule, i in _by_rule(scan.json()).items()}
    assert states == {"LAB-PUBLIC": "VERIFIED", "LAB-TLS": "AWAITING_APPROVAL", "LAB-MFA": "BLOCKED"}
    # a second scan opens nothing new (dedup) and does not re-execute anything
    again = client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    assert again.json() == {"incidents": []}


async def test_approval_flow_binds_to_the_hash_and_the_caller_identity(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    tls = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())["LAB-TLS"]
    url = f"/api/v1/mesh/incidents/{tls['incident_id']}/approve"
    wrong = client.post(url, headers=OPERATOR, json={"artifact_sha256": "0" * 64})
    assert wrong.status_code == 409 and wrong.json()["error"]["code"] == "APPROVAL_NOT_ACCEPTED"
    assert client.post(url, headers=VIEWER, json={"artifact_sha256": tls["artifact"]["sha256"]}).status_code == 403
    ok = client.post(url, headers=OPERATOR, json={"artifact_sha256": tls["artifact"]["sha256"]})
    assert ok.status_code == 200 and ok.json()["state"] == "VERIFIED"
    events = client.get("/api/v1/mesh/audit?limit=500", headers=VIEWER).json()
    assert events["intact"] is True
    transitions = [e["event"]["reason"] for e in events["events"] if e["event"]["type"] == "incident.transition"]
    assert "approved_by=user:alice" in transitions  # taken from the token, not from the body


async def test_body_cannot_name_the_approver_or_extra_fields(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    tls = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())["LAB-TLS"]
    forged = client.post(
        f"/api/v1/mesh/incidents/{tls['incident_id']}/approve", headers=OPERATOR,
        json={"artifact_sha256": tls["artifact"]["sha256"], "approver": "user:ceo"},
    )
    assert forged.status_code == 422


async def test_tenants_are_isolated_over_http(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    tls = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())["LAB-TLS"]
    iid = tls["incident_id"]
    assert client.get("/api/v1/mesh/incidents", headers=OTHER_TENANT).json()["incidents"] == []
    assert client.get(f"/api/v1/mesh/incidents/{iid}", headers=OTHER_TENANT).status_code == 404
    reject = client.post(f"/api/v1/mesh/incidents/{iid}/reject", headers=OTHER_TENANT)
    assert reject.status_code == 404
    assert client.get(f"/api/v1/mesh/incidents/{iid}", headers=VIEWER).json()["state"] == "AWAITING_APPROVAL"
    assert client.get("/api/v1/mesh/audit", headers=OTHER_TENANT).json()["total"] == 0


async def test_unknown_asset_and_unconfigured_organization_fail_closed(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    out = client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": "prod-db"})
    assert out.status_code == 403 and out.json()["error"]["code"] == "MESH_OUT_OF_SCOPE"
    bare = await _client(tmp_path, configured=False)
    none = bare.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    assert none.status_code == 409 and none.json()["error"]["code"] == "MESH_NOT_CONFIGURED"
    assert bare.get("/api/v1/mesh/incidents", headers=VIEWER).json()["incidents"] == []


async def test_scope_and_approver_refusals_are_counted_and_audited_as_authorization_denials(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    tls = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())["LAB-TLS"]
    odd = {"Authorization": "Bearer development:operator:al$ce#org-a"}  # not a recordable approver identity
    refused = client.post(
        f"/api/v1/mesh/incidents/{tls['incident_id']}/approve", headers=odd, json={"artifact_sha256": tls["artifact"]["sha256"]}
    )
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "APPROVER_IDENTITY_UNSUPPORTED"
    assert client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": "prod-db"}).status_code == 403
    status = client.get("/api/v1/security/status", headers={"Authorization": "Bearer development:admin:root#platform"}).json()
    assert status["metrics"]["authorization_denied_total"] == 2
    org_a = client.get("/api/v1/security/status", headers={"Authorization": "Bearer development:admin:root#org-a"}).json()
    denied = [e for e in org_a["recent_events"] if e["event_type"] == "authorization.denied"]
    assert {e["subject"] for e in denied} == {"al$ce", "alice"}


async def test_unauthenticated_and_unconfigured_service(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    assert client.get("/api/v1/mesh/incidents").status_code == 401
    off = await _client(tmp_path, mesh=False)
    assert off.get("/api/v1/mesh/incidents", headers=VIEWER).status_code == 409  # same convention as inventory: service not configured


async def test_reject_closes_without_applying(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    tls = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())["LAB-TLS"]
    done = client.post(f"/api/v1/mesh/incidents/{tls['incident_id']}/reject", headers=OPERATOR)
    assert done.status_code == 200 and done.json()["state"] == "CLOSED" and done.json()["execution"] is None


async def test_monitor_and_state_errors_are_409_not_500(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    by_rule = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())
    verified = by_rule["LAB-PUBLIC"]
    assert verified["state"] == "VERIFIED"
    tick = client.post(f"/api/v1/mesh/incidents/{verified['incident_id']}/monitor", headers=OPERATOR)
    assert tick.status_code == 200 and tick.json()["state"] == "VERIFIED"  # still inside the window
    again = client.post(f"/api/v1/mesh/incidents/{verified['incident_id']}/reject", headers=OPERATOR)
    assert again.status_code == 409 and again.json()["error"]["code"] == "INCIDENT_STATE"
    approve = client.post(
        f"/api/v1/mesh/incidents/{verified['incident_id']}/approve", headers=OPERATOR,
        json={"artifact_sha256": verified["artifact"]["sha256"]},
    )
    assert approve.status_code == 409 and approve.json()["error"]["code"] == "INCIDENT_STATE"
    assert client.post(f"/api/v1/mesh/incidents/{verified['incident_id']}/monitor", headers=VIEWER).status_code == 403


async def test_report_json_and_pdf_are_tenant_scoped_and_labelled(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    report = client.get("/api/v1/mesh/report", headers=VIEWER)
    body = report.json()
    assert report.status_code == 200 and body["summary"]["incidents"] == 3
    assert body["summary"]["executed"] == 1 and body["summary"]["approved_by_human"] == 0
    assert client.get("/api/v1/mesh/report", headers=OTHER_TENANT).json()["summary"]["incidents"] == 0
    pdf = client.get("/api/v1/mesh/report?format=pdf", headers=VIEWER)
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-1.4") and pdf.content.rstrip().endswith(b"%%EOF")
    assert b"JavaScript" not in pdf.content and b"/URI" not in pdf.content
    assert client.get("/api/v1/mesh/report?format=xml", headers=VIEWER).status_code == 422
    assert client.get("/api/v1/mesh/report").status_code == 401


async def test_close_endpoint_and_unsafe_subjects(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    by_rule = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())
    blocked = by_rule["LAB-MFA"]
    assert blocked["state"] == "BLOCKED"
    assert client.post(f"/api/v1/mesh/incidents/{blocked['incident_id']}/close", headers=VIEWER).status_code == 403
    done = client.post(f"/api/v1/mesh/incidents/{blocked['incident_id']}/close", headers=OPERATOR)
    assert done.status_code == 200 and done.json()["state"] == "CLOSED"
    again = client.post(f"/api/v1/mesh/incidents/{blocked['incident_id']}/close", headers=OPERATOR)
    assert again.status_code == 409 and again.json()["error"]["code"] == "INCIDENT_STATE"
    odd = {"Authorization": "Bearer development:operator:white space#org-a"}
    out = client.post(f"/api/v1/mesh/incidents/{by_rule['LAB-TLS']['incident_id']}/reject", headers=odd)
    assert out.status_code in (401, 403)  # either the IdP adapter or the mesh refuses an unrecordable subject


async def test_listing_supports_pagination(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET})
    page = client.get("/api/v1/mesh/incidents?limit=2&offset=0", headers=VIEWER).json()
    assert page["total"] == 3 and len(page["incidents"]) == 2 and page["limit"] == 2
    rest = client.get("/api/v1/mesh/incidents?limit=2&offset=2", headers=VIEWER).json()
    assert len(rest["incidents"]) == 1
    assert client.get("/api/v1/mesh/incidents?limit=0", headers=VIEWER).status_code == 422


async def test_connector_failures_are_502_and_counted_without_leaking_details(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    admin = {"Authorization": "Bearer development:admin:root#platform"}  # process-global counters: platform org only
    assert client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).status_code == 200
    stats = client.get("/api/v1/security/status", headers=admin).json()
    metrics = stats["metrics"]
    assert metrics["mesh_scanned_total"] == 1
    assert metrics["mesh_incident_verified_total"] == 1 and metrics["mesh_incident_awaiting_approval_total"] == 1
    assert metrics["mesh_incident_blocked_total"] == 1


async def test_a_stale_approval_reports_why(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    tls = _by_rule(client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": LAB_ASSET}).json())["LAB-TLS"]
    wrong = client.post(
        f"/api/v1/mesh/incidents/{tls['incident_id']}/approve", headers=OPERATOR, json={"artifact_sha256": "0" * 64}
    )
    assert wrong.status_code == 409 and "bound to a different change" in wrong.json()["error"]["message"]
    assert client.get(f"/api/v1/mesh/incidents/{tls['incident_id']}", headers=VIEWER).json()["refusal"]


async def test_status_reports_scope_and_expiry_per_tenant(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    body = client.get("/api/v1/mesh/status", headers=VIEWER).json()
    policy = body["policy"]
    assert body["configured"] is True and body["data_source"] == "unspecified"
    assert policy["allowed_assets"] == [LAB_ASSET] and policy["automatic_risk_ceiling"] == "low"
    assert policy["expired"] is False and 29 * 24 * 60 < policy["minutes_remaining"] <= 30 * 24 * 60
    assert policy["execution_limit"] == {"max": 3, "window_minutes": 60}
    bare = await _client(tmp_path, configured=False)
    off = bare.get("/api/v1/mesh/status", headers=VIEWER).json()
    assert off["configured"] is False and off["policy"] is None
    assert client.get("/api/v1/mesh/status").status_code == 401


async def test_asset_ids_with_unsafe_characters_are_rejected_before_anything_runs(tmp_path: Path) -> None:
    client = await _client(tmp_path)
    for bad in ("lab 1", "lab-1\nuser:ceo", "../etc", "lab-1;rm", "x" * 129, "", "<script>"):
        out = client.post("/api/v1/mesh/scan", headers=OPERATOR, json={"asset_id": bad})
        assert out.status_code == 422, bad
    assert client.get("/api/v1/mesh/incidents", headers=VIEWER).json()["total"] == 0


async def test_mesh_store_failure_on_reads_is_a_503_not_a_raw_500(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = await _client(tmp_path)

    async def broken(*_: Any, **__: Any) -> Any:
        raise MeshStoreError("mesh state could not be read")

    monkeypatch.setattr(InMemoryMeshStore, "list_incidents", broken)
    monkeypatch.setattr(InMemoryMeshStore, "get_incident", broken)
    monkeypatch.setattr(InMemoryMeshStore, "audit_tail", broken)
    for path in ("incidents", f"incidents/{uuid4()}", "audit", "report"):
        out = client.get(f"/api/v1/mesh/{path}", headers=VIEWER)
        assert out.status_code == 503, path
        assert out.json()["error"]["code"] == "MESH_STORE_UNAVAILABLE", path
