"""Late contradictory evidence cannot authorize closure or disappear at a timestamp tie."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.detection import (
    DetectionConflictError,
    DetectionService,
    EventBatch,
    InMemoryDetectionStore,
    TelemetryEvent,
)
from art_sim.detection.models import IncidentStatus, IncidentUpdate, SecurityIncident, StoredEvent
from art_sim.detection.service import DetectionValidationError, IncidentStateError
from art_sim.detection.store import DetectionStoreError
from art_sim.domain.models import Asset, AssetType, Criticality, Environment, Vulnerability
from art_sim.inventory import InMemoryInventoryStore, InventoryBundle
from art_sim.inventory.models import InventoryFinding
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.config import SecuritySettings
from art_sim.security.identity import AuthenticationStrength, Identity
from art_sim.security.providers.development import DevelopmentHeaderAuthenticator

NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)
ORIGINAL = NOW - timedelta(minutes=4)
VERIFIED = NOW - timedelta(minutes=3)
NEWER = NOW - timedelta(minutes=1)


@dataclass
class Lab:
    service: DetectionService
    store: InMemoryDetectionStore
    asset: Asset
    finding: UUID


@pytest.fixture
async def lab() -> Lab:
    inventory = InMemoryInventoryStore()
    asset = Asset(name="verification-lab", asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="example")
    finding = InventoryFinding(vulnerability=Vulnerability(
        affected_asset_id=asset.asset_id, title="Fictional critical finding", severity=Criticality.CRITICAL, cvss_score=9,
    ))
    await inventory.merge("acme", InventoryBundle(assets=(asset,), findings=(finding,)))
    store = InMemoryDetectionStore()
    return Lab(DetectionService(store, inventory, clock=lambda: NOW), store, asset, finding.finding_id)


def negative(lab: Lab, kind: str, at: datetime, **overrides: object) -> TelemetryEvent:
    values: dict[str, object] = {
        "event_id": uuid4(), "asset_id": lab.asset.asset_id, "occurred_at": at,
        "source": "fixture-export", "category": kind, "evidence_refs": ["fixture:observation"],
    }
    if kind == "configuration":
        values.update(control="public_access", configuration_state="insecure")
    elif kind == "authentication":
        values.update(subject="fixture-account", outcome="failure")
    else:
        values.update(vulnerability_id=lab.finding)
    return TelemetryEvent.model_validate({**values, **overrides})


def verification(lab: Lab, kind: str, at: datetime, **overrides: object) -> TelemetryEvent:
    values = {"category": "verification", "configuration_state": None, "outcome": "success", **overrides}
    return negative(lab, kind, at, **values)


async def resolved(lab: Lab, kind: str) -> tuple[SecurityIncident, TelemetryEvent]:
    events = tuple(negative(lab, kind, ORIGINAL) for _ in range(5 if kind == "authentication" else 1))
    receipt = await lab.service.ingest("acme", EventBatch(events=events), "collector-a")
    proof = verification(lab, kind, VERIFIED)
    await lab.service.ingest("acme", EventBatch(events=(proof,)), "collector-a")
    case = await lab.service.update_incident("acme", receipt.incident_ids[0], IncidentUpdate(
        expected_version=1, status=IncidentStatus.RESOLVED,
        verification_event_id=proof.event_id, reason="Reviewed the fictional source verification.",
    ), "reviewer")
    return case, proof


@pytest.mark.parametrize("kind", ["configuration", "authentication", "vulnerability"])
@pytest.mark.parametrize("delay", [0, 20], ids=["timestamp-tie", "later-observation"])
@pytest.mark.parametrize("failed_verification", [False, True], ids=["rule-observation", "failed-verification"])
async def test_close_rechecks_current_evidence_and_never_writes_on_rejection(
    lab: Lab, kind: str, delay: int, failed_verification: bool,
) -> None:
    case, _ = await resolved(lab, kind)
    observed = negative(lab, kind, VERIFIED + timedelta(seconds=delay))
    if failed_verification:
        observed = verification(lab, kind, observed.occurred_at, outcome="failure")
    await lab.service.ingest("acme", EventBatch(events=(observed,)), "collector-a")
    before = await lab.store.snapshot("acme")
    with pytest.raises(IncidentStateError, match="contradictory"):
        await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
            expected_version=case.version, status=IncidentStatus.CLOSED, reason="Closing after the source review.",
        ), "reviewer")
    assert await lab.store.snapshot("acme") == before
    assert await lab.service.verification_candidates("acme", case.incident_id) == []


@pytest.mark.parametrize("kind", ["configuration", "authentication", "vulnerability"])
async def test_strictly_older_late_observations_do_not_invalidate_newer_verification(lab: Lab, kind: str) -> None:
    case, _ = await resolved(lab, kind)
    late = negative(lab, kind, VERIFIED - timedelta(seconds=1))
    assert (await lab.service.ingest("acme", EventBatch(events=(late,)), "collector-a")).incidents_created == 0
    closed = await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
        expected_version=case.version, status=IncidentStatus.CLOSED, reason="Closing after later successful verification.",
    ), "reviewer")
    assert closed.status is IncidentStatus.CLOSED


@pytest.mark.parametrize("kind", ["configuration", "authentication", "vulnerability"])
async def test_equal_timestamp_regression_after_closure_opens_one_new_case_and_preserves_history(lab: Lab, kind: str) -> None:
    case, _ = await resolved(lab, kind)
    closed = await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
        expected_version=case.version, status=IncidentStatus.CLOSED, reason="Closing the verified fictional case.",
    ), "reviewer")
    events = tuple(negative(lab, kind, VERIFIED) for _ in range(10 if kind == "authentication" else 2))
    receipt = await lab.service.ingest("acme", EventBatch(events=events), "collector-a")
    assert receipt.detections_created == receipt.incidents_created == 1
    assert receipt.incident_ids[0] != case.incident_id
    assert (await lab.service.get_incident("acme", case.incident_id)) == closed
    assert (await lab.service.summary("acme"))["active_incidents"] == 1
    replay = await lab.service.ingest("acme", EventBatch(events=events), "collector-a")
    assert replay.detections_created == 0 and replay.duplicates == len(events)


@pytest.mark.parametrize("proof_kind", ["same-id", "earlier", "same-time", "missing"])
async def test_resolved_verification_cannot_be_reused_or_moved_backwards(lab: Lab, proof_kind: str) -> None:
    case, old = await resolved(lab, "configuration")
    identifier = old.event_id
    if proof_kind in ("earlier", "same-time"):
        proof = verification(lab, "configuration", VERIFIED - timedelta(seconds=1) if proof_kind == "earlier" else VERIFIED)
        await lab.service.ingest("acme", EventBatch(events=(proof,)), "collector-a")
        identifier = proof.event_id
    before = await lab.store.snapshot("acme")
    with pytest.raises(IncidentStateError):
        await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
            expected_version=case.version, status=IncidentStatus.RESOLVED,
            verification_event_id=None if proof_kind == "missing" else identifier,
            reason="Renewing requires strictly later verification.",
        ), "reviewer")
    assert await lab.store.snapshot("acme") == before
    assert await lab.service.verification_candidates("acme", case.incident_id) == []


@pytest.mark.parametrize("kind", ["configuration", "authentication", "vulnerability"])
async def test_distinct_later_verification_can_renew_a_resolved_case_then_close(lab: Lab, kind: str) -> None:
    case, old = await resolved(lab, kind)
    await lab.service.ingest("acme", EventBatch(events=(negative(lab, kind, VERIFIED),)), "collector-a")
    proof = verification(lab, kind, NEWER)
    await lab.service.ingest("acme", EventBatch(events=(proof,)), "collector-a")
    assert [candidate.event.event_id for candidate in await lab.service.verification_candidates("acme", case.incident_id)] == [proof.event_id]
    change = IncidentUpdate(expected_version=case.version, status=IncidentStatus.RESOLVED,
        verification_event_id=proof.event_id, reason="Reviewed later attributable verification evidence.")
    renewed = await lab.service.update_incident("acme", case.incident_id, change, "reviewer")
    assert renewed.version == case.version + 1 and renewed.verification_event_id == proof.event_id
    assert renewed.timeline[-2].evidence_event_id == old.event_id and renewed.timeline[-1].evidence_event_id == proof.event_id
    with pytest.raises(DetectionConflictError):
        await lab.service.update_incident("acme", case.incident_id, change, "reviewer")
    closed = await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
        expected_version=renewed.version, status=IncidentStatus.CLOSED, reason="Closing against renewed source verification.",
    ), "reviewer")
    assert closed.status is IncidentStatus.CLOSED and closed.verification_event_id == proof.event_id
    archive = await lab.service.export_incident("acme", case.incident_id)
    assert sha256(archive["content"].encode()).hexdigest() == archive["sha256"]
    exported = json.loads(archive["content"])
    assert {str(old.event_id), str(proof.event_id)} <= {row["event"]["event_id"] for row in exported["events"]}


@pytest.mark.parametrize("binding", ["collector", "source", "control"])
async def test_unrelated_negative_evidence_does_not_invalidate_a_case(lab: Lab, binding: str) -> None:
    case, _ = await resolved(lab, "configuration")
    values: dict[str, object] = {"source": "other-export"} if binding == "source" else {"control": "security_logging"} if binding == "control" else {}
    unrelated = negative(lab, "configuration", NEWER, **values)
    await lab.service.ingest("acme", EventBatch(events=(unrelated,)), "other-collector" if binding == "collector" else "collector-a")
    closed = await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
        expected_version=case.version, status=IncidentStatus.CLOSED, reason="Unrelated observations do not invalidate this case.",
    ), "reviewer")
    assert closed.status is IncidentStatus.CLOSED


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("insecure_id", [1, 3])
async def test_equal_time_secure_observations_cannot_hide_an_insecure_state(lab: Lab, reverse: bool, insecure_id: int) -> None:
    insecure = negative(lab, "configuration", ORIGINAL, event_id=UUID(int=insecure_id))
    secure = negative(lab, "configuration", ORIGINAL, event_id=UUID(int=2), configuration_state="secure")
    events = (secure, insecure) if reverse else (insecure, secure)
    receipt = await lab.service.ingest("acme", EventBatch(events=events), "collector-a")
    assert receipt.detections_created == receipt.incidents_created == 1
    matches, _ = await lab.service.list_detections("acme")
    assert matches[0].event_ids == (insecure.event_id,)


async def test_strictly_newer_secure_state_supersedes_an_older_insecure_observation(lab: Lab) -> None:
    events = (negative(lab, "configuration", ORIGINAL), negative(lab, "configuration", VERIFIED, configuration_state="secure"))
    receipt = await lab.service.ingest("acme", EventBatch(events=events), "collector-a")
    assert receipt.accepted == 2 and receipt.detections_created == 0


class AssuredFixtureAuthenticator(DevelopmentHeaderAuthenticator):
    """Inject trusted assurance for a route test; this is not an IdP or MFA test."""

    async def authenticate(self, authorization: str | None) -> Identity:
        identity = await super().authenticate(authorization)
        if identity.subject == "assured-reviewer":
            context = identity.authentication.model_copy(update={"mfa_satisfied": True, "strength": AuthenticationStrength.MFA})
            return identity.model_copy(update={"authentication": context})
        return identity


async def test_api_renewal_and_closure_keep_mfa_version_and_tenant_guards(lab: Lab, tmp_path: Path) -> None:
    case, _ = await resolved(lab, "configuration")
    proof = verification(lab, "configuration", NEWER)
    await lab.service.ingest("acme", EventBatch(events=(proof,)), "collector-a")
    operations = SqliteOperationalStore(tmp_path / "operations.sqlite3")
    await operations.initialize()
    app = create_app(
        SimulationService(operations, ScenarioCatalog(("shadow-demo",))), ApprovalService(operations),
        HealthService({}), AssuredFixtureAuthenticator(enabled=True), detection_service=lab.service,
        security_settings=SecuritySettings(mfa_required_for_sensitive_actions=True),
    )
    ordinary = {"Authorization": "Bearer development:operator:ordinary#acme"}
    assured = {"Authorization": "Bearer development:operator:assured-reviewer#acme"}
    foreign = {"Authorization": "Bearer development:operator:assured-reviewer#foreign"}
    path = f"/api/v1/incidents/{case.incident_id}/update"
    renewal = {"expected_version": case.version, "status": "resolved", "verification_event_id": str(proof.event_id),
               "reason": "Reviewed newer source verification with assurance."}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        before = await lab.store.snapshot("acme")
        assert (await client.post(path, headers=ordinary, json=renewal)).status_code == 403
        assert (await client.post(path, headers=foreign, json=renewal)).status_code == 404
        assert await lab.store.snapshot("acme") == before
        refreshed = await client.post(path, headers=assured, json=renewal)
        assert refreshed.status_code == 200 and refreshed.json()["verification_event_id"] == str(proof.event_id)
        assert (await client.post(path, headers=assured, json=renewal)).status_code == 409
        closure = {"expected_version": refreshed.json()["version"], "status": "closed", "reason": "Closing the renewed and reviewed investigation."}
        assert (await client.post(path, headers=ordinary, json=closure)).status_code == 403
        assert (await client.post(path, headers=assured, json=closure)).status_code == 200


async def retain_legacy_observation(lab: Lab, event: TelemetryEvent) -> None:
    """Model an immutable observation retained by the previous intake contract."""
    record = StoredEvent(event=event, collector_id="collector-a", received_at=NOW,
                         content_sha256=sha256(event.model_dump_json().encode()).hexdigest())
    async with lab.store.lock("acme"):
        await lab.store.commit("acme", (record,), (), ())


async def test_new_verifications_cannot_mix_control_and_finding_and_reject_atomically(lab: Lab) -> None:
    ambiguous = verification(lab, "vulnerability", NEWER, control="public_access")
    ordinary = negative(lab, "configuration", ORIGINAL)
    before = await lab.store.snapshot("acme")
    with pytest.raises(DetectionValidationError, match="one control or one inventory finding"):
        await lab.service.ingest("acme", EventBatch(events=(ordinary, ambiguous)), "collector-a")
    assert await lab.store.snapshot("acme") == before


@pytest.mark.parametrize("kind", ["configuration", "vulnerability"])
async def test_legacy_ambiguous_failure_is_readable_and_cannot_hide_a_contradiction(lab: Lab, kind: str) -> None:
    case, _ = await resolved(lab, kind)
    failed = verification(lab, "vulnerability", NEWER, control="public_access", outcome="failure")
    await retain_legacy_observation(lab, failed)
    snapshot = await lab.store.snapshot("acme")
    assert any(row.event.event_id == failed.event_id for row in snapshot.events)
    replay = await lab.service.ingest("acme", EventBatch(events=(failed,)), "collector-a")
    assert replay.duplicates == 1 and replay.accepted == 0
    with pytest.raises(IncidentStateError, match="contradictory"):
        await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
            expected_version=case.version, status=IncidentStatus.CLOSED, reason="Closing requires uncontradicted verification.",
        ), "reviewer")
    assert await lab.store.snapshot("acme") == snapshot


@pytest.mark.parametrize("kind", ["configuration", "vulnerability"])
async def test_legacy_ambiguous_success_is_not_eligible_but_can_be_replaced(lab: Lab, kind: str) -> None:
    case, _ = await resolved(lab, kind)
    ambiguous = verification(lab, "vulnerability", VERIFIED + timedelta(seconds=30), control="public_access")
    await retain_legacy_observation(lab, ambiguous)
    assert await lab.service.verification_candidates("acme", case.incident_id) == []
    with pytest.raises(IncidentStateError):
        await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
            expected_version=case.version, status=IncidentStatus.RESOLVED,
            verification_event_id=ambiguous.event_id, reason="Ambiguous verification cannot replace the proof.",
        ), "reviewer")
    replacement = verification(lab, kind, NEWER)
    await lab.service.ingest("acme", EventBatch(events=(replacement,)), "collector-a")
    renewed = await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
        expected_version=case.version, status=IncidentStatus.RESOLVED,
        verification_event_id=replacement.event_id, reason="Replace legacy ambiguity with attributable proof.",
    ), "reviewer")
    assert renewed.verification_event_id == replacement.event_id


@pytest.mark.parametrize("noise", ["other-control", "unknown-outcome", "future"])
async def test_relevant_verification_is_not_buried_by_twenty_ineligible_observations(lab: Lab, noise: str) -> None:
    case, _ = await resolved(lab, "configuration")
    proof = verification(lab, "configuration", NEWER)
    overrides: dict[str, object] = {"control": "transport_security"} if noise == "other-control" else {"outcome": "unknown"} if noise == "unknown-outcome" else {}
    at = NOW + timedelta(seconds=30) if noise == "future" else NOW - timedelta(seconds=30)
    distractions = tuple(verification(lab, "configuration", at, **overrides) for _ in range(21))
    await lab.service.ingest("acme", EventBatch(events=(proof, *distractions)), "collector-a")
    assert [row.event.event_id for row in await lab.service.verification_candidates("acme", case.incident_id)] == [proof.event_id]


@pytest.mark.parametrize("missing", ["detection", "source-event", "collector-binding"])
async def test_incomplete_verification_context_cannot_authorize_closure(lab: Lab, missing: str) -> None:
    case, _ = await resolved(lab, "configuration")
    if missing == "detection":
        lab.store._detections["acme"].pop(case.detection_ids[0])
    elif missing == "source-event":
        lab.store._events["acme"].pop(case.event_ids[0])
    else:
        record = lab.store._events["acme"][case.event_ids[0]]
        lab.store._events["acme"][case.event_ids[0]] = record.model_copy(update={"collector_id": "another-collector"})
    before = await lab.store.snapshot("acme")
    with pytest.raises(DetectionStoreError, match="verification context"):
        await lab.service.update_incident("acme", case.incident_id, IncidentUpdate(
            expected_version=case.version, status=IncidentStatus.CLOSED, reason="Missing context cannot authorize closure.",
        ), "reviewer")
    assert await lab.store.snapshot("acme") == before
    with pytest.raises(DetectionStoreError, match="verification context"):
        await lab.service.verification_candidates("acme", case.incident_id)
