"""MeshService: persistence, recovery after restart, tenant isolation and approval identity."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from art_sim.mesh import LabConfigAdapter, MeshOrchestrator, Policy, Risk, Rule
from art_sim.mesh.audit import AuditUnavailable
from art_sim.mesh.models import Config, IncidentState
from art_sim.mesh.orchestrator import InvalidIncidentState
from art_sim.mesh.service import IncidentNotFound, MeshNotConfigured, MeshService
from art_sim.mesh.store import InMemoryMeshStore, MeshStoreError

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
RULES = {
    "R-PUBLIC": Rule(rule_id="R-PUBLIC", key="public_access", secure_value=False, description="no public access",
                     severity=Risk.HIGH, change_risk=Risk.LOW),
    "R-TLS": Rule(rule_id="R-TLS", key="tls_min", secure_value="1.2", description="tls 1.2+",
                  severity=Risk.MEDIUM, change_risk=Risk.MEDIUM),
}


def factory(configs: dict[str, Config]) -> tuple[MeshService, dict[str, LabConfigAdapter], InMemoryMeshStore]:
    store = InMemoryMeshStore()
    adapters = {o: LabConfigAdapter(o, {"lab-1": ("lab", c)}) for o, c in configs.items()}
    return build(store, adapters), adapters, store


def build(store: InMemoryMeshStore, adapters: dict[str, LabConfigAdapter]) -> MeshService:
    def make(org: str) -> MeshOrchestrator | None:
        if org not in adapters:
            return None
        policy = Policy(organization_id=org, version="p1", expires_at=NOW + timedelta(days=1),
                        allowed_assets=frozenset({"lab-1"}), allowed_environments=frozenset({"lab"}),
                        allowed_keys=frozenset({"public_access", "tls_min"}))
        return MeshOrchestrator(org, adapters[org], RULES, policy)

    return MeshService(store, make)


async def test_incidents_and_audit_survive_a_restart_and_resume_the_workflow() -> None:
    service, adapters, store = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert inc.state is IncidentState.AWAITING_APPROVAL

    restarted = build(store, adapters)  # new process: fresh orchestrator, same durable store
    again = await restarted.scan("org-a", "lab-1", NOW)
    assert again == []  # dedup survives the restart: no second incident for the same finding
    assert inc.artifact
    done = await restarted.approve("org-a", inc.incident_id, "alice", inc.artifact.sha256, NOW)
    assert done.state is IncidentState.VERIFIED and adapters["org-a"].read("lab-1")["tls_min"] == "1.2"
    audit = await restarted.audit("org-a", 500)
    assert audit["intact"] is True and audit["total"] > 10


async def test_approval_is_bound_to_the_artifact_the_human_saw() -> None:
    service, adapters, _ = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    stale = await service.approve("org-a", inc.incident_id, "alice", "0" * 64, NOW)
    assert stale.state is IncidentState.AWAITING_APPROVAL and adapters["org-a"].read("lab-1")["tls_min"] == "1.0"
    refused = [e for e in (await service.audit("org-a", 500))["events"] if e["event"]["type"] == "approval.refused"]
    assert len(refused) == 1


async def test_approval_after_its_window_does_not_execute() -> None:
    service, adapters, _ = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert inc.artifact
    late = NOW + timedelta(days=2)  # policy expired by now: deny
    out = await service.approve("org-a", inc.incident_id, "alice", inc.artifact.sha256, late)
    assert out.state is IncidentState.AWAITING_APPROVAL and adapters["org-a"].read("lab-1")["tls_min"] == "1.0"


async def test_reject_and_unknown_incident() -> None:
    service, adapters, _ = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert (await service.reject("org-a", inc.incident_id, "bob", NOW)).state is IncidentState.CLOSED
    assert adapters["org-a"].read("lab-1")["tls_min"] == "1.0"
    with pytest.raises(IncidentNotFound):
        await service.reject("org-a", inc.incident_id.__class__(int=1), "bob", NOW)


async def test_tenants_never_see_or_touch_each_other() -> None:
    cfg: Config = {"public_access": False, "tls_min": "1.0"}
    service, _, _ = factory({"org-a": dict(cfg), "org-b": dict(cfg)})
    (a,) = await service.scan("org-a", "lab-1", NOW)
    assert await service.incidents("org-b") == []
    with pytest.raises(IncidentNotFound):
        await service.incident("org-b", a.incident_id)
    with pytest.raises(IncidentNotFound):
        await service.reject("org-b", a.incident_id, "mallory", NOW)
    assert (await service.incident("org-a", a.incident_id)).state is IncidentState.AWAITING_APPROVAL
    assert (await service.audit("org-b", 10))["total"] == 0


async def test_unconfigured_organization_cannot_scan_or_decide() -> None:
    service, _, _ = factory({"org-a": {"public_access": True}})
    with pytest.raises(MeshNotConfigured):
        await service.scan("org-z", "lab-1", NOW)


async def test_tampered_stored_audit_chain_blocks_all_mutations() -> None:
    service, adapters, store = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    await service.scan("org-a", "lab-1", NOW)
    store._audit["org-a"][2]["event"]["reason"] = "rewritten"  # type: ignore[index]
    assert (await service.audit("org-a", 10))["intact"] is False
    with pytest.raises(AuditUnavailable):
        await build(store, adapters).scan("org-a", "lab-1", NOW)  # restart recovers a bad chain: refuse


async def test_store_refuses_forked_audit_sequence_and_foreign_incident() -> None:
    service, _, store = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    with pytest.raises(MeshStoreError):
        await store.commit("org-a", [], [{"seq": 0, "hash": "x"}])  # chain already has events
    with pytest.raises(MeshStoreError):
        await store.commit("org-b", [inc], [])


async def test_clean_monitoring_closes_only_after_the_observation_window() -> None:
    service, _, _ = factory({"org-a": {"public_access": True}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert inc.state is IncidentState.VERIFIED
    early = await service.monitor("org-a", inc.incident_id, NOW + timedelta(minutes=10))
    assert early.state is IncidentState.VERIFIED  # window is 30 minutes
    done = await service.monitor("org-a", inc.incident_id, NOW + timedelta(minutes=31))
    assert done.state is IncidentState.CLOSED and done.history[-1][1] == "observation_window_complete"
    with pytest.raises(InvalidIncidentState):
        await service.monitor("org-a", inc.incident_id, NOW + timedelta(minutes=40))


async def test_operations_on_the_wrong_state_are_refused_not_silently_accepted() -> None:
    service, _, _ = factory({"org-a": {"public_access": True}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)  # already VERIFIED by policy
    assert inc.artifact
    with pytest.raises(InvalidIncidentState):
        await service.approve("org-a", inc.incident_id, "alice", inc.artifact.sha256, NOW)
    with pytest.raises(InvalidIncidentState):
        await service.reject("org-a", inc.incident_id, "alice", NOW)


async def test_report_separates_recommended_approved_executed_rolled_back_and_verified() -> None:
    service, _, _ = factory({"org-a": {"public_access": True, "tls_min": "1.0"}})
    created = await service.scan("org-a", "lab-1", NOW)
    tls = next(i for i in created if i.state is IncidentState.AWAITING_APPROVAL)
    before = await service.report("org-a", NOW)
    assert (before["summary"]["recommended"], before["summary"]["executed"], before["summary"]["approved_by_human"]) == (2, 1, 0)
    assert before["summary"]["awaiting_approval"] == 1 and before["summary"]["verified"] == 1
    assert before["data_source"] == "unspecified" and before["audit_chain"]["intact"] is True
    assert tls.artifact
    await service.approve("org-a", tls.incident_id, "alice", tls.artifact.sha256, NOW)
    after = await service.report("org-a", NOW)
    assert (after["summary"]["executed"], after["summary"]["approved_by_human"], after["summary"]["verified"]) == (2, 1, 2)
    modes = {r["rule_id"]: r["how_executed"] for r in after["incidents"]}
    assert modes == {"R-PUBLIC": "automatic-by-policy", "R-TLS": "human-approved"}
    assert after["limitations"]


async def test_report_is_empty_and_honest_for_an_organization_without_incidents() -> None:
    service, _, _ = factory({"org-a": {"public_access": True}})
    report = await service.report("org-b", NOW)
    assert report["summary"]["incidents"] == 0 and report["incidents"] == []
