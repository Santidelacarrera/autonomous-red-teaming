"""MeshService: persistence, recovery after restart, tenant isolation and approval identity."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from art_sim.mesh import LabConfigAdapter, MeshOrchestrator, Policy, Risk, Rule
from art_sim.mesh.adapter import AdapterError
from art_sim.mesh.audit import AuditUnavailable
from art_sim.mesh.models import Config, IncidentState
from art_sim.mesh.orchestrator import InvalidIncidentState
from art_sim.mesh.service import ApproverRejected, IncidentNotFound, MeshNotConfigured, MeshService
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
        policy = Policy(organization_id=org, version="p1", expires_at=NOW + timedelta(days=1), allow_automatic_execution=True,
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
    assert await service.incidents("org-b") == ([], 0)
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
    clock = [0.0]
    service, adapters, store = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    service._clock = lambda: clock[0]
    await service.scan("org-a", "lab-1", NOW)
    store._audit["org-a"][2]["event"]["reason"] = "rewritten"  # type: ignore[index]
    clock[0] += 901.0  # the verified prefix is re-checked in full once VERIFY_INTERVAL has passed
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


class _CountingStore(InMemoryMeshStore):
    """Counts how much of the audit chain each call reads."""

    def __init__(self) -> None:
        super().__init__()
        self.full_reads = 0
        self.tail_reads = 0

    async def audit_tail(self, organization_id: str, after_seq: int | None) -> list[dict[str, object]]:
        if after_seq is None:
            self.full_reads += 1
        else:
            self.tail_reads += 1
        return await super().audit_tail(organization_id, after_seq)


async def test_mutations_read_only_the_audit_tail_between_periodic_full_verifications() -> None:
    clock = [0.0]
    store = _CountingStore()
    adapters = {"org-a": LabConfigAdapter("org-a", {"lab-1": ("lab", {"public_access": False, "tls_min": "1.0"})})}
    service = build(store, adapters)
    service._clock = lambda: clock[0]
    (inc,) = await service.scan("org-a", "lab-1", NOW)  # first mutation: full verification
    assert store.full_reads == 1
    for _ in range(3):  # cheap mutations: tail only
        await service.monitor("org-a", inc.incident_id, NOW) if inc.state is IncidentState.VERIFIED else await service.scan("org-a", "lab-1", NOW)
    assert store.full_reads == 1 and store.tail_reads >= 3
    clock[0] += 901.0  # past VERIFY_INTERVAL
    await service.scan("org-a", "lab-1", NOW)
    assert store.full_reads == 2


async def test_audit_and_report_read_a_bounded_window_not_the_whole_chain() -> None:
    store = _CountingStore()
    adapters = {"org-a": LabConfigAdapter("org-a", {"lab-1": ("lab", {"public_access": False, "tls_min": "1.0"})})}
    service = build(store, adapters)
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert inc.artifact
    await service.approve("org-a", inc.incident_id, "alice", inc.artifact.sha256, NOW)
    full_before = store.full_reads
    for _ in range(3):
        audit = await service.audit("org-a", 2)
        await service.report("org-a", NOW)
    assert audit["intact"] is True and len(audit["events"]) == 2 and audit["total"] > 10
    assert audit["events"][-1]["seq"] == audit["total"] - 1
    assert store.full_reads == full_before  # only the incremental tail is read between full verifications
    assert (await service.audit("org-b", 2))["total"] == 0


async def test_tampering_after_a_verified_prefix_is_caught_by_the_next_full_verification() -> None:
    clock = [0.0]
    service, _, store = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    service._clock = lambda: clock[0]
    await service.scan("org-a", "lab-1", NOW)
    store._audit["org-a"][1]["event"]["reason"] = "rewritten"  # type: ignore[index]
    await service.scan("org-a", "lab-1", NOW)  # prefix cached as verified: a cheap mutation still runs
    clock[0] += 901.0
    with pytest.raises(AuditUnavailable):
        await service.scan("org-a", "lab-1", NOW)
    assert (await service.audit("org-a", 5))["intact"] is False


async def test_unsafe_approver_identities_are_refused_not_written_to_the_audit() -> None:
    service, _, _ = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert inc.artifact
    for bad in ("evil\nuser:ceo", "a b", "x" * 200, ""):
        with pytest.raises(ApproverRejected):
            await service.approve("org-a", inc.incident_id, bad, inc.artifact.sha256, NOW)
        with pytest.raises(ApproverRejected):
            await service.reject("org-a", inc.incident_id, bad, NOW)
    assert (await service.incident("org-a", inc.incident_id)).state is IncidentState.AWAITING_APPROVAL


async def test_auth0_style_subjects_can_approve_reject_and_close() -> None:
    service, adapters, _ = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert inc.artifact
    done = await service.approve("org-a", inc.incident_id, "auth0|abc123", inc.artifact.sha256, NOW)
    assert done.state is IncidentState.VERIFIED and adapters["org-a"].read("lab-1")["tls_min"] == "1.2"
    assert ("APPROVED", "approved_by=user:auth0|abc123") in [(s.value, r) for s, r in done.history]
    closed = await service.close("org-a", inc.incident_id, "google-oauth2|1234567890", NOW)
    assert closed.state is IncidentState.CLOSED
    assert (await service.audit("org-a", 500))["intact"] is True


async def test_listing_is_paginated_and_counts_closed_history() -> None:
    service, _, _ = factory({"org-a": {"public_access": True, "tls_min": "1.0"}})
    await service.scan("org-a", "lab-1", NOW)
    page, total = await service.incidents("org-a", limit=1, offset=0)
    assert total == 2 and len(page) == 1
    rest, _ = await service.incidents("org-a", limit=1, offset=1)
    assert len(rest) == 1 and rest[0].incident_id != page[0].incident_id


async def test_circuit_breaker_is_a_sliding_window_not_a_lifetime_cap() -> None:
    pol = Policy(organization_id="org-a", version="p", expires_at=NOW + timedelta(days=2), allow_automatic_execution=True,
                 allowed_assets=frozenset({"lab-1"}), allowed_environments=frozenset({"lab"}),
                 allowed_keys=frozenset({"public_access"}), max_executions_per_asset=2, execution_window_minutes=60)
    adapter = LabConfigAdapter("org-a", {"lab-1": ("lab", {"public_access": True})})
    service = MeshService(InMemoryMeshStore(), lambda org: MeshOrchestrator(org, adapter, RULES, pol))

    async def flap(at: datetime) -> IncidentState:
        adapter.tamper("lab-1", "public_access", True)  # the misconfiguration comes back
        (inc,) = await service.scan("org-a", "lab-1", at)
        if inc.state is IncidentState.VERIFIED:
            await service.monitor("org-a", inc.incident_id, at + timedelta(minutes=31))  # window clean -> CLOSED
        return inc.state

    assert await flap(NOW) is IncidentState.VERIFIED
    assert await flap(NOW + timedelta(minutes=35)) is IncidentState.VERIFIED
    assert await flap(NOW + timedelta(minutes=40)) is IncidentState.BLOCKED  # 2 runs inside the hour: breaker open
    assert adapter.read("lab-1")["public_access"] is True  # nothing was applied while open
    blocked = [i for i in (await service.incidents("org-a"))[0] if i.state is IncidentState.BLOCKED]
    assert len(blocked) == 1 and blocked[0].history[-1][1] == "execution_blocked:circuit_breaker_open"
    assert await service.scan("org-a", "lab-1", NOW + timedelta(minutes=200)) == []  # still open: no loop
    closed = await service.close("org-a", blocked[0].incident_id, "alice", NOW + timedelta(minutes=200))
    assert closed.state is IncidentState.CLOSED and closed.history[-1][1] == "closed_by=user:alice"
    assert await flap(NOW + timedelta(minutes=201)) is IncidentState.VERIFIED  # window moved on and a human closed it


class _FlakyAdapter(LabConfigAdapter):
    """Connector that loses the network on its Nth read (right after the change was applied)."""

    def __init__(self, fail_on_read: int) -> None:
        super().__init__("org-a", {"lab-1": ("lab", {"public_access": True})})
        self._reads, self._fail_on = 0, fail_on_read

    def read(self, asset_id: str) -> Config:
        self._reads += 1
        if self._reads == self._fail_on:
            raise AdapterError("connection reset")
        return super().read(asset_id)


async def test_a_connector_failure_after_the_change_blocks_the_incident_instead_of_leaving_it_stuck() -> None:
    adapter = _FlakyAdapter(fail_on_read=5)  # detect, analyse, validate, pre-change reference, then the post-change verification
    store = InMemoryMeshStore()
    service = MeshService(store, lambda org: MeshOrchestrator(org, adapter, RULES, _policy("org-a")))
    with pytest.raises(AdapterError):
        await service.scan("org-a", "lab-1", NOW)
    (inc,), _ = await service.incidents("org-a")
    assert inc.state is IncidentState.BLOCKED and inc.history[-1][1] == "interrupted:AdapterError"
    assert inc.execution is not None and inc.execution.status.value == "EXECUTED"  # what happened is on record
    assert adapter.read("lab-1")["public_access"] is False
    closed = await service.close("org-a", inc.incident_id, "alice", NOW)  # a person can resolve it
    assert closed.state is IncidentState.CLOSED
    assert (await service.audit("org-a", 5))["intact"] is True


async def test_an_exception_while_analysing_blocks_that_incident_but_keeps_finished_ones() -> None:
    adapter = _FlakyAdapter(fail_on_read=999)
    adapter.tamper("lab-1", "tls_min", "1.0")
    rules = {k: RULES[k] for k in ("R-PUBLIC", "R-TLS")}
    adapter._reads = 0
    adapter._fail_on = 6  # R-PUBLIC (reads 2-4) completes; R-TLS fails while analysing
    service = MeshService(InMemoryMeshStore(), lambda org: MeshOrchestrator(org, adapter, rules, _policy("org-a", keys=("public_access", "tls_min"))))
    with pytest.raises(AdapterError):
        await service.scan("org-a", "lab-1", NOW)
    incidents, _ = await service.incidents("org-a")
    states = {i.finding.rule_id: i.state for i in incidents}
    assert states["R-PUBLIC"] is IncidentState.VERIFIED  # finished work is not undone
    assert states["R-TLS"] is IncidentState.BLOCKED


async def test_an_old_validation_does_not_authorise_a_late_approval() -> None:
    service = MeshService(
        InMemoryMeshStore(),
        lambda org: MeshOrchestrator(
            org, LabConfigAdapter(org, {"lab-1": ("lab", {"public_access": False, "tls_min": "1.0"})}), RULES,
            _policy(org, days=10, keys=("public_access", "tls_min")),
        ),
    )
    (inc,) = await service.scan("org-a", "lab-1", NOW)
    assert inc.artifact
    late = await service.approve("org-a", inc.incident_id, "alice", inc.artifact.sha256, NOW + timedelta(days=2))
    assert late.state is IncidentState.AWAITING_APPROVAL and late.refusal is not None and "too old" in late.refusal
    fresh = await service.approve("org-a", inc.incident_id, "alice", inc.artifact.sha256, NOW + timedelta(hours=1))
    assert fresh.state is IncidentState.VERIFIED and fresh.refusal is None


def _policy(org: str, days: int = 2, keys: tuple[str, ...] = ("public_access",)) -> Policy:
    return Policy(organization_id=org, version="p", expires_at=NOW + timedelta(days=days), allow_automatic_execution=True, allowed_assets=frozenset({"lab-1"}),
                  allowed_environments=frozenset({"lab"}), allowed_keys=frozenset(keys))


async def test_concurrent_mutations_of_one_organization_are_serialized_and_complete() -> None:
    import asyncio

    service, _, _ = factory({"org-a": {"public_access": False, "tls_min": "1.0"}})
    results = await asyncio.wait_for(asyncio.gather(*[service.scan("org-a", "lab-1", NOW) for _ in range(3)]), timeout=10)
    assert sorted(len(r) for r in results) == [0, 0, 1]  # one scan creates the incident, the others dedup
