"""Direct tests of ``DefenseExecutionEngine``: the only code path that mutates an asset."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from art_sim.mesh.adapter import AdapterError, LabConfigAdapter
from art_sim.mesh.audit import MeshAuditTrail
from art_sim.mesh.execution import DefenseExecutionEngine
from art_sim.mesh.models import (
    Approval,
    Certainty,
    Config,
    ConfigChange,
    ExecutionResult,
    ExecutionStatus,
    Finding,
    PatchArtifact,
    Policy,
    Risk,
    Scalar,
    ValidationRun,
    ValidationStatus,
)
from art_sim.mesh.policy import PolicyEngine

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
ORG = "org-a"
ASSET = "lab-1"


def policy(**kw: object) -> Policy:
    base: dict[str, object] = {
        "organization_id": ORG, "version": "p1", "expires_at": NOW + timedelta(days=1),
        "allowed_assets": frozenset({ASSET}), "allowed_environments": frozenset({"lab"}),
        "allowed_keys": frozenset({"public_access", "tls_min"}),
        "allow_automatic_execution": True,
    }
    return Policy(**{**base, **kw})  # type: ignore[arg-type]


def finding() -> Finding:
    return Finding(organization_id=ORG, asset_id=ASSET, rule_id="R-PUBLIC",
                   certainty=Certainty.CONFIRMED, evidence_ref="e" * 8, detected_by="agent:x")


def patch(f: Finding, changes: tuple[ConfigChange, ...] | None = None, **kw: object) -> PatchArtifact:
    base: dict[str, object] = {
        "organization_id": ORG, "asset_id": ASSET, "environment": "lab", "finding_id": f.finding_id,
        "rule_id": "R-PUBLIC", "risk": Risk.LOW, "reversible": True, "proposed_by": "agent:patch",
        "rationale": "close public access",
        "changes": changes or (ConfigChange(key="public_access", expected_old=True, new_value=False),),
    }
    return PatchArtifact(**{**base, **kw}).sealed()  # type: ignore[arg-type]


def passed(art: PatchArtifact) -> ValidationRun:
    return ValidationRun(artifact_sha256=art.sha256, status=ValidationStatus.PASSED, checks={},
                         environment="sandbox", validated_by="agent:v", validated_at=NOW)


class Broken(MeshAuditTrail):
    def append(self, organization_id: str, event_type: str, at: datetime, **fields: str) -> None:
        raise RuntimeError("disk full")


class Exploding(LabConfigAdapter):
    def snapshot(self, asset_id: str) -> str:
        raise AdapterError("backend down")


def setup(
    config: Config | None = None, audit: MeshAuditTrail | None = None
) -> tuple[DefenseExecutionEngine, LabConfigAdapter, MeshAuditTrail]:
    cfg: Config = config if config is not None else {"public_access": True, "tls_min": "1.0"}
    adapter = LabConfigAdapter(ORG, {ASSET: ("lab", cfg)})
    trail = audit or MeshAuditTrail()
    return DefenseExecutionEngine(adapter, PolicyEngine(), trail), adapter, trail


def run(engine: DefenseExecutionEngine, art: PatchArtifact, f: Finding, pol: Policy | None = None,
        approval: Approval | None = None, now: datetime = NOW) -> ExecutionResult:
    return engine.execute(pol or policy(), f, art, passed(art), approval, now)


def test_low_risk_validated_patch_is_applied_with_snapshot_and_audit() -> None:
    engine, adapter, trail = setup()
    f = finding()
    out = run(engine, patch(f), f)
    assert out.status is ExecutionStatus.EXECUTED and out.snapshot_id and out.executed_at == NOW
    assert adapter.read(ASSET)["public_access"] is False
    types = [e["event"]["type"] for e in trail.events(ORG)]  # type: ignore[index]
    assert types == ["execution.requested", "execution.executed"] and trail.verify(ORG)


def test_same_artifact_is_never_applied_twice() -> None:
    engine, adapter, trail = setup()
    f = finding()
    art = patch(f)
    first = run(engine, art, f)
    adapter.tamper(ASSET, "public_access", True)  # drift back: a replay must not re-apply
    again = run(engine, art, f, now=NOW + timedelta(minutes=1))
    assert again.duplicate and again.execution_id == first.execution_id
    assert adapter.read(ASSET)["public_access"] is True
    assert len(trail.events(ORG)) == 2  # the replay is short-circuited before any new audit event


def test_audit_failure_blocks_before_touching_the_asset() -> None:
    engine, adapter, _ = setup(audit=Broken())
    f = finding()
    out = run(engine, patch(f), f)
    assert out.status is ExecutionStatus.BLOCKED and out.reasons == ("audit_unavailable",)
    assert adapter.read(ASSET)["public_access"] is True


def test_adapter_for_another_tenant_is_refused() -> None:
    adapter = LabConfigAdapter("org-b", {ASSET: ("lab", {"public_access": True})})
    engine = DefenseExecutionEngine(adapter, PolicyEngine(), MeshAuditTrail())
    f = finding()
    out = run(engine, patch(f), f)
    assert out.status is ExecutionStatus.BLOCKED and out.reasons == ("adapter_tenant_mismatch",)
    assert adapter.read(ASSET)["public_access"] is True


def test_tampered_artifact_is_blocked_and_not_applied() -> None:
    engine, adapter, _ = setup()
    f = finding()
    art = patch(f)
    forged = art.model_copy(update={"changes": (ConfigChange(key="tls_min", expected_old="1.0", new_value="x"),)})
    out = engine.execute(policy(), f, forged, passed(art), None, NOW)
    assert out.status is ExecutionStatus.BLOCKED and out.reasons == ("artifact_integrity",)
    assert adapter.read(ASSET) == {"public_access": True, "tls_min": "1.0"}


def test_policy_denial_is_blocked_with_the_policy_reasons() -> None:
    engine, adapter, _ = setup()
    f = finding()
    art = patch(f)
    outs = [
        engine.execute(None, f, art, passed(art), None, NOW),
        run(engine, art, f, policy(allowed_keys=frozenset({"other"}))),
        run(engine, art, f, policy(expires_at=NOW)),
    ]
    assert all(o.status is ExecutionStatus.BLOCKED and o.reasons and o.policy is not None for o in outs[1:])
    assert outs[0].status is ExecutionStatus.BLOCKED and outs[0].reasons
    assert adapter.read(ASSET)["public_access"] is True


def test_medium_risk_needs_a_valid_human_approval() -> None:
    engine, adapter, _ = setup()
    f = finding()
    art = patch(f, risk=Risk.MEDIUM)
    assert run(engine, art, f).status is ExecutionStatus.BLOCKED
    approval = Approval(organization_id=ORG, approver="user:alice", artifact_sha256=art.sha256,
                        asset_id=ASSET, environment="lab", granted_at=NOW,
                        expires_at=NOW + timedelta(hours=1))
    assert run(engine, art, f, approval=approval).status is ExecutionStatus.EXECUTED
    assert adapter.read(ASSET)["public_access"] is False


def test_environment_drift_between_artifact_and_asset_is_blocked() -> None:
    engine, adapter, _ = setup()
    f = finding()
    out = run(engine, patch(f, environment="prod"), f, policy(allowed_environments=frozenset({"prod"})))
    assert out.status is ExecutionStatus.BLOCKED and out.reasons == ("environment_mismatch",)
    assert adapter.read(ASSET)["public_access"] is True


def test_circuit_breaker_opens_after_max_executions_in_the_window() -> None:
    engine, adapter, _ = setup({"public_access": True, "tls_min": "1.0"})
    f = finding()
    pol = policy(max_executions_per_asset=1, execution_window_minutes=10)
    assert run(engine, patch(f), f, pol).status is ExecutionStatus.EXECUTED
    adapter.tamper(ASSET, "public_access", True)
    second = patch(f, changes=(ConfigChange(key="public_access", expected_old=True, new_value=False),),
                   rationale="again")  # different artifact -> not an idempotent replay
    assert run(engine, second, f, pol, now=NOW + timedelta(minutes=5)).reasons == ("circuit_breaker_open",)
    # once the window has passed the breaker closes again
    assert run(engine, second, f, pol, now=NOW + timedelta(minutes=11)).status is ExecutionStatus.EXECUTED


def test_blocked_attempts_do_not_consume_the_circuit_breaker() -> None:
    engine, _, _ = setup()
    f = finding()
    pol = policy(max_executions_per_asset=1)
    bad = patch(f, risk=Risk.MEDIUM)  # blocked: no approval
    for i in range(3):
        assert run(engine, bad, f, pol, now=NOW + timedelta(seconds=i)).status is ExecutionStatus.BLOCKED
    assert run(engine, patch(f), f, pol, now=NOW + timedelta(seconds=5)).status is ExecutionStatus.EXECUTED


def test_failed_precondition_restores_keys_already_applied() -> None:
    engine, adapter, _ = setup({"public_access": True, "tls_min": "1.0"})
    f = finding()
    art = patch(f, changes=(
        ConfigChange(key="public_access", expected_old=True, new_value=False),
        ConfigChange(key="tls_min", expected_old="0.9", new_value="1.2"),  # stale expectation
    ))
    out = run(engine, art, f)
    assert out.status is ExecutionStatus.FAILED and out.reasons == ("precondition_changed",)
    assert adapter.read(ASSET) == {"public_access": True, "tls_min": "1.0"}  # all-or-nothing


def test_failed_execution_can_be_retried_but_is_audited() -> None:
    engine, adapter, trail = setup()
    f = finding()
    art = patch(f, changes=(ConfigChange(key="tls_min", expected_old="0.9", new_value="1.2"),))
    assert run(engine, art, f).status is ExecutionStatus.FAILED
    adapter.tamper(ASSET, "tls_min", "0.9")  # world now matches the precondition
    assert run(engine, art, f, now=NOW + timedelta(seconds=1)).status is ExecutionStatus.EXECUTED
    kinds = [e["event"]["type"] for e in trail.events(ORG)]  # type: ignore[index]
    assert "execution.failed" in kinds and kinds[-1] == "execution.executed"


def test_type_mismatched_expected_value_fails_the_precondition() -> None:
    engine, adapter, _ = setup({"public_access": 1, "tls_min": "1.0"})  # int 1 is not bool True
    f = finding()
    out = run(engine, patch(f), f)
    assert out.status is ExecutionStatus.FAILED and adapter.read(ASSET)["public_access"] == 1


def test_adapter_error_is_a_block_not_a_crash() -> None:
    adapter = Exploding(ORG, {ASSET: ("lab", {"public_access": True})})
    engine = DefenseExecutionEngine(adapter, PolicyEngine(), MeshAuditTrail())
    f = finding()
    out = run(engine, patch(f), f)
    assert out.status is ExecutionStatus.BLOCKED and out.reasons == ("adapter_error:backend down",)
    assert adapter.read(ASSET)["public_access"] is True


class FlakyOnSecond(LabConfigAdapter):
    """Applies the first change, then the backend dies mid-way through the second."""

    fail_restore = False

    def compare_and_set(self, asset_id: str, key: str, expected: Scalar, new: Scalar) -> bool:
        if key == "tls_min":
            raise AdapterError("backend died")
        return super().compare_and_set(asset_id, key, expected, new)

    def restore_key(self, snapshot_id: str, key: str) -> None:
        if self.fail_restore:
            raise AdapterError("restore refused")
        super().restore_key(snapshot_id, key)


def _two_changes(f: Finding) -> PatchArtifact:
    return patch(f, changes=(
        ConfigChange(key="public_access", expected_old=True, new_value=False),
        ConfigChange(key="tls_min", expected_old="1.0", new_value="1.2"),
    ))


def test_adapter_error_mid_apply_restores_applied_keys_and_is_recorded() -> None:
    adapter = FlakyOnSecond(ORG, {ASSET: ("lab", {"public_access": True, "tls_min": "1.0"})})
    trail = MeshAuditTrail()
    engine = DefenseExecutionEngine(adapter, PolicyEngine(), trail)
    f = finding()
    out = run(engine, _two_changes(f), f)
    assert out.status is ExecutionStatus.FAILED and out.reasons == ("adapter_error:backend died",)
    assert out.snapshot_id is not None and out.executed_at == NOW
    assert adapter.read(ASSET) == {"public_access": True, "tls_min": "1.0"}  # first change undone
    kinds = [e["event"]["type"] for e in trail.events(ORG)]  # type: ignore[index]
    assert kinds == ["execution.requested", "execution.failed"]


def test_adapter_error_mid_apply_with_failed_restore_needs_a_human() -> None:
    adapter = FlakyOnSecond(ORG, {ASSET: ("lab", {"public_access": True, "tls_min": "1.0"})})
    adapter.fail_restore = True
    engine = DefenseExecutionEngine(adapter, PolicyEngine(), MeshAuditTrail())
    f = finding()
    out = run(engine, _two_changes(f), f)
    assert out.status is ExecutionStatus.MANUAL_INTERVENTION
    assert out.reasons[0] == "adapter_error:backend died" and out.reasons[1].startswith("restore_failed:")


def test_rollback_restores_state_and_is_audited() -> None:
    engine, adapter, trail = setup()
    f = finding()
    art = patch(f)
    done = run(engine, art, f)
    out = engine.rollback(art, done, NOW + timedelta(minutes=1))
    assert out.status is ExecutionStatus.ROLLED_BACK
    assert adapter.read(ASSET)["public_access"] is True
    assert trail.events(ORG)[-1]["event"]["type"] == "execution.rolled_back"  # type: ignore[index]


def test_rollback_refuses_to_guess_when_state_drifted() -> None:
    engine, adapter, _ = setup()
    f = finding()
    art = patch(f)
    done = run(engine, art, f)
    adapter.tamper(ASSET, "public_access", "someone-else")
    out = engine.rollback(art, done)
    assert out.status is ExecutionStatus.MANUAL_INTERVENTION and out.reasons == ("state_drifted",)
    assert adapter.read(ASSET)["public_access"] == "someone-else"


def test_rollback_of_irreversible_or_unexecuted_change_needs_a_human() -> None:
    engine, adapter, _ = setup()
    f = finding()
    irreversible = patch(f, reversible=False, risk=Risk.MEDIUM)
    approval = Approval(organization_id=ORG, approver="user:alice", artifact_sha256=irreversible.sha256,
                        asset_id=ASSET, environment="lab", granted_at=NOW,
                        expires_at=NOW + timedelta(hours=1))
    done = run(engine, irreversible, f, approval=approval)
    assert done.status is ExecutionStatus.EXECUTED
    out = engine.rollback(irreversible, done)
    assert out.status is ExecutionStatus.MANUAL_INTERVENTION and out.reasons == ("not_reversible",)
    assert adapter.read(ASSET)["public_access"] is False
    blocked = ExecutionResult(artifact_sha256="x", status=ExecutionStatus.BLOCKED)
    assert engine.rollback(patch(f), blocked).status is ExecutionStatus.MANUAL_INTERVENTION


def test_remember_rebuilds_idempotency_and_breaker_from_persisted_results() -> None:
    engine, adapter, _ = setup()
    f = finding()
    art = patch(f)
    persisted = ExecutionResult(artifact_sha256=art.sha256, status=ExecutionStatus.EXECUTED,
                                snapshot_id="s", executed_at=NOW)
    engine.remember(art, persisted)
    again = run(engine, art, f, now=NOW + timedelta(minutes=1))
    assert again.duplicate and adapter.read(ASSET)["public_access"] is True

    engine2, _, _ = setup()
    blocked = ExecutionResult(artifact_sha256=art.sha256, status=ExecutionStatus.BLOCKED)
    engine2.remember(art, blocked)  # blocked results are neither idempotent nor count toward the breaker
    assert run(engine2, art, f).status is ExecutionStatus.EXECUTED

    engine3, _, _ = setup()
    failed = ExecutionResult(artifact_sha256=art.sha256, status=ExecutionStatus.FAILED, executed_at=NOW)
    engine3.remember(art, failed)  # failures count toward the breaker but may be retried
    pol = policy(max_executions_per_asset=1)
    assert run(engine3, art, f, pol, now=NOW + timedelta(minutes=1)).reasons == ("circuit_breaker_open",)


def test_reset_forgets_idempotency_and_breaker_memory() -> None:
    engine, adapter, _ = setup()
    f = finding()
    art = patch(f)
    run(engine, art, f)
    engine.reset()
    adapter.tamper(ASSET, "public_access", True)
    out = run(engine, art, f, now=NOW + timedelta(minutes=1))
    assert out.status is ExecutionStatus.EXECUTED and not out.duplicate
