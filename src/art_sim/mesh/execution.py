"""Defense Execution Engine: the only code path that mutates an asset.

Fail-closed at every step: audit must record, the artifact must be intact, the policy is
re-evaluated *now*, preconditions are compare-and-set, and any failure restores the snapshot.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta

from art_sim.mesh.adapter import AdapterError, ConfigAdapter
from art_sim.mesh.audit import MeshAuditTrail
from art_sim.mesh.models import (
    Approval,
    ExecutionResult,
    ExecutionStatus,
    Finding,
    PatchArtifact,
    Policy,
    PolicyResult,
    ValidationRun,
)
from art_sim.mesh.policy import PolicyEngine


class DefenseExecutionEngine:
    def __init__(self, adapter: ConfigAdapter, policy_engine: PolicyEngine, audit: MeshAuditTrail) -> None:
        self._adapter = adapter
        self._policy_engine = policy_engine
        self._audit = audit
        self._done: dict[str, ExecutionResult] = {}
        self._runs: dict[str, list[datetime]] = defaultdict(list)

    def reset(self) -> None:
        self._done.clear()
        self._runs.clear()

    def remember(self, artifact: PatchArtifact, result: ExecutionResult) -> None:
        """Rebuild idempotency and circuit-breaker memory from a persisted execution."""
        if result.status not in (ExecutionStatus.BLOCKED, ExecutionStatus.FAILED):
            self._done[artifact.sha256] = result
        if result.status is not ExecutionStatus.BLOCKED and result.executed_at is not None:
            self._runs[artifact.asset_id].append(result.executed_at)

    def execute(
        self,
        policy: Policy | None,
        finding: Finding,
        artifact: PatchArtifact,
        validation: ValidationRun | None,
        approval: Approval | None = None,
        now: datetime | None = None,
    ) -> ExecutionResult:
        when = now or datetime.now(UTC)

        def blocked(*reasons: str, policy_result: PolicyResult | None = None) -> ExecutionResult:
            return ExecutionResult(
                artifact_sha256=artifact.sha256,
                status=ExecutionStatus.BLOCKED,
                reasons=reasons,
                policy=policy_result,
            )

        previous = self._done.get(artifact.sha256)
        if previous is not None:  # idempotent: the same artifact is never applied twice
            return previous.model_copy(update={"duplicate": True})
        try:
            self._audit.append(artifact.organization_id, "execution.requested", when, artifact=artifact.sha256)
        except Exception:  # noqa: BLE001 - no audit, no execution
            return blocked("audit_unavailable")
        if self._adapter.organization_id != artifact.organization_id:
            return blocked("adapter_tenant_mismatch")
        if not artifact.intact():
            return blocked("artifact_integrity")
        decision = self._policy_engine.decide(policy, finding, artifact, validation, approval, when)
        if not decision.executable or policy is None:
            return blocked(*decision.reasons, policy_result=decision)
        snapshot: str | None = None
        applied: list[str] = []
        in_flight: str | None = None
        try:
            if self._adapter.environment_of(artifact.asset_id) != artifact.environment:
                return blocked("environment_mismatch", policy_result=decision)
            window = timedelta(minutes=policy.execution_window_minutes)
            recent = [t for t in self._runs[artifact.asset_id] if when - t < window]
            if len(recent) >= policy.max_executions_per_asset:
                return blocked("circuit_breaker_open", policy_result=decision)
            self._runs[artifact.asset_id] = [*recent, when]
            snapshot = self._adapter.snapshot(artifact.asset_id)
            for change in artifact.changes:
                in_flight = change.key
                if not self._adapter.compare_and_set(artifact.asset_id, change.key, change.expected_old, change.new_value):
                    in_flight = None  # the CAS refused: that key holds a concurrent writer's value, never restore it
                    for key in applied:
                        self._adapter.restore_key(snapshot, key)
                    result = ExecutionResult(
                        artifact_sha256=artifact.sha256,
                        status=ExecutionStatus.FAILED,
                        reasons=("precondition_changed",),
                        snapshot_id=snapshot,
                        policy=decision,
                        executed_at=when,
                    )
                    self._record(artifact, result, when)
                    return result
                applied.append(change.key)
                in_flight = None
        except AdapterError as exc:
            if snapshot is None:  # failed before touching the asset: nothing to undo
                return blocked(f"adapter_error:{exc}", policy_result=decision)
            # A change may be half-applied: undo it (and the in-flight key) and record the failure.
            status = ExecutionStatus.FAILED
            reasons: tuple[str, ...] = (f"adapter_error:{exc}",)
            try:
                for key in [*applied, *([in_flight] if in_flight else [])]:
                    self._adapter.restore_key(snapshot, key)
            except AdapterError as restore_exc:  # cannot guarantee the asset is back as it was: a human must look
                status, reasons = ExecutionStatus.MANUAL_INTERVENTION, (*reasons, f"restore_failed:{restore_exc}")
            result = ExecutionResult(
                artifact_sha256=artifact.sha256,
                status=status,
                reasons=reasons,
                snapshot_id=snapshot,
                policy=decision,
                executed_at=when,
            )
            self._record(artifact, result, when)
            return result
        result = ExecutionResult(
            artifact_sha256=artifact.sha256,
            status=ExecutionStatus.EXECUTED,
            snapshot_id=snapshot,
            policy=decision,
            executed_at=when,
        )
        self._done[artifact.sha256] = result
        self._record(artifact, result, when)
        return result

    def rollback(self, artifact: PatchArtifact, result: ExecutionResult, now: datetime | None = None) -> ExecutionResult:
        """Restore changed keys; if a key drifted since the patch, do not guess: ask a human."""
        when = now or datetime.now(UTC)
        if result.status is not ExecutionStatus.EXECUTED or result.snapshot_id is None or not artifact.reversible:
            return result.model_copy(update={"status": ExecutionStatus.MANUAL_INTERVENTION, "reasons": ("not_reversible",)})
        current = self._adapter.read(artifact.asset_id)
        if any(current.get(c.key) != c.new_value for c in artifact.changes):
            out = result.model_copy(update={"status": ExecutionStatus.MANUAL_INTERVENTION, "reasons": ("state_drifted",)})
        else:
            for change in artifact.changes:
                self._adapter.restore_key(result.snapshot_id, change.key)
            out = result.model_copy(update={"status": ExecutionStatus.ROLLED_BACK, "reasons": ()})
        self._record(artifact, out, when)
        return out

    def _record(self, artifact: PatchArtifact, result: ExecutionResult, when: datetime) -> None:
        self._audit.append(
            artifact.organization_id,
            f"execution.{result.status.value.lower()}",
            when,
            artifact=artifact.sha256,
            reasons=",".join(result.reasons),
        )
