"""Mesh Orchestrator: owns workflow state; agents propose, policy/validation/execution decide.

One orchestrator instance serves exactly one organization (tenant isolation by construction).
Runtime agents here are deterministic rule-based components behind the same identity/allowlist
contract a model-backed agent would use; no LLM is called anywhere in this package.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import TypeVar
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from art_sim.mesh.adapter import ConfigAdapter
from art_sim.mesh.agents import AgentIdentity, AgentMessage, AgentRegistry, MessageBus, Role, Tool
from art_sim.mesh.audit import Head, MeshAuditTrail
from art_sim.mesh.execution import DefenseExecutionEngine
from art_sim.mesh.models import (
    TRANSITIONS,
    Approval,
    Certainty,
    ConfigChange,
    ExecutionResult,
    ExecutionStatus,
    Finding,
    IncidentState,
    PatchArtifact,
    Policy,
    PolicyDecision,
    RootCauseAnalysis,
    Rule,
    ValidationRun,
    ValidationStatus,
    VerificationRun,
    VerificationStatus,
)
from art_sim.mesh.policy import HUMAN_PREFIX, PolicyEngine
from art_sim.mesh.validation import ValidationEngine, violations
from art_sim.mesh.verification import verify

_MESSAGE_TTL = timedelta(minutes=5)
#: states that only exist while one call is running; none may be left behind by an interruption.
TRANSIENT = frozenset({
    IncidentState.DETECTED, IncidentState.ANALYZING, IncidentState.PATCH_PROPOSED, IncidentState.VALIDATING,
    IncidentState.APPROVED, IncidentState.READY_TO_EXECUTE, IncidentState.EXECUTING, IncidentState.EXECUTED,
    IncidentState.VERIFYING, IncidentState.REGRESSION_DETECTED, IncidentState.ROLLBACK_PENDING,
})
T = TypeVar("T")


class InvalidIncidentState(ValueError):
    """The requested operation does not apply to the incident's current state."""


class ScopeError(Exception):
    """The asset is not inside the organization's authorised scope."""


class Incident(BaseModel):
    """One remediation workflow. Serializable, so it can be persisted and recovered."""

    incident_id: UUID
    organization_id: str
    finding: Finding
    baseline: frozenset[str]
    state: IncidentState = IncidentState.DETECTED
    history: list[tuple[IncidentState, str]] = Field(default_factory=list)
    analysis: RootCauseAnalysis | None = None
    artifact: PatchArtifact | None = None
    validation: ValidationRun | None = None
    execution: ExecutionResult | None = None
    verifications: list[VerificationRun] = Field(default_factory=list)
    #: why the last approval attempt did not apply (cleared when one does); lets a person see what to fix.
    refusal: str | None = None


class MeshOrchestrator:
    def __init__(
        self,
        organization_id: str,
        adapter: ConfigAdapter,
        rules: dict[str, Rule],
        policy: Policy | None,
        audit: MeshAuditTrail | None = None,
    ) -> None:
        self.organization_id = organization_id
        self.policy = policy  # edited by humans through the control plane, never by an agent
        self.audit = audit or MeshAuditTrail()
        self.incidents: dict[UUID, Incident] = {}
        self._adapter = adapter
        self._rules = rules
        self._policy_engine = PolicyEngine()
        self._validator = ValidationEngine()
        self._executor = DefenseExecutionEngine(adapter, self._policy_engine, self.audit)
        self.registry = AgentRegistry()
        self.bus = MessageBus(self.registry)
        self._agents = {role: self.registry.register(role, organization_id) for role in Role}

    def load_state(self, incidents: Iterable[Incident], head: Head | None) -> None:
        """Recover from durable storage: open/recent incidents, executor memory and the verified audit head."""
        loaded = {i.incident_id: i for i in incidents}
        if any(i.organization_id != self.organization_id for i in loaded.values()):
            raise ValueError("persisted incident belongs to another organization")
        self.audit.resume(self.organization_id, head)
        self.incidents = loaded
        self._executor.reset()
        for inc in loaded.values():
            if inc.artifact is not None and inc.execution is not None:
                self._executor.remember(inc.artifact, inc.execution)

    # -- entry points -------------------------------------------------------------------
    def scan(self, asset_id: str, now: datetime | None = None) -> list[Incident]:
        """Detect on one *authorised* asset and drive each new finding as far as policy allows."""
        when = now or datetime.now(UTC)
        if self.policy is None or asset_id not in self.policy.allowed_assets:
            raise ScopeError("asset is outside the authorised scope")
        det = self._agents[Role.DETECTION]
        self.registry.require_tool(det, Tool.READ_CONFIG)
        self.registry.require_tool(det, Tool.EVALUATE_RULES)
        config = self._adapter.read(asset_id)
        baseline = violations(self._rules, config)
        created: list[Incident] = []
        for rule_id in sorted(baseline):
            if self._open(asset_id, rule_id):
                continue  # dedup: never open a second incident (or loop) for the same finding
            rule = self._rules[rule_id]
            finding = Finding(
                organization_id=self.organization_id,
                asset_id=asset_id,
                rule_id=rule_id,
                certainty=Certainty.CONFIRMED,
                evidence_ref=sha256(f"{asset_id}|{rule.key}|{config[rule.key]!r}".encode()).hexdigest(),
                detected_by=det.agent_id,
            )
            inc = Incident(incident_id=uuid4(), organization_id=self.organization_id, finding=finding, baseline=baseline)
            self.incidents[inc.incident_id] = inc
            self._log(inc, "incident.detected", when)
            self._advance(inc, when)
            created.append(inc)
        return created

    def approve(self, incident_id: UUID, approval: Approval, now: datetime | None = None) -> Incident:
        when = now or datetime.now(UTC)
        inc = self._get(incident_id)
        self._expect(inc, IncidentState.AWAITING_APPROVAL)
        art = _need(inc.artifact)
        result = self._policy_engine.decide(self.policy, inc.finding, art, inc.validation, approval, when)
        if not result.executable:
            inc.refusal = "; ".join(result.reasons)
            self._log(inc, "approval.refused", when, reasons=",".join(result.reasons))
            return inc
        inc.refusal = None
        self._to(inc, IncidentState.APPROVED, f"approved_by={approval.approver}", when)
        self._to(inc, IncidentState.READY_TO_EXECUTE, "approval_valid", when)
        self._execute(inc, approval, when)
        return inc

    def reject(self, incident_id: UUID, approver: str, now: datetime | None = None) -> Incident:
        when = now or datetime.now(UTC)
        if not approver.startswith(HUMAN_PREFIX):
            raise PermissionError("only a human can reject")
        inc = self._get(incident_id)
        self._expect(inc, IncidentState.AWAITING_APPROVAL)
        self._to(inc, IncidentState.REJECTED, f"rejected_by={approver}", when)
        self._to(inc, IncidentState.CLOSED, "rejected", when)
        return inc

    def monitor(self, incident_id: UUID, now: datetime | None = None) -> Incident:
        """Observation tick after VERIFIED: detects reappearance and new violations."""
        when = now or datetime.now(UTC)
        inc = self._get(incident_id)
        self._expect(inc, IncidentState.VERIFIED)
        self._registry_check(Role.MONITORING, Tool.READ_CONFIG)
        run = verify(self._rules, self._adapter.read(inc.finding.asset_id), inc.finding.rule_id, inc.verifications[0].violations_before, when, True)
        if inc.finding.rule_id not in run.violations_after and run.status is VerificationStatus.REGRESSION:
            # An unrelated rule drifted: the fix itself still holds. Keep the drift on the record, not as regression.
            self._log(inc, "monitor.unrelated_drift", when, rules=",".join(sorted(run.new_violations)))
            run = run.model_copy(update={"status": VerificationStatus.VERIFIED})
        inc.verifications.append(run)
        if run.status is not VerificationStatus.VERIFIED:
            self._to(inc, IncidentState.REGRESSION_DETECTED, run.status.value, when)
            self._to(inc, IncidentState.BLOCKED, "manual_review_required", when)
            return inc
        window = timedelta(minutes=_need(self.policy).observation_window_minutes)
        if when - inc.verifications[0].verified_at >= window:  # clean for the whole window
            self._to(inc, IncidentState.CLOSED, "observation_window_complete", when)
        return inc

    def block_interrupted(self, incident: Incident, reason: str, now: datetime | None = None) -> None:
        """Stop a workflow an exception cut short, so it is visible, closable and never silently half-done."""
        if incident.state in TRANSIENT:
            self._to(incident, IncidentState.BLOCKED, f"interrupted:{reason}", now or datetime.now(UTC))

    def close(self, incident_id: UUID, closed_by: str, now: datetime | None = None) -> Incident:
        """Human closure of an incident that will not progress (blocked, verified, rejected...)."""
        if not closed_by.startswith(HUMAN_PREFIX):
            raise PermissionError("only a human can close an incident")
        inc = self._get(incident_id)
        if IncidentState.CLOSED not in TRANSITIONS[inc.state]:
            raise InvalidIncidentState(f"incident is {inc.state.value} and cannot be closed now")
        self._to(inc, IncidentState.CLOSED, f"closed_by={closed_by}", now or datetime.now(UTC))
        return inc

    # -- pipeline -----------------------------------------------------------------------
    def _advance(self, inc: Incident, now: datetime) -> None:
        det, ana, pat = (self._agents[r] for r in (Role.DETECTION, Role.ANALYSIS, Role.PATCH))
        val, dfn = self._agents[Role.VALIDATION], self._agents[Role.DEFENSE]
        f = inc.finding
        rule = self._rules[f.rule_id]

        self._handoff(det, ana, "finding", inc, now)
        self._to(inc, IncidentState.ANALYZING, "finding_received", now)
        self.registry.require_tool(ana, Tool.READ_CONFIG)
        observed = self._adapter.read(f.asset_id)[rule.key]
        inc.analysis = RootCauseAnalysis(
            finding_id=f.finding_id,
            facts=(f"rule {rule.rule_id}: {rule.key} is not {rule.secure_value!r} (observed in authorised asset)",),
            inferences=("the setting was deployed or drifted insecure; origin of the change is not established",),
            alternatives=("apply minimal fix", "temporary mitigation", "do nothing (risk stays open)"),
            confirmed=True,
        )

        self._handoff(ana, pat, "analysis", inc, now)
        self.registry.require_tool(pat, Tool.PROPOSE_PATCH)
        inc.artifact = PatchArtifact(
            organization_id=self.organization_id,
            asset_id=f.asset_id,
            environment=self._adapter.environment_of(f.asset_id),
            finding_id=f.finding_id,
            rule_id=rule.rule_id,
            changes=(ConfigChange(key=rule.key, expected_old=observed, new_value=rule.secure_value),),
            risk=rule.change_risk,
            reversible=rule.reversible,
            proposed_by=pat.agent_id,
            rationale=f"set {rule.key} to its secure value (rule {rule.rule_id})",
        ).sealed()
        self._to(inc, IncidentState.PATCH_PROPOSED, f"artifact={inc.artifact.sha256[:12]}", now)

        self._handoff(pat, val, "patch", inc, now)
        self._to(inc, IncidentState.VALIDATING, "sandbox", now)
        self.registry.require_tool(val, Tool.RUN_SANDBOX)
        inc.validation = self._validator.validate(inc.artifact, self._rules, self._adapter.read(f.asset_id), val.agent_id, now)
        status = inc.validation.status
        if status is ValidationStatus.FAILED:
            self._to(inc, IncidentState.VALIDATION_FAILED, "validation_failed", now)
            return
        if status is not ValidationStatus.PASSED:
            self._to(inc, IncidentState.BLOCKED, f"validation_{status.value.lower()}", now)
            return

        self._handoff(val, dfn, "validation", inc, now)
        decision = self._policy_engine.decide(self.policy, f, inc.artifact, inc.validation, None, now)
        self._log(inc, "policy.decided", now, decision=decision.decision.value, rules=",".join(decision.rules))
        if decision.decision is PolicyDecision.ALLOW_AUTOMATIC:
            self._to(inc, IncidentState.READY_TO_EXECUTE, "policy_allows_automatic", now)
            self._execute(inc, None, now)
        elif decision.decision is PolicyDecision.REQUIRE_HUMAN_APPROVAL:
            self._to(inc, IncidentState.AWAITING_APPROVAL, "human_approval_required", now)
        else:
            self._to(inc, IncidentState.BLOCKED, decision.decision.value.lower(), now)

    def _execute(self, inc: Incident, approval: Approval | None, now: datetime) -> None:
        dfn, mon = self._agents[Role.DEFENSE], self._agents[Role.MONITORING]
        art = _need(inc.artifact)
        self.registry.require_tool(dfn, Tool.REQUEST_EXECUTION)
        self._handoff(dfn, self._agents[Role.ORCHESTRATOR], "execution_request", inc, now)
        self._to(inc, IncidentState.EXECUTING, "execution_requested", now)
        # Judge regression against the state right before the change: other rules may have drifted while the
        # incident waited for approval, and that must not make a correct fix look like a regression (inc.baseline
        # stays the scan-time view for reporting).
        reference = violations(self._rules, self._adapter.read(inc.finding.asset_id))
        result = self._executor.execute(self.policy, inc.finding, art, inc.validation, approval, now)
        inc.execution = result
        if result.status is not ExecutionStatus.EXECUTED:
            self._to(inc, IncidentState.BLOCKED, f"execution_{result.status.value.lower()}:{','.join(result.reasons)}", now)
            return
        self._to(inc, IncidentState.EXECUTED, "applied", now)
        self._to(inc, IncidentState.VERIFYING, "post_change_verification", now)
        run = verify(self._rules, self._adapter.read(inc.finding.asset_id), inc.finding.rule_id, reference, now)
        inc.verifications.append(run)
        if run.status is VerificationStatus.VERIFIED:
            self._to(inc, IncidentState.VERIFIED, "finding_gone_no_regression", now)
        elif run.status is VerificationStatus.NOT_FIXED:
            self._to(inc, IncidentState.BLOCKED, "finding_not_resolved", now)
        else:
            self._to(inc, IncidentState.REGRESSION_DETECTED, "new_violations", now)
            policy = _need(self.policy)
            if not (policy.auto_rollback and art.reversible):
                self._to(inc, IncidentState.BLOCKED, "manual_rollback_required", now)
                return
            self.registry.require_tool(mon, Tool.REQUEST_ROLLBACK)
            self._handoff(mon, self._agents[Role.ORCHESTRATOR], "rollback_request", inc, now)
            self._to(inc, IncidentState.ROLLBACK_PENDING, "regression", now)
            rolled = self._executor.rollback(art, result, now)
            inc.execution = rolled
            restored = violations(self._rules, self._adapter.read(inc.finding.asset_id)) == reference
            if rolled.status is ExecutionStatus.ROLLED_BACK and restored:
                self._to(inc, IncidentState.ROLLED_BACK, "restored_snapshot", now)
            elif rolled.status is ExecutionStatus.ROLLED_BACK:
                self._to(inc, IncidentState.BLOCKED, "rollback_incomplete", now)
            else:
                self._to(inc, IncidentState.BLOCKED, f"manual_intervention:{','.join(rolled.reasons)}", now)

    # -- helpers ------------------------------------------------------------------------
    def _handoff(self, sender: AgentIdentity, recipient: AgentIdentity, kind: str, inc: Incident, now: datetime) -> None:
        self.bus.send(
            AgentMessage(
                sender=sender,
                recipient=recipient,
                type=kind,
                correlation_id=inc.incident_id,
                organization_id=self.organization_id,
                evidence_ref=inc.finding.evidence_ref,
                payload={"incident_id": str(inc.incident_id)},
                issued_at=now,
                expires_at=now + _MESSAGE_TTL,
            ),
            now,
        )
        if self.bus.receive(recipient, now) is None:
            raise RuntimeError("handoff lost")

    def _registry_check(self, role: Role, tool: Tool) -> None:
        self.registry.require_tool(self._agents[role], tool)

    def _to(self, inc: Incident, target: IncidentState, reason: str, now: datetime) -> None:
        if target not in TRANSITIONS[inc.state]:
            raise ValueError(f"invalid transition {inc.state.value} -> {target.value}")
        inc.state = target
        inc.history.append((target, reason))
        self._log(inc, "incident.transition", now, to=target.value, reason=reason)

    def _log(self, inc: Incident, kind: str, now: datetime, **fields: str) -> None:
        self.audit.append(self.organization_id, kind, now, incident=str(inc.incident_id), **fields)

    def _open(self, asset_id: str, rule_id: str) -> bool:
        return any(
            i.finding.asset_id == asset_id and i.finding.rule_id == rule_id and i.state is not IncidentState.CLOSED
            for i in self.incidents.values()
        )

    def _get(self, incident_id: UUID) -> Incident:
        try:
            return self.incidents[incident_id]
        except KeyError:
            raise KeyError("unknown incident") from None

    @staticmethod
    def _expect(inc: Incident, state: IncidentState) -> None:
        if inc.state is not state:
            raise InvalidIncidentState(f"incident is {inc.state.value}, expected {state.value}")


def _need(value: T | None) -> T:
    if value is None:
        raise RuntimeError("incident is missing a required artifact")
    return value
