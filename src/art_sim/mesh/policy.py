"""Policy & Approval Engine: deterministic, deny-by-default, never delegated to a model."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from art_sim.mesh.models import (
    Approval,
    Certainty,
    Finding,
    PatchArtifact,
    Policy,
    PolicyDecision,
    PolicyResult,
    ValidationRun,
    ValidationStatus,
)

HUMAN_PREFIX = "user:"


class PolicyEngine:
    """Evaluate one change against one policy. Any internal error is a DENY (fail closed)."""

    def decide(
        self,
        policy: Policy | None,
        finding: Finding,
        artifact: PatchArtifact,
        validation: ValidationRun | None,
        approval: Approval | None = None,
        now: datetime | None = None,
    ) -> PolicyResult:
        when = now or datetime.now(UTC)
        version = policy.version if policy else "none"
        try:
            return self._decide(policy, finding, artifact, validation, approval, when)
        except Exception as exc:  # noqa: BLE001 - the contract is "never raise, never allow"
            return _result(PolicyDecision.DENY, version, "policy_error", f"{type(exc).__name__}")

    def _decide(
        self,
        policy: Policy | None,
        finding: Finding,
        artifact: PatchArtifact,
        validation: ValidationRun | None,
        approval: Approval | None,
        now: datetime,
    ) -> PolicyResult:
        if policy is None:
            return _result(PolicyDecision.DENY, "none", "R01_default_deny", "no policy for organization")
        v = policy.version
        if now >= policy.expires_at:
            return _result(PolicyDecision.DENY, v, "R02_policy_expiry", "policy expired")
        if not (policy.organization_id == finding.organization_id == artifact.organization_id):
            return _result(PolicyDecision.DENY, v, "R03_tenant_isolation", "organization mismatch")
        if artifact.asset_id != finding.asset_id or artifact.finding_id != finding.finding_id:
            return _result(PolicyDecision.DENY, v, "R04_binding", "artifact not bound to finding")
        if not artifact.intact():
            return _result(PolicyDecision.DENY, v, "R05_integrity", "artifact digest invalid")
        if (
            artifact.asset_id not in policy.allowed_assets
            or artifact.environment not in policy.allowed_environments
            or any(c.key not in policy.allowed_keys for c in artifact.changes)
        ):
            return _result(PolicyDecision.DENY, v, "R06_scope_allowlist", "outside authorised scope")
        if finding.certainty not in (Certainty.CONFIRMED, Certainty.PROBABLE):
            return _result(PolicyDecision.INSUFFICIENT_CONTEXT, v, "R07_evidence", "finding not confirmed or probable")
        if validation is None:
            return _result(PolicyDecision.INSUFFICIENT_CONTEXT, v, "R08_validation", "no validation run")
        if validation.artifact_sha256 != artifact.sha256:
            return _result(PolicyDecision.DENY, v, "R08_validation", "validation belongs to another artifact")
        if validation.status is ValidationStatus.INCONCLUSIVE:
            return _result(PolicyDecision.INSUFFICIENT_CONTEXT, v, "R08_validation", "validation inconclusive")
        if validation.status is not ValidationStatus.PASSED:
            return _result(PolicyDecision.DENY, v, "R08_validation", f"validation {validation.status.value}")
        if validation.validated_at > now:
            return _result(PolicyDecision.INSUFFICIENT_CONTEXT, v, "R08_validation", "validation is future-dated")
        if now - validation.validated_at > timedelta(minutes=policy.max_validation_age_minutes):
            return _result(PolicyDecision.INSUFFICIENT_CONTEXT, v, "R08_validation", "validation is too old; close and rescan to revalidate")
        if artifact.risk is None:
            return _result(PolicyDecision.INSUFFICIENT_CONTEXT, v, "R09_risk", "change risk undetermined")

        needs_human = (
            not policy.allow_automatic_execution
            or artifact.risk > policy.auto_max_risk
            or not artifact.reversible
            or finding.certainty is not Certainty.CONFIRMED
        )
        if not needs_human:
            return _result(PolicyDecision.ALLOW_AUTOMATIC, v, "R10_auto_low_risk", "low risk, reversible, validated")
        problem = _approval_problem(approval, artifact, now)
        return PolicyResult(
            decision=PolicyDecision.REQUIRE_HUMAN_APPROVAL,
            approval_valid=problem is None,
            rules=("R11_human_approval",),
            reasons=(problem or "valid approval bound to this artifact",),
            policy_version=v,
        )


def _result(decision: PolicyDecision, version: str, rule: str, reason: str) -> PolicyResult:
    return PolicyResult(decision=decision, rules=(rule,), reasons=(reason,), policy_version=version)


def _approval_problem(approval: Approval | None, artifact: PatchArtifact, now: datetime) -> str | None:
    """Return why the approval does not count, or ``None`` if it does."""
    if approval is None:
        return "human approval required"
    if (approval.organization_id, approval.artifact_sha256, approval.asset_id, approval.environment) != (
        artifact.organization_id,
        artifact.sha256,
        artifact.asset_id,
        artifact.environment,
    ):
        return "approval is bound to a different change"
    if not approval.granted_at <= now < approval.expires_at:
        return "approval expired or not yet valid"
    if not approval.approver.startswith(HUMAN_PREFIX) or approval.approver == artifact.proposed_by:
        return "approver must be a human other than the proposer"
    return None
