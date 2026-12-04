"""Default autonomy stops at validated proposals; future evidence never authorizes execution."""

from datetime import UTC, datetime, timedelta

from art_sim.mesh.lab import LAB_ASSET, lab_orchestrator
from art_sim.mesh.models import IncidentState, Policy, PolicyDecision
from art_sim.mesh.policy import PolicyEngine


def test_default_policy_requires_a_human_even_for_validated_low_risk_changes() -> None:
    now = datetime.now(UTC)
    orchestrator = lab_orchestrator("acme")
    assert orchestrator.policy is not None
    # Deserialize an existing policy that predates the explicit opt-in: fail safer on upgrade.
    orchestrator.policy = Policy.model_validate(orchestrator.policy.model_dump(exclude={"allow_automatic_execution"}))
    incidents = orchestrator.scan(LAB_ASSET, now)
    assert incidents
    low = [i for i in incidents if i.artifact is not None and i.artifact.risk is not None and i.artifact.risk.value == 1]
    assert low and all(i.state is IncidentState.AWAITING_APPROVAL for i in low)
    assert all(i.execution is None for i in incidents)
    assert not orchestrator.policy.allow_automatic_execution


def test_future_dated_validation_is_refused_even_with_automatic_execution_opt_in() -> None:
    now = datetime.now(UTC)
    orchestrator = lab_orchestrator("acme")
    incidents = orchestrator.scan(LAB_ASSET, now)
    incident = next(i for i in incidents if i.artifact is not None and i.validation is not None)
    assert incident.artifact is not None and incident.validation is not None
    future = incident.validation.model_copy(update={"validated_at": now + timedelta(seconds=1)})
    result = PolicyEngine().decide(orchestrator.policy, incident.finding, incident.artifact, future, now=now)
    assert not result.executable
    assert result.decision is PolicyDecision.INSUFFICIENT_CONTEXT
    assert "future" in result.reasons[0]
