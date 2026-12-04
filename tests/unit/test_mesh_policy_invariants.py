"""Exhaustive check of the policy engine: every combination of inputs against an independent oracle.

The oracle restates the safety rules from the product brief (deny by default; automatic only for a
validated, fresh, reversible, LOW-risk, confirmed, allow-listed change; everything else needs a valid
human approval bound to the exact patch). If the engine ever allows something the oracle forbids,
or forbids something it allows, a specific combination is reported.
"""

from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from art_sim.mesh.models import (
    Approval,
    Certainty,
    ConfigChange,
    Finding,
    PatchArtifact,
    Policy,
    PolicyDecision,
    Risk,
    ValidationRun,
    ValidationStatus,
)
from art_sim.mesh.policy import PolicyEngine

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
ORG = "org-a"
SCOPES = ("ok", "asset", "environment", "key")
VALIDATIONS = ("none", "passed", "failed", "inconclusive", "blocked", "other-artifact", "stale")
APPROVALS = ("none", "valid", "other-artifact", "expired", "not-human", "proposer")
RISKS = (Risk.LOW, Risk.MEDIUM, Risk.HIGH, Risk.CRITICAL, None)
CERTAINTIES = (Certainty.CONFIRMED, Certainty.PROBABLE, Certainty.HYPOTHETICAL)


def _build(org_ok: bool, expired: bool, scope: str, certainty: Certainty, validation: str, risk: Risk | None,
           reversible: bool, tampered: bool, approval: str) -> tuple[Policy, Finding, PatchArtifact, ValidationRun | None, Approval | None]:
    policy = Policy(
        organization_id=ORG if org_ok else "org-x", version="p", expires_at=NOW if expired else NOW + timedelta(days=1),
        allowed_assets=frozenset({"a1"} if scope != "asset" else {"other"}),
        allowed_environments=frozenset({"lab"} if scope != "environment" else {"prod"}),
        allowed_keys=frozenset({"k"} if scope != "key" else {"other"}),
        allow_automatic_execution=True,
    )
    finding = Finding(organization_id=ORG, asset_id="a1", rule_id="R", certainty=certainty, evidence_ref="e", detected_by="agent:detection")
    artifact = PatchArtifact(
        organization_id=ORG, asset_id="a1", environment="lab", finding_id=finding.finding_id, rule_id="R",
        changes=(ConfigChange(key="k", expected_old=True, new_value=False),), risk=risk, reversible=reversible,
        proposed_by="user:proposer", rationale="r",
    ).sealed()
    shown = artifact.model_copy(update={"rationale": "edited after sealing"}) if tampered else artifact
    run: ValidationRun | None = None
    if validation != "none":
        status = {"passed": ValidationStatus.PASSED, "failed": ValidationStatus.FAILED, "inconclusive": ValidationStatus.INCONCLUSIVE,
                  "blocked": ValidationStatus.BLOCKED}.get(validation, ValidationStatus.PASSED)
        run = ValidationRun(
            artifact_sha256="0" * 64 if validation == "other-artifact" else artifact.sha256, status=status, checks={}, environment="sandbox",
            validated_by="agent:validation", validated_at=NOW - (timedelta(days=3) if validation == "stale" else timedelta(minutes=5)),
        )
    grant: Approval | None = None
    if approval != "none":
        grant = Approval(
            organization_id=ORG, approver={"not-human": "agent:defense", "proposer": "user:proposer"}.get(approval, "user:bob"),
            artifact_sha256="1" * 64 if approval == "other-artifact" else artifact.sha256, asset_id="a1", environment="lab",
            granted_at=NOW - timedelta(minutes=1), expires_at=NOW if approval == "expired" else NOW + timedelta(minutes=10),
        )
    return policy, finding, shown, run, grant


def _oracle(org_ok: bool, expired: bool, scope: str, certainty: Certainty, validation: str, risk: Risk | None,
            reversible: bool, tampered: bool, approval: str) -> str:
    """'automatic' | 'human' (needs approval, may or may not have it) | 'blocked'."""
    if not org_ok or expired or scope != "ok" or tampered:
        return "blocked"
    if certainty not in (Certainty.CONFIRMED, Certainty.PROBABLE) or validation != "passed" or risk is None:
        return "blocked"
    if risk == Risk.LOW and reversible and certainty is Certainty.CONFIRMED:
        return "automatic"
    return "human"


def test_every_input_combination_matches_the_safety_oracle() -> None:
    engine, checked = PolicyEngine(), 0
    for combo in itertools.product((True, False), (False, True), SCOPES, CERTAINTIES, VALIDATIONS, RISKS, (True, False), (False, True), APPROVALS):
        policy, finding, artifact, validation, grant = _build(*combo)
        result = engine.decide(policy, finding, artifact, validation, grant, NOW)
        expected = _oracle(*combo)
        approval_ok = combo[-1] == "valid"
        if expected == "automatic":
            assert result.decision is PolicyDecision.ALLOW_AUTOMATIC and result.executable, combo
        elif expected == "human":
            assert result.decision is PolicyDecision.REQUIRE_HUMAN_APPROVAL, combo
            assert result.executable is approval_ok, combo
        else:
            assert not result.executable and result.decision in (PolicyDecision.DENY, PolicyDecision.INSUFFICIENT_CONTEXT), combo
        if result.decision is PolicyDecision.ALLOW_AUTOMATIC:  # the headline guarantees, stated directly
            assert artifact.risk is Risk.LOW and artifact.reversible and finding.certainty is Certainty.CONFIRMED, combo
        checked += 1
    assert checked == 2 * 2 * 4 * 3 * 7 * 5 * 2 * 2 * 6


def test_nothing_is_executable_without_a_policy() -> None:
    policy, finding, artifact, validation, grant = _build(True, False, "ok", Certainty.CONFIRMED, "passed", Risk.LOW, True, False, "valid")
    result = PolicyEngine().decide(None, finding, artifact, validation, grant, NOW)
    assert result.decision is PolicyDecision.DENY and not result.executable
    unrelated = PatchArtifact(**{**artifact.model_dump(), "artifact_id": uuid4(), "sha256": ""}).sealed()
    assert not PolicyEngine().decide(policy, finding, unrelated, validation, grant, NOW).executable  # not this artifact
