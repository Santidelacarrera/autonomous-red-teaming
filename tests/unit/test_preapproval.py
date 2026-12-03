"""Direct tests of the deterministic countermeasure pre-approval policy."""

from __future__ import annotations

from hashlib import sha256
from uuid import uuid4

import pytest

from art_sim.blast_radius.calculator import BlastRadiusResult
from art_sim.domain.models import RelationshipType
from art_sim.remediation.models import (
    AutomatedPreApproval,
    NormalizedRemediation,
    PreApprovalStatus,
    RemediationAction,
    RemediationArtifact,
    RemediationKind,
    VerificationResult,
    VerificationStatus,
)
from art_sim.remediation.preapproval import CountermeasurePreApprovalPolicy

CONTENT = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
DIGEST = sha256(CONTENT.encode()).hexdigest()


def blast() -> BlastRadiusResult:
    return BlastRadiusResult(
        source_asset_id=uuid4(), reachable_assets=1, total_assets=2, reachable_critical_assets=0,
        total_critical_assets=0, reachable_crown_jewels=0, total_crown_jewels=0,
        blast_radius_percentage=50.0, critical_blast_radius_percentage=0.0,
        crown_jewel_exposure_percentage=0.0,
    )


def remediation(
    simulated_only: bool = True, relationship: RelationshipType = RelationshipType.NETWORK_REACHABLE
) -> NormalizedRemediation:
    return NormalizedRemediation(
        action=RemediationAction.DISABLE_RELATIONSHIP, source_asset_id=uuid4(),
        target_asset_id=uuid4(), relationship_type=relationship, resource="r",
        reason="x", expected_risk_reduction=10.0, simulated_only=simulated_only,
    )


def artifact(**kw: object) -> RemediationArtifact:
    base: dict[str, object] = {
        "remediation_kind": RemediationKind.KUBERNETES_NETWORK_POLICY,
        "file_path": "kubernetes/network-policies/deny-x.yaml", "content": CONTENT,
        "summary": "s", "idempotency_key": DIGEST, "content_sha256": DIGEST,
    }
    return RemediationArtifact(**{**base, **kw})  # type: ignore[arg-type]


def result(**kw: object) -> VerificationResult:
    base: dict[str, object] = {
        "status": VerificationStatus.VERIFIED, "paths_removed": 2, "remaining_paths": 0,
        "risk_before": 80.0, "risk_after": 10.0, "risk_reduction": 70.0,
        "blast_radius_before": blast(), "blast_radius_after": blast(),
    }
    return VerificationResult(**{**base, **kw})  # type: ignore[arg-type]


def evaluate(
    rem: NormalizedRemediation | None = None,
    art: RemediationArtifact | None = None,
    ver: VerificationResult | None = None,
) -> AutomatedPreApproval:
    return CountermeasurePreApprovalPolicy().evaluate(
        rem or remediation(), art or artifact(), ver or result()
    )


def test_all_controls_passing_recommends_but_still_requires_a_human() -> None:
    out = evaluate()
    assert out.status is PreApprovalStatus.RECOMMENDED
    assert all(out.checks.values()) and len(out.checks) == 6
    assert out.requires_human_approval is True  # a recommendation is never an authorization
    assert "human" in out.summary


@pytest.mark.parametrize(
    ("ver_kw", "failed_check"),
    [
        ({"status": VerificationStatus.PARTIALLY_VERIFIED}, "verification_succeeded"),
        ({"status": VerificationStatus.FAILED}, "verification_succeeded"),
        ({"status": VerificationStatus.NOT_RUN}, "verification_succeeded"),
        ({"risk_after": 80.0}, "risk_reduced"),  # boundary: equal is not a reduction
        ({"risk_after": 90.0}, "risk_reduced"),
        ({"paths_removed": 0}, "attack_path_removed"),
        ({"remaining_paths": 1}, "attack_path_removed"),
    ],
)
def test_each_failed_control_blocks_and_names_itself(
    ver_kw: dict[str, object], failed_check: str
) -> None:
    out = evaluate(ver=result(**ver_kw))
    assert out.status is PreApprovalStatus.BLOCKED
    assert [k for k, ok in out.checks.items() if not ok] == [failed_check]
    assert out.requires_human_approval is True and "blocked" in out.summary.lower()


def test_smallest_risk_reduction_still_passes() -> None:
    out = evaluate(ver=result(risk_before=10.0, risk_after=9.9))
    assert out.status is PreApprovalStatus.RECOMMENDED


def test_non_simulated_remediation_is_blocked() -> None:
    out = evaluate(rem=remediation(simulated_only=False))
    assert out.status is PreApprovalStatus.BLOCKED and out.checks["simulation_only"] is False


def test_tampered_content_cannot_build_an_artifact() -> None:
    with pytest.raises(ValueError, match="content_sha256"):
        artifact(content=CONTENT + "# evil\n")


def test_artifact_without_digest_is_blocked() -> None:
    # Bypass validation (as a corrupted object would): the integrity check must fail closed.
    broken = RemediationArtifact.model_construct(**{**artifact().model_dump(), "content_sha256": ""})
    out = evaluate(art=broken)
    assert out.status is PreApprovalStatus.BLOCKED
    assert out.checks["artifact_integrity_valid"] is False


@pytest.mark.parametrize(
    "relationship",
    [RelationshipType.CONTAINER_ESCAPE, RelationshipType.CREDENTIAL_ACCESS, RelationshipType.ACCESS],
)
def test_artifact_that_cannot_block_the_remediated_edge_is_blocked(
    relationship: RelationshipType,
) -> None:
    # A DNS-only NetworkPolicy cannot stop a container escape even though the verifier removed that edge.
    out = evaluate(rem=remediation(relationship=relationship))
    assert out.status is PreApprovalStatus.BLOCKED
    assert [k for k, ok in out.checks.items() if not ok] == ["artifact_addresses_relationship"]


def test_iam_artifact_for_role_assumption_edge_is_still_recommended() -> None:
    iam = artifact(
        remediation_kind=RemediationKind.AWS_IAM_POLICY, file_path="aws/iam-policies/deny-x.json"
    )
    out = evaluate(rem=remediation(relationship=RelationshipType.IAM_ASSUME_ROLE), art=iam)
    assert out.status is PreApprovalStatus.RECOMMENDED


def test_network_policy_for_role_assumption_edge_is_blocked() -> None:
    out = evaluate(rem=remediation(relationship=RelationshipType.IAM_ASSUME_ROLE))
    assert out.status is PreApprovalStatus.BLOCKED
