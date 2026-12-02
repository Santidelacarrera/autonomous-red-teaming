"""Direct tests of ``mesh.verification.verify``: every verdict, judged on observed state only."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from art_sim.mesh.models import Config, Risk, Rule, VerificationRun, VerificationStatus
from art_sim.mesh.verification import verify

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)
RULES = {
    "R-PUBLIC": Rule(rule_id="R-PUBLIC", key="public_access", secure_value=False, description="x",
                     severity=Risk.HIGH, change_risk=Risk.LOW),
    "R-TLS": Rule(rule_id="R-TLS", key="tls_min", secure_value="1.2", description="x",
                  severity=Risk.MEDIUM, change_risk=Risk.MEDIUM),
    "R-MFA": Rule(rule_id="R-MFA", key="mfa", secure_value=True, description="x",
                  severity=Risk.CRITICAL, change_risk=None),
}
BASE = frozenset({"R-PUBLIC"})


def run(config: Config, baseline: frozenset[str] = BASE, *, prev: bool = False) -> VerificationRun:
    return verify(RULES, config, "R-PUBLIC", baseline, NOW, prev)


def test_fixed_and_clean_is_verified_with_no_residual_risk() -> None:
    r = run({"public_access": False, "tls_min": "1.2", "mfa": True})
    assert r.status is VerificationStatus.VERIFIED
    assert r.violations_before == BASE and r.violations_after == frozenset()
    assert r.new_violations == frozenset() and r.residual_risk is None and r.verified_at == NOW


def test_still_violated_is_not_fixed_on_first_check() -> None:
    r = run({"public_access": True, "tls_min": "1.2"})
    assert r.status is VerificationStatus.NOT_FIXED
    assert r.residual_risk is Risk.HIGH


def test_still_violated_after_a_prior_verification_is_recurred() -> None:
    r = run({"public_access": True}, prev=True)
    assert r.status is VerificationStatus.RECURRED and r.residual_risk is Risk.HIGH


def test_new_violation_is_a_regression_even_if_the_target_is_fixed() -> None:
    r = run({"public_access": False, "tls_min": "1.0"})
    assert r.status is VerificationStatus.REGRESSION
    assert r.new_violations == frozenset({"R-TLS"}) and r.residual_risk is Risk.MEDIUM


@pytest.mark.parametrize("prev", [False, True])
def test_regression_outranks_not_fixed_and_recurred(prev: bool) -> None:
    r = run({"public_access": True, "mfa": False}, prev=prev)
    assert r.status is VerificationStatus.REGRESSION
    assert r.violations_after == frozenset({"R-PUBLIC", "R-MFA"})
    assert r.residual_risk is Risk.CRITICAL  # the worst remaining severity, not the target's


def test_preexisting_other_violation_is_not_new() -> None:
    baseline = frozenset({"R-PUBLIC", "R-TLS"})
    r = run({"public_access": False, "tls_min": "1.0"}, baseline)
    assert r.status is VerificationStatus.VERIFIED  # R-TLS was already open before the change
    assert r.new_violations == frozenset() and r.residual_risk is Risk.MEDIUM


def test_result_is_frozen() -> None:
    r = run({"public_access": False})
    with pytest.raises(ValueError):
        r.status = VerificationStatus.NOT_FIXED


def test_absent_key_is_never_verified_fail_closed() -> None:
    # A partial/empty config read cannot prove the fix: not VERIFIED, risk stays, and no rollback-driving
    # REGRESSION even when the rule is missing from the baseline.
    r = run({})
    assert r.status is VerificationStatus.NOT_FIXED and r.residual_risk is Risk.HIGH
    assert r.violations_after == BASE and r.new_violations == frozenset()
    assert run({}, prev=True).status is VerificationStatus.RECURRED
    assert run({"tls_min": "1.2"}).status is VerificationStatus.NOT_FIXED
    assert run({}, frozenset()).status is VerificationStatus.NOT_FIXED  # not a rollback-triggering REGRESSION


def test_comparison_is_python_equality() -> None:
    # 0 == False in Python, so an int 0 satisfies a secure_value of False; a string does not.
    assert run({"public_access": 0}).status is VerificationStatus.VERIFIED
    assert run({"public_access": "false"}).status is VerificationStatus.NOT_FIXED


def test_violation_missing_from_the_baseline_counts_as_new() -> None:
    r = run({"public_access": True}, frozenset())
    assert r.status is VerificationStatus.REGRESSION
