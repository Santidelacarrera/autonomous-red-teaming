"""Continuous verification: compare observed state before/after and detect recurrence."""

from __future__ import annotations

from datetime import datetime

from art_sim.mesh.models import Config, Rule, VerificationRun, VerificationStatus
from art_sim.mesh.validation import violations


def verify(
    rules: dict[str, Rule],
    live_config: Config,
    rule_id: str,
    baseline: frozenset[str],
    now: datetime,
    previously_verified: bool = False,
) -> VerificationRun:
    """Judge the *observed* live state, not the adapter's return code."""
    after = violations(rules, live_config)
    new = after - baseline
    if rules[rule_id].key not in live_config:
        # Fail closed: an unobservable target is unproven, never "fixed". Counted as still open so it
        # blocks closure (NOT_FIXED/RECURRED -> BLOCKED, no rollback) and keeps its residual risk.
        # Added after `new` so missing data never reads as a regression that would trigger rollback.
        after = after | {rule_id}
    if new:
        status = VerificationStatus.REGRESSION
    elif rule_id in after:
        status = VerificationStatus.RECURRED if previously_verified else VerificationStatus.NOT_FIXED
    else:
        status = VerificationStatus.VERIFIED
    return VerificationRun(
        status=status,
        violations_before=baseline,
        violations_after=after,
        new_violations=new,
        residual_risk=max((rules[rid].severity for rid in after), default=None),
        verified_at=now,
    )

