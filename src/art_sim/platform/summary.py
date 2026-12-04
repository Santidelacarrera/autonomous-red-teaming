"""Tenant-wide operational metrics, calculated in one database snapshot.

Only paired scores from successfully verified terminal simulations contribute to
the before/after comparison. These are model scores, not measured financial savings
or proof that a production vulnerability was fixed.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from art_sim.platform.models import SimulationRunStatus


class SimulationSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    data_source: str = "tenant-simulation-store"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    total: int
    active: int
    waiting_approval: int
    completed: int
    failed: int
    risk_assessed: int
    verified_comparisons: int
    average_risk_before: float | None
    average_risk_after: float | None
    average_risk_reduction: float | None
    status_counts: dict[SimulationRunStatus, int]


class _Group(BaseModel):
    status: SimulationRunStatus
    total: int
    assessed: int
    compared: int
    before_sum: float | None
    after_sum: float | None


def summarize(rows: Iterable[Mapping[str, object]]) -> SimulationSummary:
    counts = dict.fromkeys(SimulationRunStatus, 0)
    assessed = compared = 0
    before = after = 0.0
    for row in rows:
        group = _Group.model_validate(dict(row))
        counts[group.status] = group.total
        assessed += group.assessed
        compared += group.compared
        before += group.before_sum or 0.0
        after += group.after_sum or 0.0
    return SimulationSummary(
        total=sum(counts.values()),
        active=sum(counts[s] for s in (
            SimulationRunStatus.CREATED, SimulationRunStatus.RUNNING,
            SimulationRunStatus.WAITING_APPROVAL, SimulationRunStatus.RESUMING,
        )),
        waiting_approval=counts[SimulationRunStatus.WAITING_APPROVAL],
        completed=counts[SimulationRunStatus.SUCCEEDED] + counts[SimulationRunStatus.COMPLETED],
        failed=counts[SimulationRunStatus.FAILED],
        risk_assessed=assessed,
        verified_comparisons=compared,
        average_risk_before=round(before / compared, 2) if compared else None,
        average_risk_after=round(after / compared, 2) if compared else None,
        average_risk_reduction=round((before - after) / compared, 2) if compared else None,
        status_counts=counts,
    )


# All SQL fragments are constants. Organization identifiers are always bound parameters.
SQLITE_SUMMARY = """
WITH scoped AS (
    SELECT status,
        json_extract(payload,'$.risk_before') AS risk_before,
        json_extract(payload,'$.risk_after') AS risk_after,
        json_extract(payload,'$.verification_status') AS verification_status
    FROM simulation_runs
    WHERE COALESCE(json_extract(payload,'$.organization_id'),'default') = ?
), eligible AS (
    SELECT *, CASE WHEN status IN ('succeeded','completed') AND verification_status='verified'
        AND risk_before IS NOT NULL AND risk_after IS NOT NULL THEN 1 ELSE 0 END AS paired
    FROM scoped
)
SELECT status, COUNT(*) AS total,
    SUM(CASE WHEN risk_before IS NOT NULL THEN 1 ELSE 0 END) AS assessed,
    SUM(paired) AS compared,
    SUM(CASE WHEN paired=1 THEN risk_before ELSE 0 END) AS before_sum,
    SUM(CASE WHEN paired=1 THEN risk_after ELSE 0 END) AS after_sum
FROM eligible GROUP BY status
"""

POSTGRES_SUMMARY = """
WITH scoped AS (
    SELECT status,
        ((payload::jsonb)->>'risk_before')::double precision AS risk_before,
        ((payload::jsonb)->>'risk_after')::double precision AS risk_after,
        (payload::jsonb)->>'verification_status' AS verification_status
    FROM simulation_runs WHERE organization_id = $1
), eligible AS (
    SELECT *, CASE WHEN status IN ('succeeded','completed') AND verification_status='verified'
        AND risk_before IS NOT NULL AND risk_after IS NOT NULL THEN 1 ELSE 0 END AS paired
    FROM scoped
)
SELECT status, COUNT(*) AS total,
    SUM(CASE WHEN risk_before IS NOT NULL THEN 1 ELSE 0 END) AS assessed,
    SUM(paired) AS compared,
    SUM(CASE WHEN paired=1 THEN risk_before ELSE 0 END) AS before_sum,
    SUM(CASE WHEN paired=1 THEN risk_after ELSE 0 END) AS after_sum
FROM eligible GROUP BY status
"""
