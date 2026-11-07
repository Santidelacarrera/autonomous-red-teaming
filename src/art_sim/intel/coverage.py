"""MITRE ATT&CK coverage matrix backed by *evaluation evidence*.

A technique is only "covered" when a control was actually exercised against it and the outcome
was recorded. Having an integration, a rule or a licence is not evidence. Techniques with no
evaluation stay ``NOT_EVALUATED`` — they are never reported as covered, nor as gaps.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from enum import StrEnum

_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class ControlOutcome(StrEnum):
    """Result of exercising a control against a simulated technique."""

    PREVENTED = "prevented"
    DETECTED = "detected"
    NOT_DETECTED = "not_detected"  # evaluated, and the control missed it: a real gap


class CoverageStatus(StrEnum):
    """Per-technique roll-up."""

    NOT_EVALUATED = "not_evaluated"
    GAP = "gap"
    DETECTED = "detected"
    PREVENTED = "prevented"
    INCONSISTENT = "inconsistent"  # same technique evaluated with conflicting outcomes


@dataclass(frozen=True, slots=True)
class Evaluation:
    """One recorded control test."""

    technique_id: str
    tactic: str
    control: str
    outcome: ControlOutcome
    evidence_ref: str  # id/hash of the simulation run or telemetry that proves it

    def __post_init__(self) -> None:
        if not _TECHNIQUE.match(self.technique_id):
            raise ValueError(f"invalid ATT&CK technique id: {self.technique_id!r}")
        if not self.evidence_ref.strip():
            raise ValueError("an evaluation requires an evidence reference")


@dataclass(frozen=True, slots=True)
class TechniqueCoverage:
    """Roll-up for one technique with the controls and evidence behind it."""

    technique_id: str
    status: CoverageStatus
    controls_preventing: tuple[str, ...]
    controls_detecting: tuple[str, ...]
    controls_missing: tuple[str, ...]
    evidence_refs: tuple[str, ...]


def build_matrix(
    evaluations: list[Evaluation], *, in_scope_techniques: tuple[str, ...] = ()
) -> dict[str, TechniqueCoverage]:
    """Aggregate evaluations; in-scope techniques without evidence become NOT_EVALUATED."""
    grouped: dict[str, list[Evaluation]] = defaultdict(list)
    for evaluation in evaluations:
        grouped[evaluation.technique_id].append(evaluation)
    result: dict[str, TechniqueCoverage] = {}
    for tid in sorted(set(grouped) | set(in_scope_techniques)):
        rows = grouped.get(tid, [])
        prevented = tuple(sorted({r.control for r in rows if r.outcome is ControlOutcome.PREVENTED}))
        detected = tuple(sorted({r.control for r in rows if r.outcome is ControlOutcome.DETECTED}))
        missed = tuple(sorted({r.control for r in rows if r.outcome is ControlOutcome.NOT_DETECTED}))
        result[tid] = TechniqueCoverage(
            technique_id=tid,
            status=_status(prevented, detected, missed, bool(rows)),
            controls_preventing=prevented,
            controls_detecting=detected,
            controls_missing=missed,
            evidence_refs=tuple(sorted({r.evidence_ref for r in rows})),
        )
    return result


def _status(prevented: tuple[str, ...], detected: tuple[str, ...], missed: tuple[str, ...], any_rows: bool) -> CoverageStatus:
    if not any_rows:
        return CoverageStatus.NOT_EVALUATED
    if prevented:
        return CoverageStatus.PREVENTED
    if detected and missed and set(detected) & set(missed):
        return CoverageStatus.INCONSISTENT
    if detected:
        return CoverageStatus.DETECTED
    return CoverageStatus.GAP


def summarize(matrix: dict[str, TechniqueCoverage]) -> dict[str, int]:
    """Counts per status for dashboards."""
    counts = {status.value: 0 for status in CoverageStatus}
    for row in matrix.values():
        counts[row.status.value] += 1
    return counts
