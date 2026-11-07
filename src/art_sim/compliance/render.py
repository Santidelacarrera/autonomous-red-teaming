"""Serialization and Markdown rendering of a compliance evidence report."""

from __future__ import annotations

from art_sim.compliance.models import ComplianceReport, ControlStatus, ExecutionResult

_LABEL = {
    ControlStatus.EVIDENCE_AVAILABLE: "evidence available",
    ControlStatus.PARTIAL_EVIDENCE: "partial evidence",
    ControlStatus.NO_EVIDENCE: "no evidence",
    ControlStatus.OUT_OF_PLATFORM_SCOPE: "out of platform scope",
}


def report_dict(report: ComplianceReport) -> dict[str, object]:
    """JSON-safe representation used by the API."""
    # distinct test files: one test usually evidences several controls and must be counted once
    not_supplied = len(
        {
            e.ref
            for a in report.assessments
            for e in a.evidence
            if e.execution is ExecutionResult.NOT_SUPPLIED
        }
    )
    return {
        "generated_at": report.generated_at.isoformat(),
        "data_source": "repository-artifacts+operator-attestations",
        "test_results_supplied": report.test_results_supplied,
        "test_evidence_without_execution_result": not_supplied,
        "summary": report.summary,
        "disclaimers": list(report.disclaimers),
        "controls": [
            {
                "framework": a.framework.value,
                "control_id": a.control_id,
                "title": a.title,
                "status": a.status.value,
                "capabilities": list(a.capabilities),
                "gaps": list(a.gaps),
                "note": a.note,
                "evidence": [
                    {
                        "capability": e.capability_id,
                        "kind": e.kind.value,
                        "ref": e.ref,
                        "present": e.present,
                        "sha256": e.sha256,
                        "execution": e.execution.value if e.execution else None,
                        "detail": e.detail,
                    }
                    for e in a.evidence
                ],
            }
            for a in report.assessments
        ],
    }


def render_markdown(report: ComplianceReport) -> str:
    """Human-readable evidence report. Never uses the words compliant or certified as a verdict."""
    lines = ["# Control evidence report", "", f"Generated: {report.generated_at.isoformat()}", ""]
    lines += [f"> {d}" for d in report.disclaimers]
    if not report.test_results_supplied:
        lines += ["", "> No test execution results were supplied: test evidence shows the test exists, not that it passed."]
    lines += ["", "## Summary", "", "| Framework | " + " | ".join(_LABEL.values()) + " |"]
    lines.append("|---|" + "---|" * len(_LABEL))
    for framework, counts in report.summary.items():
        lines.append(f"| {framework} | " + " | ".join(str(counts[s.value]) for s in ControlStatus) + " |")
    current = None
    for a in report.assessments:
        if a.framework is not current:
            current = a.framework
            lines += ["", f"## {a.framework.value}", "", "| Control | Title | Status | Gaps |", "|---|---|---|---|"]
        gaps = "; ".join(a.gaps) if a.gaps else "—"
        lines.append(f"| {a.control_id} | {a.title} | {_LABEL[a.status]} | {gaps} |")
    return "\n".join(lines) + "\n"
