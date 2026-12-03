"""Mesh cycle report (JSON and PDF): what was recommended, approved, executed, reverted and verified.

The five stages are counted separately on purpose: a recommendation is not an approval, an approval
is not an execution, and an execution is not a verified fix. Everything is derived from persisted
incidents; nothing is inferred or invented, and the data source and known limits are printed.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

from art_sim.compliance.pdf import Layout, build_pdf
from art_sim.mesh.models import Risk
from art_sim.mesh.orchestrator import Incident

LIMITATIONS = (
    (
        "Results describe the observed state of authorised assets at the time of each verification only; "
        "they do not show that a finding cannot return."
    ),
    "Detection, analysis and patches come from deterministic declarative rules, not from a model.",
    "A passed validation is evidence about a disposable copy, not a guarantee about production.",
)


def _risk(value: int | None, missing: str) -> str:
    return missing if value is None else Risk(value).name.lower()


def _stages(incident: Incident) -> dict[str, bool]:
    states = {s for s, _ in incident.history}
    reasons = [r for _, r in incident.history]
    executed = "EXECUTED" in {s.value for s in states}
    return {
        "recommended": incident.artifact is not None,
        "approved_by_human": any(r.startswith("approved_by=") for r in reasons),
        "executed": executed,
        # an incomplete rollback ends BLOCKED, but the executor did roll the change back
        "rolled_back": "ROLLED_BACK" in {s.value for s in states}
        or (incident.execution is not None and incident.execution.status.value == "ROLLED_BACK"),
        "verified": bool(incident.verifications) and incident.verifications[-1].status.value == "VERIFIED",
    }


def _incident(incident: Incident, attack: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
    stages = _stages(incident)
    art = incident.artifact
    return {
        "incident_id": str(incident.incident_id),
        "rule_id": incident.finding.rule_id,
        "asset_id": incident.finding.asset_id,
        "certainty": incident.finding.certainty.value,
        "state": incident.state.value,
        "stages": stages,
        "attack": attack(incident.finding.rule_id),
        "how_executed": ("human-approved" if stages["approved_by_human"] else "automatic-by-policy") if stages["executed"] else None,
        "root_cause": None if incident.analysis is None else {
            "facts": list(incident.analysis.facts), "inferences": list(incident.analysis.inferences)},
        "patch": None if art is None else {
            "sha256": art.sha256, "change_risk": _risk(art.risk, "undetermined"),
            "reversible": art.reversible, "environment": art.environment, "proposed_by": art.proposed_by,
            "changes": [{"key": c.key, "from": str(c.expected_old), "to": str(c.new_value)} for c in art.changes]},
        "validation": None if incident.validation is None else {
            "status": incident.validation.status.value, "checks": incident.validation.checks,
            "environment": incident.validation.environment},
        "policy": None if incident.execution is None or incident.execution.policy is None else {
            "decision": incident.execution.policy.decision.value, "rules": list(incident.execution.policy.rules),
            "version": incident.execution.policy.policy_version},
        "execution": None if incident.execution is None else {
            "status": incident.execution.status.value, "reasons": list(incident.execution.reasons)},
        "verification": [{"status": v.status.value, "residual_risk": _risk(v.residual_risk, "none observed"),
                          "at": v.verified_at.isoformat()} for v in incident.verifications],
        "history": [{"state": s.value, "reason": r} for s, r in incident.history],
    }


def build_report(
    organization_id: str,
    incidents: list[Incident],
    audit: Any,
    data_source: str,
    now: datetime,
    attack: Callable[[str], dict[str, Any]] = lambda _rule: {"mapped": [], "unresolved": [], "unverified": []},
    total_incidents: int | None = None,
) -> dict[str, Any]:
    rows = [_incident(i, attack) for i in incidents]
    counts = {k: sum(1 for r in rows if r["stages"][k]) for k in ("recommended", "approved_by_human", "executed", "rolled_back", "verified")}
    counts["blocked"] = sum(1 for r in rows if r["state"] in {"BLOCKED", "VALIDATION_FAILED"})
    counts["awaiting_approval"] = sum(1 for r in rows if r["state"] == "AWAITING_APPROVAL")
    return {
        "organization_id": organization_id,
        "generated_at": now.isoformat(),
        "data_source": data_source,
        "audit_chain": {"intact": audit["intact"], "events": audit["total"]},
        "coverage": {"included": len(rows), "total": len(rows) if total_incidents is None else total_incidents},
        "summary": {"incidents": len(rows), **counts},
        "incidents": rows,
        "limitations": list(LIMITATIONS),
    }


def render_pdf(report: dict[str, Any]) -> bytes:
    lay = Layout()
    lay.text("Mesh defense cycle report", size=16, bold=True, gap_after=4)
    lay.text(f"Organization: {report['organization_id']}   Generated: {report['generated_at']}")
    lay.text(f"Data source: {report['data_source']}", gap_after=2)
    chain = report["audit_chain"]
    lay.text(f"Audit chain: {'verified' if chain['intact'] else 'FAILED VERIFICATION'} ({chain['events']} events)", gap_after=6)
    cover = report["coverage"]
    if cover["total"] > cover["included"]:
        lay.text(f"Covers the {cover['included']} most recently updated of {cover['total']} incidents.", gap_after=2)
    lay.text("Summary (each stage counted separately)", size=12, bold=True, gap_after=3)
    for key, value in report["summary"].items():
        lay.text(f"{key.replace('_', ' ')}: {value}", indent=8)
    lay.y -= 8
    lay.text("Incidents", size=12, bold=True, gap_after=3)
    for inc in report["incidents"]:
        lay.text(f"{inc['rule_id']} on {inc['asset_id']}  [{inc['state']}]", bold=True)
        stages = ", ".join(k.replace("_", " ") for k, v in inc["stages"].items() if v) or "none"
        lay.text(f"Stages reached: {stages}" + (f" ({inc['how_executed']})" if inc["how_executed"] else ""), indent=14)
        mapped = inc["attack"]
        if mapped["mapped"]:
            names = "; ".join(f"{m['technique_id']} {m['name']} [{', '.join(m['tactics'])}]" for m in mapped["mapped"])
            lay.text(f"ATT&CK v{mapped['catalog_version']} (operator-asserted mapping): {names}", indent=14)
        if mapped["unresolved"] or mapped["unverified"]:
            ids = ", ".join([*mapped["unresolved"], *mapped["unverified"]])
            lay.text(f"ATT&CK ids NOT verified against a catalog: {ids}", indent=14)
        if inc["root_cause"]:
            lay.text("Facts: " + " ".join(inc["root_cause"]["facts"]), indent=14)
            lay.text("Inference (not confirmed): " + " ".join(inc["root_cause"]["inferences"]), indent=14)
        if inc["patch"]:
            changes = "; ".join(f"{c['key']}: {c['from']} -> {c['to']}" for c in inc["patch"]["changes"])
            lay.text(f"Patch {inc['patch']['sha256'][:16]}: {changes} (change risk {inc['patch']['change_risk']}, "
                     f"{'reversible' if inc['patch']['reversible'] else 'not reversible'})", indent=14)
        if inc["validation"]:
            lay.text(f"Validation: {inc['validation']['status']} in {inc['validation']['environment']}", indent=14)
        if inc["execution"]:
            lay.text(f"Execution: {inc['execution']['status']} {' '.join(inc['execution']['reasons'])}".rstrip(), indent=14)
        for v in inc["verification"]:
            lay.text(f"Verification: {v['status']}, residual risk {v['residual_risk']} at {v['at']}", indent=14)
        lay.y -= 4
    lay.y -= 4
    lay.text("Limitations", size=12, bold=True, gap_after=3)
    for text in report["limitations"]:
        lay.text(f"- {text}", indent=8)
    return build_pdf(lay)
