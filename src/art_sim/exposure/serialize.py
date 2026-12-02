"""JSON-safe projection of exposure results for the API and dashboards."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from art_sim.exposure.analysis import ExposureAnalysis
from art_sim.exposure.choke_points import ChokePoint, ChokePointReport
from art_sim.exposure.graph import ExposureGraph

METHODOLOGY = (
    "Edge weights are an ordinal ease index (not a probability of compromise). "
    "risk_reduction = sum(ease_index x target_value over interrupted routes) / sum over all routes."
)


def _names(graph: ExposureGraph, ids: tuple[UUID, ...]) -> list[str]:
    return [graph.assets[i].name for i in ids]


def choke_point_dict(graph: ExposureGraph, cp: ChokePoint) -> dict[str, Any]:
    """One ranked candidate with its evidence; unknown cost/time are explicit nulls."""
    return {
        "rank": cp.reduction_rank,
        "kind": cp.candidate.kind.value,
        "label": cp.label,
        "routes_total": cp.routes_total,
        "routes_interrupted": cp.routes_interrupted,
        "risk_reduction": round(cp.risk_reduction, 6),
        "residual_risk": round(cp.residual_risk, 6),
        "targets_isolated": _names(graph, cp.targets_isolated),
        "targets_still_reachable": _names(graph, cp.targets_still_reachable),
        "alternative_routes_remaining": cp.alternative_routes_remaining,
        "betweenness": round(cp.betweenness, 6),
        "betweenness_rank": cp.betweenness_rank,
        "mitigation": {
            "additional_infra_cost_usd": (
                None
                if cp.mitigation.additional_infra_cost_usd is None
                else str(cp.mitigation.additional_infra_cost_usd)
            ),
            "effort_minutes": cp.mitigation.effort_minutes,
            "source": cp.mitigation.source,
        },
        "explanation": cp.explanation,
    }


def exposure_dict(
    graph: ExposureGraph, report: ChokePointReport, analysis: ExposureAnalysis
) -> dict[str, Any]:
    """Full response body for the exposure endpoint."""
    return {
        "methodology": METHODOLOGY,
        "routes_total": report.routes_total,
        "routes_truncated": report.routes_truncated,
        "choke_points": [choke_point_dict(graph, cp) for cp in report.ranking],
        "mitigation_plan": [
            {
                "label": step.label,
                "cumulative_risk_reduction": round(step.cumulative_risk_reduction, 6),
                "routes_remaining": step.routes_remaining,
            }
            for step in report.greedy_plan
        ],
        "min_cut": {
            "feasible": report.min_cut.feasible,
            "size": None if not report.min_cut.feasible else report.min_cut.value,
            "assets": list(report.min_cut_labels),
        },
        "single_points_of_failure": _names(graph, analysis.single_points_of_failure),
        "unreachable_targets": _names(graph, analysis.unreachable_targets),
        "dangerous_trusts": [
            {
                "source": graph.assets[s].name,
                "target": graph.assets[t].name,
                "relationship": r.value,
            }
            for s, t, r in analysis.dangerous_trusts
        ],
        "escalation_relationships": [
            {
                "source": graph.assets[s].name,
                "target": graph.assets[t].name,
                "relationship": r.value,
            }
            for s, t, r in analysis.escalation_edges
        ],
        "notes": list(report.notes),
        **({"skipped": sorted({*report.skipped, *analysis.skipped})} if report.skipped or analysis.skipped else {}),
    }
