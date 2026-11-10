"""Business Impact Engine: turn a Choke Point into a statement a CISO can act on.

Every number is either computed from the graph, read from Kubecost, or supplied by the operator
(mitigation cost/time, potential loss). Anything else is reported as *no disponible*. The engine
never fills a gap with a plausible-looking figure.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from uuid import UUID

from art_sim.exposure.choke_points import CandidateKind, ChokePoint
from art_sim.exposure.graph import ExposureGraph
from art_sim.finops.costs import AttributedCost, CostKind, Money

UNAVAILABLE = "no disponible"


@dataclass(frozen=True, slots=True)
class BusinessImpact:
    """Structured, auditable impact statement for one Choke Point."""

    choke_point: ChokePoint
    routes_total: int
    routes_interrupted: int
    protected_targets: tuple[str, ...]
    still_reachable_targets: tuple[str, ...]
    affected_asset_monthly_cost: Money | None
    protected_targets_monthly_cost: Money | None
    mitigation_infra_cost_usd: Decimal | None
    mitigation_effort_minutes: int | None
    mitigation_source: str
    potential_loss_usd: Decimal | None
    cost_per_percent_risk_reduced: Decimal | None
    gaps: tuple[str, ...]

    def render_es(self) -> str:
        """Spanish statement mirroring the product brief; unknowns stay explicit."""
        cp = self.choke_point
        kind = "PUNTO DE ESTRANGULAMIENTO" if cp.candidate.kind is CandidateKind.NODE else "RELACIÓN CRÍTICA"
        lines = [
            f"{kind} DETECTADO.",
            f"Elemento afectado: {cp.label}.",
            f"Rutas de ataque relacionadas: {self.routes_total}.",
            f"Rutas interrumpidas mediante mitigación: {self.routes_interrupted}.",
            "Activos objetivo protegidos: " + (", ".join(self.protected_targets) or "ninguno aislado por completo") + ".",
        ]
        if self.still_reachable_targets:
            lines.append("Siguen alcanzables por rutas alternativas: " + ", ".join(self.still_reachable_targets) + ".")
        lines += [
            f"Reducción de riesgo de ruta: {cp.risk_reduction:.1%} (riesgo residual {cp.residual_risk:.1%}).",
            f"Coste operacional asociado: {_money(self.affected_asset_monthly_cost)}.",
            f"Coste de mitigación (infraestructura adicional): {_usd(self.mitigation_infra_cost_usd)}.",
            f"Tiempo estimado: {_minutes(self.mitigation_effort_minutes)}.",
            f"Pérdida potencial evitada: {_usd(self.potential_loss_usd)}.",
        ]
        if self.gaps:
            lines.append("Datos faltantes (no se estiman): " + "; ".join(self.gaps) + ".")
        return "\n".join(lines)


def assess_impact(
    choke_point: ChokePoint,
    graph: ExposureGraph,
    *,
    costs: Mapping[UUID, AttributedCost] | None = None,
    asset_loss_usd: Mapping[UUID, Decimal] | None = None,
) -> BusinessImpact:
    """Combine graph evidence, attributed costs and operator inputs into one statement."""
    attributed = costs or {}
    gaps: list[str] = []
    affected_id = choke_point.candidate.node
    affected_cost = _projected(attributed.get(affected_id)) if affected_id is not None else None
    if affected_id is not None and affected_cost is None:
        gaps.append("coste operacional del activo afectado")
    protected = choke_point.targets_isolated
    target_costs = [_projected(attributed.get(t)) for t in protected]
    known_target_costs = [c for c in target_costs if c is not None]
    protected_cost: Money | None = None
    if protected and len(known_target_costs) == len(protected):
        protected_cost = Money(
            sum((c.amount for c in known_target_costs), Decimal(0)),
            CostKind.PROJECTED,
            "kubecost:sum-of-protected-targets",
        )
    elif protected:
        gaps.append("coste de uno o más activos protegidos")
    estimate = choke_point.mitigation
    if estimate.additional_infra_cost_usd is None:
        gaps.append("coste de mitigación")
    if estimate.effort_minutes is None:
        gaps.append("tiempo de implementación")
    loss: Decimal | None = None
    if protected and asset_loss_usd and all(t in asset_loss_usd for t in protected):
        loss = sum((asset_loss_usd[t] for t in protected), Decimal(0))
    elif protected:
        gaps.append("valor económico de los activos protegidos")
    per_percent: Decimal | None = None
    if estimate.additional_infra_cost_usd is not None and choke_point.risk_reduction > 0:
        per_percent = (estimate.additional_infra_cost_usd / Decimal(str(choke_point.risk_reduction * 100))).quantize(
            Decimal("0.01")
        )
    return BusinessImpact(
        choke_point=choke_point,
        routes_total=choke_point.routes_total,
        routes_interrupted=choke_point.routes_interrupted,
        protected_targets=tuple(sorted(graph.assets[t].name for t in protected)),
        still_reachable_targets=tuple(sorted(graph.assets[t].name for t in choke_point.targets_still_reachable)),
        affected_asset_monthly_cost=affected_cost,
        protected_targets_monthly_cost=protected_cost,
        mitigation_infra_cost_usd=estimate.additional_infra_cost_usd,
        mitigation_effort_minutes=estimate.effort_minutes,
        mitigation_source=estimate.source,
        potential_loss_usd=loss,
        cost_per_percent_risk_reduced=per_percent,
        gaps=tuple(gaps),
    )


def _projected(cost: AttributedCost | None) -> Money | None:
    """Monthly figure for display: a PROJECTION of measured spend, labelled as such."""
    return None if cost is None else cost.monthly_projection()


def _money(m: Money | None) -> str:
    if m is None:
        return UNAVAILABLE
    return f"${m.amount:,.2f} USD mensuales ({m.kind.value}, fuente {m.source})"


def _usd(value: Decimal | None) -> str:
    return UNAVAILABLE if value is None else f"${value:,.2f} USD"


def _minutes(value: int | None) -> str:
    return UNAVAILABLE if value is None else f"{value} min"
