"""Choke Point discovery: which single fix interrupts the most (valuable) attack routes.

Method (all quantities are computed from the graph, nothing is estimated by a model):

* ``routes``  — bounded simple paths entry -> protected target (see :mod:`.paths`).
* ``mass(r)`` — ``ease_index(r) * target_value(r.target)``: how attainable the route is,
  weighted by the business value of what it reaches. Ordinal, not a probability.
* For a candidate (a node, or a trust/permission edge) *c*:
  ``risk_reduction(c) = sum(mass(r) for r through c) / sum(mass(r))`` and
  ``residual_risk(c) = 1 - risk_reduction(c)`` — routes that survive because an alternative
  path avoids *c* stay in the residual, so a node with high betweenness but a bypass ranks low.
* Betweenness is reported next to the reduction (and its rank) precisely to expose when the two
  disagree; ranking uses the reduction, never betweenness alone.
* Mitigation cost/time come ONLY from a :class:`MitigationCatalog`. When the catalog has no
  entry the value is ``None`` and rendered as "unknown" — it is never invented.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, replace
from decimal import Decimal
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from art_sim.domain.models import RelationshipType
from art_sim.exposure.algorithms import (
    MinCut,
    betweenness_centrality,
    minimum_cut,
    multi_source_bfs,
    within_quadratic_budget,
)
from art_sim.exposure.graph import ExposureGraph
from art_sim.exposure.paths import AttackRoute, RouteEnumeration, enumerate_routes

# candidates x routes drives ranking (1 pass) and the greedy plan (up to 5 more); above this the
# ranking is skipped and reported instead of burning minutes of CPU.
MAX_RANKING_WORK = 1_000_000


class CandidateKind(StrEnum):
    """What is being fixed."""

    NODE = "node"
    EDGE = "edge"


@dataclass(frozen=True, slots=True)
class Candidate:
    """A mitigation unit: patch/harden an asset, or remove a trust/permission relationship."""

    kind: CandidateKind
    node: UUID | None = None
    edge: tuple[UUID, UUID] | None = None

    @property
    def key(self) -> str:
        if self.kind is CandidateKind.NODE:
            return f"node:{self.node}"
        if self.edge is None:
            raise ValueError("edge candidate without an edge")
        return f"edge:{self.edge[0]}->{self.edge[1]}"


@dataclass(frozen=True, slots=True)
class MitigationEstimate:
    """Cost/time of a mitigation. ``None`` means *unknown*, never zero."""

    additional_infra_cost_usd: Decimal | None
    effort_minutes: int | None
    source: str  # who provided it, e.g. "operator-catalog" or "unknown"

    @property
    def known(self) -> bool:
        return self.additional_infra_cost_usd is not None or self.effort_minutes is not None


UNKNOWN_ESTIMATE = MitigationEstimate(None, None, "unknown")


class MitigationCatalog(Protocol):
    """Port: operator-supplied mitigation estimates."""

    def estimate(self, candidate: Candidate) -> MitigationEstimate: ...


class UnknownMitigationCatalog:
    """Default: no estimates available — every value is reported as unknown."""

    def estimate(self, candidate: Candidate) -> MitigationEstimate:
        return UNKNOWN_ESTIMATE


class StaticMitigationCatalog:
    """Estimates keyed by :attr:`Candidate.key`; unlisted candidates stay unknown."""

    def __init__(self, entries: Mapping[str, MitigationEstimate]) -> None:
        self._entries = dict(entries)

    def estimate(self, candidate: Candidate) -> MitigationEstimate:
        return self._entries.get(candidate.key, UNKNOWN_ESTIMATE)


@dataclass(frozen=True, slots=True)
class ChokePoint:
    """A ranked candidate with the evidence behind its score."""

    candidate: Candidate
    label: str
    routes_total: int
    routes_interrupted: int
    risk_reduction: float
    residual_risk: float
    targets_isolated: tuple[UUID, ...]
    targets_still_reachable: tuple[UUID, ...]
    alternative_routes_remaining: int
    betweenness: float
    betweenness_rank: int
    reduction_rank: int
    mitigation: MitigationEstimate
    explanation: str


@dataclass(frozen=True, slots=True)
class MitigationStep:
    """One step of the greedy plan with the cumulative effect."""

    candidate: Candidate
    label: str
    cumulative_risk_reduction: float
    routes_remaining: int


@dataclass(frozen=True, slots=True)
class ChokePointReport:
    """Everything the CISO/engineer views need, including honest limits."""

    routes_total: int
    routes_truncated: bool
    total_mass: float
    ranking: tuple[ChokePoint, ...]
    greedy_plan: tuple[MitigationStep, ...]
    min_cut: MinCut
    min_cut_labels: tuple[str, ...]
    notes: tuple[str, ...]
    skipped: tuple[str, ...] = ()  # analyses not run because the graph is above the work budget


class ChokePointEngine:
    """Rank mitigations by the attack routes they interrupt, with mathematical evidence."""

    def __init__(
        self,
        catalog: MitigationCatalog | None = None,
        *,
        max_hops: int = 8,
        max_routes: int = 5_000,
        include_edges: bool = True,
    ) -> None:
        self._catalog: MitigationCatalog = catalog or UnknownMitigationCatalog()
        self._max_hops = max_hops
        self._max_routes = max_routes
        self._include_edges = include_edges

    # ------------------------------------------------------------------ public API
    def analyse(self, graph: ExposureGraph, *, top: int = 20, plan_steps: int = 5) -> ChokePointReport:
        enumeration = enumerate_routes(graph, max_hops=self._max_hops, max_routes=self._max_routes)
        routes = enumeration.routes
        mass = [self._mass(graph, r) for r in routes]
        total_mass = sum(mass)
        notes: list[str] = []
        if enumeration.steps_exhausted:
            notes.append(
                "Route enumeration hit its step budget (dense graph); routes found so far are a lower bound."
            )
        elif enumeration.truncated:
            notes.append(
                f"Route enumeration hit a bound ({self._max_routes} routes or {self._max_hops} hops); "
                "reductions are lower bounds."
            )
        if not routes:
            unknown = enumeration.exposure_unknown
            notes.append(
                "Exposure is unknown: the route search hit a bound (hops or step budget) before any route was found; "
                "this does not mean no entry point reaches a protected target."
                if unknown
                else "No entry point reaches a protected target within the hop bound."
            )
            empty = minimum_cut(graph)
            return ChokePointReport(
                0, enumeration.truncated, 0.0, (), (), empty, (), tuple(notes), ("routes",) if unknown else ()
            )

        skipped: list[str] = []
        between: dict[UUID, float] = {}
        if within_quadratic_budget(graph):
            between = betweenness_centrality(graph)
        else:
            skipped.append("betweenness")
            notes.append("Graph too large for betweenness: skipped; betweenness is reported as 0, ranking uses route reduction only.")
        between_rank = {
            n: i + 1 for i, n in enumerate(sorted(between, key=lambda n: (-between[n], str(n))))
        }
        candidates = self._candidates(graph, routes)
        rank_it = len(candidates) * len(routes) <= MAX_RANKING_WORK
        hidden = _targets_behind_targets(graph) if rank_it else frozenset[UUID]()
        if not rank_it:
            skipped.append("ranking")
            notes.append("Graph too large to rank mitigations: ranking and mitigation plan skipped.")
        scored = [
            self._evaluate(graph, c, routes, mass, total_mass, enumeration, between, between_rank, hidden)
            for c in (candidates if rank_it else [])
        ]
        scored.sort(
            key=lambda cp: (
                -round(cp.risk_reduction, 9),
                -len(cp.targets_isolated),
                self._cost_key(cp.mitigation),
                cp.candidate.kind is CandidateKind.EDGE,  # equal evidence: asset before relationship
                cp.label,
            )
        )
        ranked = tuple(
            _with_rank(cp, i + 1) for i, cp in enumerate(scored)
        )[:top]
        cut = minimum_cut(graph)
        labels = tuple(graph.assets[n].name for n in cut.nodes)
        if not cut.feasible:
            notes.append(
                "A direct entry->target relationship exists: node removal alone cannot disconnect it; "
                "the relationship itself must be removed (see edge candidates)."
            )
        if self._catalog_is_unknown(ranked):
            notes.append("No mitigation cost/time catalog supplied: cost and effort are UNKNOWN, not zero.")
        plan = self._greedy_plan(graph, candidates, routes, mass, total_mass, plan_steps) if rank_it else ()
        return ChokePointReport(
            routes_total=len(routes),
            routes_truncated=enumeration.truncated,
            total_mass=total_mass,
            ranking=ranked,
            greedy_plan=plan,
            min_cut=cut,
            min_cut_labels=labels,
            notes=tuple(notes),
            skipped=tuple(skipped),
        )

    # ------------------------------------------------------------------ internals
    @staticmethod
    def _mass(graph: ExposureGraph, route: AttackRoute) -> float:
        return route.ease_index * graph.target_value(route.target)

    def _candidates(self, graph: ExposureGraph, routes: tuple[AttackRoute, ...]) -> list[Candidate]:
        nodes: set[UUID] = set()
        edges: set[tuple[UUID, UUID]] = set()
        for r in routes:
            nodes.update(r.nodes[1:-1])
            edges.update((e.source, e.target) for e in r.edges)
        result = [Candidate(CandidateKind.NODE, node=n) for n in sorted(nodes, key=str)]
        if self._include_edges:
            result += [Candidate(CandidateKind.EDGE, edge=e) for e in sorted(edges, key=lambda e: (str(e[0]), str(e[1])))]
        return result

    @staticmethod
    def _hits(candidate: Candidate, route: AttackRoute) -> bool:
        if candidate.kind is CandidateKind.NODE:
            return candidate.node in route.nodes[1:-1]
        return any((e.source, e.target) == candidate.edge for e in route.edges)

    def _label(self, graph: ExposureGraph, candidate: Candidate) -> str:
        if candidate.kind is CandidateKind.NODE:
            if candidate.node is None:
                raise ValueError("node candidate without a node")
            return graph.assets[candidate.node].name
        if candidate.edge is None:
            raise ValueError("edge candidate without an edge")
        u, v = candidate.edge
        kinds = sorted({e.relationship.value for e in graph.out_edges(u) if e.target == v})
        return f"{graph.assets[u].name} -[{'/'.join(kinds)}]-> {graph.assets[v].name}"

    def _evaluate(
        self,
        graph: ExposureGraph,
        candidate: Candidate,
        routes: tuple[AttackRoute, ...],
        mass: list[float],
        total_mass: float,
        enumeration: RouteEnumeration,
        between: Mapping[UUID, float],
        between_rank: Mapping[UUID, int],
        hidden: frozenset[UUID],
    ) -> ChokePoint:
        hit = [i for i, r in enumerate(routes) if self._hits(candidate, r)]
        hit_set = set(hit)
        interrupted_mass = sum(mass[i] for i in hit)
        reduction = interrupted_mass / total_mass if total_mass else 0.0
        survivors = [r for i, r in enumerate(routes) if i not in hit_set]
        before_targets = {r.target for r in routes}
        after_targets = {r.target for r in survivors}
        hit_targets = {routes[i].target for i in hit}
        gone = before_targets - after_targets
        bypassed: set[UUID] = set()
        if gone and (enumeration.truncated or gone & hidden):
            # Route enumeration stops at every protected target and is hop-bounded, so a surviving path through
            # one (E -> T1 -> X -> T2) or beyond the bound is unseen: only claim isolation when the graph without
            # the candidate really leaves the target unreachable (hop-unbounded reachability through any node).
            bypassed = _still_reachable(graph, candidate, gone)
        isolated = tuple(sorted(gone - bypassed, key=str))
        still = tuple(sorted((hit_targets & after_targets) | bypassed, key=str))
        alt = sum(1 for r in survivors if r.target in hit_targets)
        node = candidate.node
        b = between.get(node, 0.0) if node is not None else 0.0
        b_rank = between_rank.get(node, len(between_rank)) if node is not None else len(between_rank) + 1
        label = self._label(graph, candidate)
        estimate = self._catalog.estimate(candidate)
        explanation = self._explain(
            label, len(hit), len(routes), interrupted_mass, total_mass, reduction, isolated, still, alt, graph
        )
        return ChokePoint(
            candidate=candidate,
            label=label,
            routes_total=len(routes),
            routes_interrupted=len(hit),
            risk_reduction=reduction,
            residual_risk=1.0 - reduction,
            targets_isolated=isolated,
            targets_still_reachable=still,
            alternative_routes_remaining=alt,
            betweenness=b,
            betweenness_rank=b_rank,
            reduction_rank=0,
            mitigation=estimate,
            explanation=explanation + (" (lower bound: enumeration truncated)" if enumeration.truncated else ""),
        )

    @staticmethod
    def _explain(
        label: str,
        hit: int,
        total: int,
        hit_mass: float,
        total_mass: float,
        reduction: float,
        isolated: tuple[UUID, ...],
        still: tuple[UUID, ...],
        alt: int,
        graph: ExposureGraph,
    ) -> str:
        parts = [
            f"Fixing '{label}' interrupts {hit} of {total} attack routes.",
            (
                f"risk_reduction = {hit_mass:.4f} / {total_mass:.4f} = {reduction:.1%} "
                "(sum of ease_index x target_value over interrupted routes / over all routes)."
            ),
        ]
        if isolated:
            names = ", ".join(sorted(graph.assets[t].name for t in isolated))
            parts.append(f"Fully isolates: {names}.")
        if still:
            names = ", ".join(sorted(graph.assets[t].name for t in still))
            parts.append(f"Still reachable through {alt} alternative route(s): {names}.")
        return " ".join(parts)

    @staticmethod
    def _cost_key(estimate: MitigationEstimate) -> tuple[int, Decimal, int]:
        if estimate.additional_infra_cost_usd is None and estimate.effort_minutes is None:
            return (1, Decimal(0), 0)  # unknown sorts after known, never as "free"
        return (0, estimate.additional_infra_cost_usd or Decimal(0), estimate.effort_minutes or 0)

    @staticmethod
    def _catalog_is_unknown(ranked: tuple[ChokePoint, ...]) -> bool:
        return bool(ranked) and all(not cp.mitigation.known for cp in ranked)

    def _greedy_plan(
        self,
        graph: ExposureGraph,
        candidates: list[Candidate],
        routes: tuple[AttackRoute, ...],
        mass: list[float],
        total_mass: float,
        steps: int,
    ) -> tuple[MitigationStep, ...]:
        """Weighted greedy cover: repeatedly fix the candidate covering most remaining mass."""
        alive = set(range(len(routes)))
        plan: list[MitigationStep] = []
        covered = 0.0
        for _ in range(steps):
            best: tuple[tuple[object, ...], float, str, Candidate, set[int]] | None = None
            for c in candidates:
                hits = {i for i in alive if self._hits(c, routes[i])}
                gain = sum(mass[i] for i in hits)
                if gain <= 0:
                    continue
                label = self._label(graph, c)
                # Same tie-break as the ranking, so the plan never contradicts it:
                # larger gain, known/cheaper cost, asset before relationship, label.
                key = (
                    -round(gain, 9),
                    self._cost_key(self._catalog.estimate(c)),
                    c.kind is CandidateKind.EDGE,
                    label,
                )
                if best is None or key < best[0]:
                    best = (key, gain, label, c, hits)
            if best is None:
                break
            alive -= best[4]
            covered += best[1]
            plan.append(
                MitigationStep(
                    candidate=best[3],
                    label=best[2],
                    cumulative_risk_reduction=covered / total_mass if total_mass else 0.0,
                    routes_remaining=len(alive),
                )
            )
            if not alive:
                break
        return tuple(plan)


def _targets_behind_targets(graph: ExposureGraph) -> frozenset[UUID]:
    """Targets an entry reaches through another protected target: paths route enumeration never lists."""
    start = [(e, e in graph.targets) for e in graph.entry_points]
    seen = set(start)
    queue = deque(start)
    hidden: set[UUID] = set()
    while queue:
        node, passed = queue.popleft()
        passed = passed or node in graph.targets
        for edge in graph.out_edges(node):
            if passed and edge.target in graph.targets:
                hidden.add(edge.target)
            state = (edge.target, passed)
            if state not in seen:
                seen.add(state)
                queue.append(state)
    return frozenset(hidden)


def _still_reachable(graph: ExposureGraph, candidate: Candidate, targets: set[UUID]) -> set[UUID]:
    """Targets an entry point still reaches (any hop count) once the candidate is fixed."""
    if candidate.kind is CandidateKind.NODE:
        if candidate.node is None:
            raise ValueError("node candidate without a node")
        after = graph.without(nodes=(candidate.node,))
    else:
        if candidate.edge is None:
            raise ValueError("edge candidate without an edge")
        u, v = candidate.edge
        after = graph.without(edges=tuple((e.source, e.target, e.relationship) for e in graph.out_edges(u) if e.target == v))
    reached = multi_source_bfs(after, sorted(after.entry_points, key=str))
    return {t for t in targets if t in reached}


def _with_rank(cp: ChokePoint, rank: int) -> ChokePoint:
    return replace(cp, reduction_rank=rank)


def simulate_mitigation(
    graph: ExposureGraph,
    *,
    nodes: tuple[UUID, ...] = (),
    edges: tuple[tuple[UUID, UUID, RelationshipType], ...] = (),
    max_hops: int = 8,
    max_routes: int = 5_000,
) -> Mapping[str, float | int]:
    """Before/after comparison by re-enumerating routes on an isolated what-if graph."""
    before = enumerate_routes(graph, max_hops=max_hops, max_routes=max_routes).routes
    after_graph = graph.without(nodes=nodes, edges=edges)
    after = enumerate_routes(after_graph, max_hops=max_hops, max_routes=max_routes).routes
    mass_before = sum(r.ease_index * graph.target_value(r.target) for r in before)
    mass_after = sum(r.ease_index * graph.target_value(r.target) for r in after)
    return {
        "routes_before": len(before),
        "routes_after": len(after),
        "mass_before": mass_before,
        "mass_after": mass_after,
        "risk_reduction": 0.0 if mass_before == 0 else 1.0 - mass_after / mass_before,
        "targets_reachable_before": len({r.target for r in before}),
        "targets_reachable_after": len({r.target for r in after}),
    }


def route_mass_share(
    graph: ExposureGraph, *, max_hops: int = 8, max_routes: int = 5_000
) -> tuple[dict[UUID, float] | None, bool]:
    """Share (0-1) of total attack-route mass that traverses each asset, and whether it is a lower bound.

    Uses the same routes and mass as :class:`ChokePointEngine` (``ease_index * target value``), so a
    value here means exactly "this fraction of the weighted attack surface passes through this
    asset". Entry points are excluded (an attacker starts there); intermediates and targets count.
    The flag is ``True`` when route enumeration hit its bound, so every share is then a lower bound.
    The shares are ``None`` (unavailable, not zero) when a bound (hops or step budget) cut the search
    before any route was found.
    """
    enumeration = enumerate_routes(graph, max_hops=max_hops, max_routes=max_routes)
    if enumeration.exposure_unknown:
        return None, True
    masses = [route.ease_index * graph.target_value(route.target) for route in enumeration.routes]
    total = sum(masses)
    if total <= 0:
        return {}, enumeration.truncated
    through: dict[UUID, float] = {}
    for route, mass in zip(enumeration.routes, masses, strict=True):
        for node in route.nodes[1:]:
            through[node] = through.get(node, 0.0) + mass
    return {node: value / total for node, value in through.items()}, enumeration.truncated

