"""Security questions answered with the graph algorithms (the Module C scenarios)."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from art_sim.domain.models import RelationshipType
from art_sim.exposure.algorithms import (
    PathResult,
    betweenness_centrality,
    closeness_centrality,
    degree_centrality,
    detect_communities,
    dijkstra,
    minimum_cut,
    multi_source_bfs,
    within_quadratic_budget,
)
from art_sim.exposure.graph import Edge, ExposureGraph
from art_sim.exposure.paths import enumerate_routes

ESCALATION_RELATIONSHIPS = frozenset(
    {
        RelationshipType.ASSUMES_ROLE,
        RelationshipType.IAM_ASSUME_ROLE,
        RelationshipType.CONTAINER_ESCAPE,
        RelationshipType.CREDENTIAL_ACCESS,
    }
)
TRUST_RELATIONSHIPS = frozenset({RelationshipType.TRUSTS, RelationshipType.IAM_ASSUME_ROLE})


@dataclass(frozen=True, slots=True)
class CriticalLink:
    """An edge of the critical path and how much worse the best alternative would be."""

    source: UUID
    target: UUID
    relationship: RelationshipType
    cost_increase: float | None  # None: no alternative exists (bridge / single point of failure)


@dataclass(frozen=True, slots=True)
class CriticalPath:
    """The most attainable route to a target plus the slack of every link."""

    path: PathResult
    links: tuple[CriticalLink, ...]


@dataclass(frozen=True, slots=True)
class ExposureAnalysis:
    """Aggregate answers for the dashboard / API."""

    shortest_hops: dict[UUID, PathResult]
    weighted_paths: dict[UUID, PathResult]
    critical_paths: dict[UUID, CriticalPath]
    betweenness: dict[UUID, float]
    degree: dict[UUID, float]
    closeness: dict[UUID, float]
    communities: tuple[frozenset[UUID], ...]
    single_points_of_failure: tuple[UUID, ...]
    multi_route_nodes: dict[UUID, int]
    escalation_edges: tuple[tuple[UUID, UUID, RelationshipType], ...]
    dangerous_trusts: tuple[tuple[UUID, UUID, RelationshipType], ...]
    min_cut_value: float
    unreachable_targets: tuple[UUID, ...]
    skipped: tuple[str, ...] = ()  # analyses not run because the graph is above the work budget


def analyse_exposure(graph: ExposureGraph, *, max_hops: int = 8) -> ExposureAnalysis:
    """Run every Module C scenario over one graph."""
    entries = sorted(graph.entry_points, key=str)
    full = within_quadratic_budget(graph)
    shortest: dict[UUID, PathResult] = {}
    weighted: dict[UUID, PathResult] = {}
    critical: dict[UUID, CriticalPath] = {}
    unreachable: list[UUID] = []
    # One multi-source BFS and one multi-source Dijkstra serve every target (was entries x targets runs).
    hop_parent = multi_source_bfs(graph, entries)
    dist, cost_parent = dijkstra(graph, entries)
    for target in sorted(graph.targets, key=str):
        if target not in hop_parent or target not in cost_parent:
            unreachable.append(target)
            continue
        shortest[target] = _route(hop_parent, target)
        weighted[target] = _route(cost_parent, target, cost=dist[target])
        if full:  # one Dijkstra per link of each path: only affordable below the work budget
            critical[target] = _critical_path(graph, weighted[target])

    enumeration = enumerate_routes(graph, max_hops=max_hops)
    routes = enumeration.routes
    participation: dict[UUID, int] = {}
    for route in routes:
        for node in route.nodes[1:-1]:
            participation[node] = participation.get(node, 0) + 1
    spof: tuple[UUID, ...] = ()
    communities: tuple[frozenset[UUID], ...] = ()
    if full:
        spof = tuple(sorted((n for n in graph.assets if _is_single_point_of_failure(graph, n)), key=str))
        communities = detect_communities(graph)
    community_of = {n: i for i, group in enumerate(communities) for n in group}
    route_edges = {(e.source, e.target, e.relationship) for r in routes for e in r.edges}
    escalation = tuple(sorted((k for k in route_edges if k[2] in ESCALATION_RELATIONSHIPS), key=_edge_key))
    dangerous = tuple(
        sorted(
            (
                k
                for k in route_edges
                if k[2] in TRUST_RELATIONSHIPS and community_of.get(k[0]) != community_of.get(k[1])
            ),
            key=_edge_key,
        )
    )
    cut = minimum_cut(graph)
    return ExposureAnalysis(
        shortest_hops=shortest,
        weighted_paths=weighted,
        critical_paths=critical,
        betweenness=betweenness_centrality(graph) if full else {},
        degree=degree_centrality(graph),
        closeness=closeness_centrality(graph) if full else {},
        communities=communities,
        single_points_of_failure=spof,
        multi_route_nodes={k: v for k, v in participation.items() if v > 1},
        escalation_edges=escalation,
        dangerous_trusts=dangerous,
        min_cut_value=cut.value,
        unreachable_targets=tuple(unreachable),
        skipped=(
            *(() if full else ("betweenness", "closeness", "communities", "critical_paths", "dangerous_trusts", "single_points_of_failure")),
            *(("routes",) if enumeration.exposure_unknown else ()),
        ),
    )


def _edge_key(k: tuple[UUID, UUID, RelationshipType]) -> tuple[str, str, str]:
    return (str(k[0]), str(k[1]), k[2].value)


def _route(parent: dict[UUID, Edge], target: UUID, *, cost: float | None = None) -> PathResult:
    """Walk a multi-source parent map back to the entry that owns the route to ``target``."""
    edges: list[Edge] = []
    node = target
    while node in parent:
        edges.append(parent[node])
        node = parent[node].source
    edges.reverse()
    return PathResult(
        nodes=(node, *(e.target for e in edges)),
        edges=tuple(edges),
        cost=sum(e.cost for e in edges) if cost is None else cost,
    )


def _critical_path(graph: ExposureGraph, path: PathResult) -> CriticalPath:
    """Replacement-path slack: re-run Dijkstra with each link banned (bounded by path length)."""
    entries = [path.nodes[0]]
    links: list[CriticalLink] = []
    for edge in path.edges:
        dist, _ = dijkstra(graph, entries, banned_edges=frozenset({(edge.source, edge.target)}))
        alt = dist.get(path.nodes[-1])
        links.append(
            CriticalLink(
                source=edge.source,
                target=edge.target,
                relationship=edge.relationship,
                cost_increase=None if alt is None else max(0.0, alt - path.cost),
            )
        )
    return CriticalPath(path=path, links=tuple(links))


def _is_single_point_of_failure(graph: ExposureGraph, node: UUID) -> bool:
    """True when removing ``node`` strictly reduces the set of reachable targets."""
    if node in graph.entry_points or node in graph.targets:
        return False
    before = _reachable_targets(graph)
    if not before:
        return False
    return _reachable_targets(graph.without(nodes=(node,))) < before


def _reachable_targets(graph: ExposureGraph) -> frozenset[UUID]:
    dist, _ = dijkstra(graph, graph.entry_points)
    return frozenset(t for t in graph.targets if t in dist)
