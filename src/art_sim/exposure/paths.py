"""Bounded enumeration of simple attack paths from entry points to protected targets."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from art_sim.exposure.graph import Edge, ExposureGraph

MAX_HOPS_LIMIT = 16
MAX_PATHS_LIMIT = 50_000
# Every edge expansion counts, not only completed routes: a dense graph with no reachable target
# would otherwise walk every simple path (exponential). ~1s of pure Python at this size.
MAX_ROUTE_STEPS = 1_000_000


@dataclass(frozen=True, slots=True)
class AttackRoute:
    """One simple (cycle-free) route entry -> target with its weights."""

    nodes: tuple[UUID, ...]
    edges: tuple[Edge, ...]

    @property
    def entry(self) -> UUID:
        return self.nodes[0]

    @property
    def target(self) -> UUID:
        return self.nodes[-1]

    @property
    def cost(self) -> float:
        return sum(e.cost for e in self.edges)

    @property
    def ease_index(self) -> float:
        """Product of edge eases; ordinal, never a probability of compromise."""
        product = 1.0
        for e in self.edges:
            product *= e.ease
        return product


@dataclass(frozen=True, slots=True)
class RouteEnumeration:
    """Enumerated routes plus an explicit flag when the safety bound truncated the search."""

    routes: tuple[AttackRoute, ...]
    truncated: bool
    steps_exhausted: bool = False  # truncated by the step budget (a subset of ``truncated``)

    @property
    def exposure_unknown(self) -> bool:
        """A bound (steps, hops) cut the search before any route was found: "no routes" would be a false negative."""
        return self.truncated and not self.routes


def _can_reach_target(graph: ExposureGraph) -> set[UUID]:
    """Nodes with some directed path to a target (reverse BFS; ignores simple-path and hop limits)."""
    seen = set(graph.targets)
    stack = list(seen)
    while stack:
        for edge in graph.in_edges(stack.pop()):
            if edge.source not in seen:
                seen.add(edge.source)
                stack.append(edge.source)
    return seen


def enumerate_routes(
    graph: ExposureGraph, *, max_hops: int = 8, max_routes: int = 5_000, max_steps: int = MAX_ROUTE_STEPS
) -> RouteEnumeration:
    """Depth-first, deterministic enumeration bounded by hops, route count and total edge expansions."""
    if not 1 <= max_hops <= MAX_HOPS_LIMIT:
        raise ValueError(f"max_hops must be between 1 and {MAX_HOPS_LIMIT}")
    if not 1 <= max_routes <= MAX_PATHS_LIMIT:
        raise ValueError(f"max_routes must be between 1 and {MAX_PATHS_LIMIT}")
    routes: list[AttackRoute] = []
    truncated = False
    reach: set[UUID] | None = None
    steps = 0
    for entry in sorted(graph.entry_points, key=str):
        # explicit stack of (node, iterator position) to avoid recursion limits
        path_nodes: list[UUID] = [entry]
        path_edges: list[Edge] = []
        on_path = {entry}
        cursors: list[int] = [0]
        while path_nodes:
            node = path_nodes[-1]
            out = graph.out_edges(node)
            if cursors[-1] >= len(out):
                path_nodes.pop()
                on_path.discard(node)
                cursors.pop()
                if path_edges:
                    path_edges.pop()
                continue
            edge = out[cursors[-1]]
            cursors[-1] += 1
            steps += 1
            if steps > max_steps:
                return RouteEnumeration(tuple(routes), True, True)
            if edge.target in on_path:
                continue
            if edge.target in graph.targets:
                if len(path_edges) + 1 > max_hops:
                    truncated = True  # a longer route exists but is beyond the hop bound
                    continue
                if len(routes) >= max_routes:
                    truncated = True
                    return RouteEnumeration(tuple(routes), truncated)
                routes.append(
                    AttackRoute(nodes=(*path_nodes, edge.target), edges=(*path_edges, edge))
                )
                continue  # a target is terminal: do not traverse through a protected asset
            if len(path_edges) + 1 >= max_hops:
                if reach is None:
                    reach = _can_reach_target(graph)
                truncated = truncated or edge.target in reach  # pruned branch may still lead to a target
                continue
            path_nodes.append(edge.target)
            path_edges.append(edge)
            on_path.add(edge.target)
            cursors.append(0)
    return RouteEnumeration(tuple(routes), truncated)
