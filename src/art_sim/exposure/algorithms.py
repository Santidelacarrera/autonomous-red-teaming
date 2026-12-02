"""Graph algorithms over :class:`ExposureGraph` (pure Python, bounded, deterministic).

Each routine is applied to a concrete security question in :mod:`art_sim.exposure.analysis`
and :mod:`art_sim.exposure.choke_points`; none exists only to carry an algorithm's name.
"""

from __future__ import annotations

import heapq
import math
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from uuid import UUID

from art_sim.exposure.graph import Edge, ExposureGraph

_EPS = 1e-9
INF_CAPACITY = 1e18
# Per-node sweeps (betweenness, closeness, single points of failure) and community merging cost
# ~nodes x edges; above this product (e.g. 1,000 x 1,000) they are skipped and reported as such.
QUADRATIC_MAX_WORK = 1_000_000


def within_quadratic_budget(graph: ExposureGraph) -> bool:
    """True when the O(V x (V + E)) analyses are cheap enough to run for this graph."""
    # V x (V + E), not V x E: closeness and the SPOF sweep pay V^2 even on a sparse graph.
    nodes = len(graph.assets)
    return nodes * (nodes + len(graph.edges)) <= QUADRATIC_MAX_WORK


# --------------------------------------------------------------------------- shortest paths
@dataclass(frozen=True, slots=True)
class PathResult:
    """A concrete route: node ids, the edges used and its additive cost."""

    nodes: tuple[UUID, ...]
    edges: tuple[Edge, ...]
    cost: float

    @property
    def ease_index(self) -> float:
        """Product of edge eases (``exp(-cost)``): an ordinal index, not a probability."""
        return math.exp(-self.cost)


def bfs_shortest_path(graph: ExposureGraph, source: UUID, target: UUID) -> PathResult | None:
    """Fewest-hops route (unweighted shortest path); ties broken deterministically."""
    if source == target:
        return None
    parent: dict[UUID, Edge] = {}
    seen = {source}
    queue: deque[UUID] = deque([source])
    while queue:
        node = queue.popleft()
        for edge in graph.out_edges(node):
            if edge.target in seen:
                continue
            seen.add(edge.target)
            parent[edge.target] = edge
            if edge.target == target:
                return _rebuild(parent, source, target)
            queue.append(edge.target)
    return None


def multi_source_bfs(graph: ExposureGraph, sources: Sequence[UUID]) -> dict[UUID, Edge]:
    """One BFS from every source at once (source order breaks ties); returns each node's incoming edge."""
    parent: dict[UUID, Edge] = {}
    seen = set(sources)
    queue: deque[UUID] = deque(sources)
    while queue:
        node = queue.popleft()
        for edge in graph.out_edges(node):
            if edge.target not in seen:
                seen.add(edge.target)
                parent[edge.target] = edge
                queue.append(edge.target)
    return parent


def dijkstra(
    graph: ExposureGraph,
    sources: Iterable[UUID],
    *,
    banned_edges: frozenset[tuple[UUID, UUID]] = frozenset(),
) -> tuple[dict[UUID, float], dict[UUID, Edge]]:
    """Multi-source Dijkstra on ``cost``; returns distances and the best incoming edge."""
    dist: dict[UUID, float] = {}
    parent: dict[UUID, Edge] = {}
    heap: list[tuple[float, str, UUID]] = []
    for source in sources:
        dist[source] = 0.0
        heapq.heappush(heap, (0.0, str(source), source))
    settled: set[UUID] = set()
    while heap:
        d, _, node = heapq.heappop(heap)
        if node in settled:
            continue
        settled.add(node)
        for edge in graph.out_edges(node):
            if (edge.source, edge.target) in banned_edges:
                continue
            nd = d + edge.cost
            if nd < dist.get(edge.target, math.inf) - _EPS:
                dist[edge.target] = nd
                parent[edge.target] = edge
                heapq.heappush(heap, (nd, str(edge.target), edge.target))
    return dist, parent


def weighted_shortest_path(graph: ExposureGraph, source: UUID, target: UUID) -> PathResult | None:
    """Minimum-cost (maximum ease-product) route from ``source`` to ``target``."""
    dist, parent = dijkstra(graph, [source])
    if target not in dist or source == target:
        return None
    return _rebuild(parent, source, target, cost=dist[target])


def _rebuild(parent: Mapping[UUID, Edge], source: UUID, target: UUID, *, cost: float | None = None) -> PathResult:
    edges: list[Edge] = []
    node = target
    while node != source:
        edge = parent[node]
        edges.append(edge)
        node = edge.source
    edges.reverse()
    return PathResult(
        nodes=(source, *(e.target for e in edges)),
        edges=tuple(edges),
        cost=sum(e.cost for e in edges) if cost is None else cost,
    )


# ----------------------------------------------------------------------------- centrality
def degree_centrality(graph: ExposureGraph) -> dict[UUID, float]:
    """Normalised (in+out) degree: how many direct trust/network relations a node has."""
    n = len(graph.assets)
    denom = max(1, 2 * (n - 1))
    return {node: (len(graph.in_edges(node)) + len(graph.out_edges(node))) / denom for node in graph.nodes}


def closeness_centrality(graph: ExposureGraph) -> dict[UUID, float]:
    """Wasserman–Faust closeness on weighted out-distances (0 for nodes that reach nothing)."""
    n = len(graph.assets)
    result: dict[UUID, float] = {}
    for node in graph.nodes:
        dist, _ = dijkstra(graph, [node])
        others = [d for k, d in dist.items() if k != node]
        total = sum(others)
        if not others or total <= 0:
            result[node] = 0.0
            continue
        reach = len(others)
        result[node] = (reach / total) * (reach / max(1, n - 1))
    return result


def betweenness_centrality(graph: ExposureGraph, *, normalized: bool = True) -> dict[UUID, float]:
    """Brandes' algorithm for weighted directed graphs (shortest = minimum ``cost``)."""
    nodes = graph.nodes
    score = {v: 0.0 for v in nodes}
    for s in nodes:
        stack: list[UUID] = []
        preds: dict[UUID, list[UUID]] = {v: [] for v in nodes}
        sigma = {v: 0.0 for v in nodes}
        sigma[s] = 1.0
        dist: dict[UUID, float] = {}
        seen: dict[UUID, float] = {s: 0.0}
        heap: list[tuple[float, str, UUID, UUID]] = [(0.0, str(s), s, s)]
        while heap:
            d, _, pred, v = heapq.heappop(heap)
            if v in dist:
                continue
            if v != s:
                sigma[v] += sigma[pred]
            stack.append(v)
            dist[v] = d
            for edge in graph.out_edges(v):
                w = edge.target
                nd = d + edge.cost
                if w in dist:
                    continue
                if w not in seen or nd < seen[w] - _EPS:
                    seen[w] = nd
                    sigma[w] = 0.0
                    preds[w] = [v]
                    heapq.heappush(heap, (nd, str(w), v, w))
                elif abs(nd - seen[w]) <= _EPS:
                    sigma[w] += sigma[v]
                    preds[w].append(v)
        delta = {v: 0.0 for v in nodes}
        while stack:
            w = stack.pop()
            for v in preds[w]:
                delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                score[w] += delta[w]
    if normalized and len(nodes) > 2:
        scale = 1.0 / ((len(nodes) - 1) * (len(nodes) - 2))
        score = {k: v * scale for k, v in score.items()}
    return score


# ------------------------------------------------------------------- max-flow / min-cut
@dataclass(frozen=True, slots=True)
class MinCut:
    """Result of a minimum s–t cut: ``feasible`` is False when only uncuttable elements remain."""

    value: float
    nodes: tuple[UUID, ...]
    edges: tuple[tuple[UUID, UUID], ...]
    feasible: bool


class _Dinic:
    """Dinic's max-flow on an adjacency-list residual network."""

    def __init__(self, size: int) -> None:
        self.adj: list[list[int]] = [[] for _ in range(size)]
        self.to: list[int] = []
        self.cap: list[float] = []

    def add(self, u: int, v: int, capacity: float) -> int:
        self.adj[u].append(len(self.to))
        self.to.append(v)
        self.cap.append(capacity)
        self.adj[v].append(len(self.to))
        self.to.append(u)
        self.cap.append(0.0)
        return len(self.to) - 2

    def _levels(self, s: int, t: int) -> list[int] | None:
        level = [-1] * len(self.adj)
        level[s] = 0
        queue = deque([s])
        while queue:
            u = queue.popleft()
            for idx in self.adj[u]:
                if self.cap[idx] > _EPS and level[self.to[idx]] < 0:
                    level[self.to[idx]] = level[u] + 1
                    queue.append(self.to[idx])
        return level if level[t] >= 0 else None

    def max_flow(self, s: int, t: int) -> float:
        flow = 0.0
        while (level := self._levels(s, t)) is not None:
            pointer = [0] * len(self.adj)
            while (pushed := self._dfs(s, t, INF_CAPACITY * 4, level, pointer)) > _EPS:
                flow += pushed
                if flow >= INF_CAPACITY:
                    return flow
        return flow

    def _dfs(self, u: int, t: int, limit: float, level: list[int], pointer: list[int]) -> float:
        # Iterative DFS keeps recursion depth bounded on large graphs.
        path: list[int] = []
        node = u
        while True:
            if node == t:
                pushed = min([limit, *(self.cap[i] for i in path)])
                for i in path:
                    self.cap[i] -= pushed
                    self.cap[i ^ 1] += pushed
                return pushed
            advanced = False
            while pointer[node] < len(self.adj[node]):
                idx = self.adj[node][pointer[node]]
                nxt = self.to[idx]
                if self.cap[idx] > _EPS and level[nxt] == level[node] + 1:
                    path.append(idx)
                    node = nxt
                    advanced = True
                    break
                pointer[node] += 1
            if not advanced:
                if not path:
                    return 0.0
                level[node] = -1  # dead end
                idx = path.pop()
                node = self.to[idx ^ 1]

    def reachable_from(self, s: int) -> set[int]:
        seen = {s}
        queue = deque([s])
        while queue:
            u = queue.popleft()
            for idx in self.adj[u]:
                if self.cap[idx] > _EPS and self.to[idx] not in seen:
                    seen.add(self.to[idx])
                    queue.append(self.to[idx])
        return seen


def minimum_cut(
    graph: ExposureGraph,
    *,
    node_cost: Callable[[UUID], float | None] = lambda _n: 1.0,
    edge_cost: Callable[[UUID, UUID], float | None] = lambda _u, _v: None,
) -> MinCut:
    """Cheapest set of nodes/edges whose removal disconnects every entry from every target.

    Nodes are split (``in -> out``) so a node cut becomes an ordinary arc cut. A cost of
    ``None`` marks the element as *not cuttable* (infinite capacity). Entry points and targets
    are never cuttable as nodes (you cannot "patch away" the internet or the asset you protect).
    By default only nodes can be cut; supply ``edge_cost`` to allow trust/permission removal.
    """
    index = {node: i for i, node in enumerate(graph.nodes)}
    n = len(index)
    source, sink = 2 * n, 2 * n + 1
    net = _Dinic(2 * n + 2)
    node_arc: dict[UUID, int] = {}
    for node, i in index.items():
        fixed = node in graph.entry_points or node in graph.targets
        cost = None if fixed else node_cost(node)
        node_arc[node] = net.add(2 * i, 2 * i + 1, INF_CAPACITY if cost is None else max(cost, _EPS))
    edge_arc: dict[tuple[UUID, UUID], int] = {}
    for edge in graph.edges:
        key = (edge.source, edge.target)
        if key in edge_arc:
            continue
        cost = edge_cost(*key)
        edge_arc[key] = net.add(
            2 * index[edge.source] + 1, 2 * index[edge.target], INF_CAPACITY if cost is None else max(cost, _EPS)
        )
    for entry in graph.entry_points:
        net.add(source, 2 * index[entry], INF_CAPACITY)
    for target in graph.targets:
        net.add(2 * index[target] + 1, sink, INF_CAPACITY)
    value = net.max_flow(source, sink)
    if value >= INF_CAPACITY / 2:
        return MinCut(value=math.inf, nodes=(), edges=(), feasible=False)
    side = net.reachable_from(source)
    cut_nodes = tuple(
        sorted(
            (nd for nd, i in index.items() if (2 * i in side) and (2 * i + 1 not in side)),
            key=str,
        )
    )
    cut_edges = tuple(
        sorted(
            (
                (u, v)
                for (u, v) in edge_arc
                if (2 * index[u] + 1 in side) and (2 * index[v] not in side)
            ),
            key=lambda uv: (str(uv[0]), str(uv[1])),
        )
    )
    return MinCut(value=value, nodes=cut_nodes, edges=cut_edges, feasible=True)


# ---------------------------------------------------------------------------- communities
def detect_communities(graph: ExposureGraph) -> tuple[frozenset[UUID], ...]:
    """Greedy modularity maximisation (Clauset-Newman-Moore) on the undirected projection.

    Edge weight is the ease index. Communities approximate trust/network "blast zones"; a
    relationship crossing communities is a candidate segmentation boundary. Merging stops as
    soon as no merge increases modularity, so unrelated components stay separate.
    """
    nodes = graph.nodes
    pair_weight: dict[tuple[UUID, UUID], float] = {}
    for e in graph.edges:
        key = (e.source, e.target) if str(e.source) < str(e.target) else (e.target, e.source)
        pair_weight[key] = pair_weight.get(key, 0.0) + e.ease
    total = sum(pair_weight.values())
    members: dict[UUID, set[UUID]] = {n: {n} for n in nodes}
    if total <= 0:
        return tuple(frozenset(m) for _, m in sorted(members.items(), key=lambda kv: str(kv[0])))
    strength = {n: 0.0 for n in nodes}
    link: dict[UUID, dict[UUID, float]] = {n: {} for n in nodes}
    for (u, v), w in pair_weight.items():
        strength[u] += w
        strength[v] += w
        link[u][v] = link[u].get(v, 0.0) + w
        link[v][u] = link[v].get(u, 0.0) + w
    two_w = 2.0 * total
    while True:
        best: tuple[float, str, str, UUID, UUID] | None = None
        for u, neighbours in link.items():
            for v, w in neighbours.items():
                if str(u) >= str(v):
                    continue
                dq = 2.0 * (w / two_w - (strength[u] / two_w) * (strength[v] / two_w))
                cand = (-round(dq, 12), str(u), str(v), u, v)
                if dq > _EPS and (best is None or cand[:3] < best[:3]):
                    best = cand
        if best is None:
            break
        _, _, _, u, v = best
        for other, w in link[v].items():
            if other == u:
                continue
            link[u][other] = link[u].get(other, 0.0) + w
            link[other][u] = link[other].get(u, 0.0) + w
            del link[other][v]
        link[u].pop(v, None)
        del link[v]
        strength[u] += strength.pop(v)
        members[u] |= members.pop(v)
    return tuple(frozenset(m) for m in sorted(members.values(), key=lambda m: min(str(x) for x in m)))
