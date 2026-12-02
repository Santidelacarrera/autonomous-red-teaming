import type { GraphEdge, GraphNode } from "../api/types";

export interface PlacedNode extends GraphNode { readonly x: number; readonly y: number; readonly layer: number; }
export interface Layout { readonly nodes: PlacedNode[]; readonly width: number; readonly height: number; readonly layers: number; readonly unreached: number; }

export const NODE_W = 132;
export const NODE_H = 34;
const COL_GAP = 96;
const ROW_GAP = 18;
const PAD = 24;

/**
 * Layered layout: x is the shortest hop distance from any internet entry point (so the picture reads
 * left-to-right as "how far from the attacker"), and assets no entry point can reach go in a final
 * column. Deterministic: same topology, same picture. It claims nothing about exploitability.
 */
export function layoutLayers(nodes: GraphNode[], edges: GraphEdge[]): Layout {
  const out = new Map<string, string[]>();
  for (const edge of edges) out.set(edge.source, [...(out.get(edge.source) ?? []), edge.target]);
  const depth = new Map<string, number>();
  let frontier = nodes.filter((n) => n.entry).map((n) => n.id).sort();
  for (const id of frontier) depth.set(id, 0);
  while (frontier.length) {
    const next: string[] = [];
    for (const id of frontier) {
      for (const target of out.get(id) ?? []) {
        if (!depth.has(target)) { depth.set(target, (depth.get(id) ?? 0) + 1); next.push(target); }
      }
    }
    frontier = next.sort();
  }
  const reached = Math.max(-1, ...depth.values());
  const unreached = nodes.filter((n) => !depth.has(n.id)).length;
  const lastLayer = unreached ? reached + 1 : reached;
  const columns = new Map<number, GraphNode[]>();
  for (const node of nodes) {
    const layer = depth.get(node.id) ?? lastLayer;
    columns.set(layer, [...(columns.get(layer) ?? []), node]);
  }
  const placed: PlacedNode[] = [];
  let tallest = 0;
  for (const [layer, members] of [...columns.entries()].sort((a, b) => a[0] - b[0])) {
    members.sort((a, b) => Number(b.crown_jewel) - Number(a.crown_jewel) || a.name.localeCompare(b.name));
    members.forEach((node, row) => placed.push({ ...node, layer, x: PAD + layer * (NODE_W + COL_GAP), y: PAD + row * (NODE_H + ROW_GAP) }));
    tallest = Math.max(tallest, members.length);
  }
  const layers = Math.max(0, lastLayer + 1);
  return { nodes: placed, layers, unreached, width: PAD * 2 + layers * NODE_W + Math.max(0, layers - 1) * COL_GAP, height: PAD * 2 + tallest * NODE_H + Math.max(0, tallest - 1) * ROW_GAP };
}

/** Node ids that are named as choke points (kind "node"), so the picture can show where one fix cuts the most routes. */
export function chokeIds(nodes: GraphNode[], chokeLabels: string[]): Set<string> {
  const wanted = new Set(chokeLabels);
  return new Set(nodes.filter((n) => wanted.has(n.name)).map((n) => n.id));
}

export const CRITICALITY_COLOR: Record<string, string> = { low: "#58d89a", medium: "#ecbd55", high: "#f08a5d", critical: "#f07b7b" };

/** Node caption: crown jewels carry a star so the distinction does not rely on colour alone (crown jewel and critical share a red). */
export function nodeLabel(node: Pick<GraphNode, "name" | "crown_jewel">, max = 18): string {
  const label = `${node.crown_jewel ? "★ " : ""}${node.name}`;
  return label.length > max ? `${label.slice(0, max - 1)}…` : label;
}
