import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode } from "../api/types";
import { chokeIds, layoutLayers, nodeLabel } from "../utils/graph";
import { AttackGraph } from "./AttackGraph";

const node = (id: string, name: string, over: Partial<GraphNode> = {}): GraphNode => ({ id, name, type: "compute", criticality: "medium", environment: "production", crown_jewel: false, entry: false, findings: 0, ...over });
const nodes: GraphNode[] = [
  node("n", "internet", { type: "internet", entry: true }), node("w", "web", { findings: 2 }), node("a", "app"),
  node("d", "db", { type: "database", crown_jewel: true, criticality: "high" }), node("x", "orphan"),
];
const edges: GraphEdge[] = [{ source: "n", target: "w", type: "EXPOSES" }, { source: "w", target: "a", type: "NETWORK_REACHABLE" }, { source: "a", target: "d", type: "TRUSTS" }];

afterEach(cleanup);

describe("layoutLayers", () => {
  it("places assets by hop distance from the internet and parks unreachable ones in a last column", () => {
    const layout = layoutLayers(nodes, edges);
    const layer = Object.fromEntries(layout.nodes.map((n) => [n.name, n.layer]));
    expect(layer).toEqual({ internet: 0, web: 1, app: 2, db: 3, orphan: 4 });
    expect(layout.unreached).toBe(1);
    expect(layout.layers).toBe(5);
  });

  it("is deterministic and never overlaps nodes in a column", () => {
    const wide = [node("n", "internet", { entry: true }), ...["a", "b", "c"].map((i) => node(i, `svc-${i}`))];
    const links = ["a", "b", "c"].map((i) => ({ source: "n", target: i, type: "EXPOSES" }));
    const first = layoutLayers(wide, links);
    expect(layoutLayers([...wide].reverse(), links).nodes.map((n) => [n.name, n.x, n.y]).sort()).toEqual(first.nodes.map((n) => [n.name, n.x, n.y]).sort());
    const ys = first.nodes.filter((n) => n.layer === 1).map((n) => n.y);
    expect(new Set(ys).size).toBe(3);
  });

  it("copes with no entry point or no nodes", () => {
    expect(layoutLayers([], []).nodes).toEqual([]);
    expect(layoutLayers([node("a", "a")], []).unreached).toBe(1);
  });
});

describe("chokeIds", () => {
  it("matches node-kind choke labels to assets by name", () => {
    expect([...chokeIds(nodes, ["web", "not-an-asset"])]).toEqual(["w"]);
  });
});

describe("nodeLabel", () => {
  it("marks crown jewels with a star and truncates to the limit", () => {
    expect(nodeLabel({ name: "db", crown_jewel: true })).toBe("★ db");
    expect(nodeLabel({ name: "web", crown_jewel: false })).toBe("web");
    expect(nodeLabel({ name: "a-very-long-asset-name", crown_jewel: true })).toHaveLength(18);
  });
});

describe("AttackGraph", () => {
  it("keeps focusable nodes reachable (group, not img) and shows non-colour cues and the criticality legend", () => {
    render(<AttackGraph nodes={nodes} edges={edges} />);
    expect(screen.queryByRole("img")).toBeNull();
    expect(screen.getByRole("button", { name: /^db, database, high, crown jewel$/ })).toBeTruthy();
    expect(screen.getByText("★ db")).toBeTruthy();
    for (const level of ["low", "medium", "high", "critical"]) expect(screen.getByText(level)).toBeTruthy();
  });

  it("draws every asset and explains what an asset reaches when it is selected", () => {
    render(<AttackGraph nodes={nodes} edges={edges} chokeLabels={["web"]} />);
    expect(screen.getByRole("group", { name: /5 assets and 3 relationships/ })).toBeTruthy();
    expect(screen.getByText(/1 asset\(s\) in the last column cannot be reached/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^web,/ }));
    expect(screen.getByRole("status").textContent).toMatch(/named as a choke point/);
    expect(screen.getByRole("status").textContent).toMatch(/internet EXPOSES web/);
    expect(screen.getByRole("status").textContent).toMatch(/web NETWORK_REACHABLE app/);
  });

  it("is keyboard operable and says so when empty", () => {
    const { rerender } = render(<AttackGraph nodes={nodes} edges={edges} />);
    const target = screen.getByRole("button", { name: /^db,/ });
    fireEvent.keyDown(target, { key: "Enter" });
    expect(screen.getByRole("status").textContent).toMatch(/crown jewel/);
    rerender(<AttackGraph nodes={[]} edges={[]} />);
    expect(screen.getByRole("status").textContent).toMatch(/No assets/);
  });
});
