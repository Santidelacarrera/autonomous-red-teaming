import { useMemo, useState } from "react";
import type { GraphEdge, GraphNode } from "../api/types";
import { CRITICALITY_COLOR, NODE_H, NODE_W, chokeIds, layoutLayers, nodeLabel } from "../utils/graph";

interface Props { readonly nodes: GraphNode[]; readonly edges: GraphEdge[]; readonly chokeLabels?: string[]; readonly truncated?: boolean; }

/** Interactive topology: click a node to see what it reaches and what reaches it; zoom with the buttons. */
export function AttackGraph({ nodes, edges, chokeLabels = [], truncated = false }: Props) {
  const layout = useMemo(() => layoutLayers(nodes, edges), [nodes, edges]);
  const choke = useMemo(() => chokeIds(nodes, chokeLabels), [nodes, chokeLabels]);
  const [selected, setSelected] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const byId = useMemo(() => new Map(layout.nodes.map((n) => [n.id, n])), [layout]);
  const focus = selected ? edges.filter((e) => e.source === selected || e.target === selected) : [];
  const active = new Set(focus.flatMap((e) => [e.source, e.target]));
  if (nodes.length === 0) return <p className="state pending" role="status">No assets in your inventory to draw.</p>;
  const sel = selected ? byId.get(selected) : undefined;
  return <div className="attack-graph">
    <div className="graph-tools">
      <button className="secondary-button" onClick={() => setZoom(Math.max(0.5, zoom - 0.25))} aria-label="Zoom out">-</button>
      <button className="secondary-button" onClick={() => setZoom(Math.min(2, zoom + 0.25))} aria-label="Zoom in">+</button>
      <span className="graph-legend"><i style={{ background: "#78e5f2" }} /> internet entry <b aria-hidden="true">★</b> crown jewel <i className="ring" /> choke point · outline = criticality: {Object.entries(CRITICALITY_COLOR).map(([level, color]) => <span key={level}><i style={{ background: color }} /> {level} </span>)}</span>
    </div>
    {truncated ? <p className="state pending" role="status">Large inventory: only the first assets are drawn.</p> : null}
    {layout.unreached ? <p className="graph-note">{layout.unreached} asset(s) in the last column cannot be reached from an internet entry point in the imported topology.</p> : null}
    <div className="graph-scroll">
      <svg role="group" aria-label={`Topology of ${nodes.length} assets and ${edges.length} relationships`} width={layout.width * zoom} height={layout.height * zoom} viewBox={`0 0 ${layout.width} ${layout.height}`}>
        <defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#5d7280" /></marker></defs>
        {edges.map((edge, index) => {
          const a = byId.get(edge.source); const b = byId.get(edge.target);
          if (!a || !b) return null;
          const x1 = a.x + NODE_W; const y1 = a.y + NODE_H / 2; const x2 = b.x; const y2 = b.y + NODE_H / 2;
          const hot = selected !== null && (edge.source === selected || edge.target === selected);
          return <path key={index} d={`M${x1},${y1} C${x1 + 40},${y1} ${x2 - 40},${y2} ${x2},${y2}`} fill="none" stroke={hot ? "#78e5f2" : "#33444f"} strokeWidth={hot ? 2 : 1} opacity={selected && !hot ? 0.25 : 1} markerEnd="url(#arrow)"><title>{`${a.name} ${edge.type} ${b.name}`}</title></path>;
        })}
        {layout.nodes.map((node) => <g key={node.id} role="button" tabIndex={0} aria-label={`${node.name}, ${node.type}, ${node.criticality}${node.crown_jewel ? ", crown jewel" : ""}${node.entry ? ", internet entry" : ""}`} aria-pressed={selected === node.id}
          onClick={() => setSelected(selected === node.id ? null : node.id)} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") setSelected(selected === node.id ? null : node.id); }}
          opacity={selected && selected !== node.id && !active.has(node.id) ? 0.35 : 1} style={{ cursor: "pointer" }}>
          <rect x={node.x} y={node.y} width={NODE_W} height={NODE_H} rx={node.entry ? 17 : 6} fill="#0f1a22" stroke={node.entry ? "#78e5f2" : node.crown_jewel ? "#f07b7b" : CRITICALITY_COLOR[node.criticality] ?? "#5d7280"} strokeWidth={selected === node.id ? 3 : 1.5} />
          {choke.has(node.id) ? <rect x={node.x - 4} y={node.y - 4} width={NODE_W + 8} height={NODE_H + 8} rx={9} fill="none" stroke="#d9b56b" strokeDasharray="4 3" /> : null}
          <text x={node.x + 8} y={node.y + 14} fill="#dbe8ee" fontSize="11" fontWeight="600">{nodeLabel(node)}</text>
          <text x={node.x + 8} y={node.y + 27} fill="#7f93a0" fontSize="9">{node.type}{node.findings ? ` · ${node.findings} finding${node.findings === 1 ? "" : "s"}` : ""}</text>
        </g>)}
      </svg>
    </div>
    {sel ? <div className="graph-detail" role="status">
      <b>{sel.name}</b> · {sel.type} · {sel.environment} · criticality {sel.criticality}{sel.crown_jewel ? " · crown jewel" : ""}{sel.entry ? " · internet entry" : ""}{choke.has(sel.id) ? " · named as a choke point" : ""}
      <ul>{focus.map((e, i) => <li key={i}>{byId.get(e.source)?.name} <small>{e.type}</small> {byId.get(e.target)?.name}</li>)}</ul>
      {focus.length === 0 ? <p>No relationships touch this asset.</p> : null}
    </div> : <p className="graph-note">Select an asset to see what reaches it and what it reaches. Columns show hops from the internet; the picture shows topology, not exploitability.</p>}
  </div>;
}
