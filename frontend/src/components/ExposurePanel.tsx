import { useEffect, useState } from "react";
import type { SimulationApi } from "../api/simulations";
import type { ExposureReport } from "../api/types";
import { formatCost, formatPercent } from "../utils/exposure";
import { ErrorState, LoadingState } from "./States";

export function ExposurePanel({ api, runId }: { readonly api: SimulationApi; readonly runId: string }) {
  const [context, setContext] = useState({ api, runId, generation: 0 });
  if (context.api !== api || context.runId !== runId) setContext({ api, runId, generation: context.generation + 1 });
  return <ExposureLoader key={context.generation} api={api} runId={runId} />;
}

function ExposureLoader({ api, runId }: { readonly api: SimulationApi; readonly runId: string }) {
  const [state, setState] = useState<{ readonly loading: boolean; readonly error: unknown; readonly data: ExposureReport | null }>({ loading: true, error: null, data: null });
  useEffect(() => {
    let active = true;
    void Promise.resolve().then(async () => {
      if (!active) return;
      setState({ loading: true, error: null, data: null });
      const data = await api.exposure(runId);
      if (active) setState({ loading: false, error: null, data });
    }).catch((error: unknown) => { if (active) setState({ loading: false, error, data: null }); });
    return () => { active = false; };
  }, [api, runId]);
  if (state.loading) return <LoadingState />;
  if (state.error || !state.data) return <ErrorState error={state.error} />;
  return <ExposureView report={state.data} />;
}

export function ExposureView({ report }: { readonly report: ExposureReport }) {
  const top = report.choke_points[0];
  const skipped = report.skipped ?? [];
  const routesUnknown = skipped.includes("routes");
  const unknownMessage = "Exposure unknown: route search bound reached before any route was found";
  const rankingSkipped = skipped.includes("ranking");
  const spofSkipped = skipped.includes("single_points_of_failure");
  const betweennessSkipped = skipped.includes("betweenness");
  return <div className="exposure">
    <p className="proposal-label">{report.data_source.toUpperCase()} · SIMULATION ONLY · {report.graph_version}</p>
    <p className="state">{report.methodology}</p>
    <div className="metrics-grid">
      <div className="metric-card cyan"><span>Attack routes</span><strong>{report.routes_total}</strong><small>{report.routes_truncated ? "search bound reached — reductions are lower bounds" : "complete within hop bound"}</small></div>
      <div className="metric-card green"><span>Best single fix</span><strong>{top ? formatPercent(top.risk_reduction) : "—"}</strong><small>{top ? top.label : routesUnknown ? unknownMessage : rankingSkipped ? "ranking skipped" : "no route to a protected target"}</small></div>
      <div className="metric-card violet"><span>Minimum cut</span><strong>{report.min_cut.feasible ? report.min_cut.size : "n/a"}</strong><small>{report.min_cut.feasible ? report.min_cut.assets.join(", ") || "none" : "a direct entry→target relationship must be removed"}</small></div>
      <div className="metric-card amber"><span>Single points of failure</span><strong>{spofSkipped ? "not computed" : report.single_points_of_failure.length}</strong><small>{spofSkipped ? "skipped: graph above the analysis work budget" : report.single_points_of_failure.join(", ") || "none"}</small></div>
    </div>
    {skipped.length > 0 ? <p className="state" role="status">Analyses skipped (graph above the analysis work budget or route search bound reached): {skipped.join(", ")}. Results below are incomplete.</p> : null}
    {report.notes.length > 0 ? <ul className="exposure-notes" aria-label="Analysis notes">{report.notes.map((note) => <li key={note}>{note}</li>)}</ul> : null}
    {report.choke_points.length === 0 ? <p className="state">{routesUnknown ? unknownMessage : rankingSkipped ? "Ranking skipped: graph above the analysis work budget" : "No choke points: no entry point reaches a protected target."}</p> : <><span className="eyebrow exposure-label">RANKED MITIGATIONS</span><div className="table-wrap"><table aria-label="Ranked mitigations">
      <thead><tr><th>#</th><th>Mitigation</th><th>Routes cut</th><th>Risk reduction</th><th>Residual</th><th>Betweenness rank</th><th>Cost · time</th></tr></thead>
      <tbody>{report.choke_points.map((point) => <tr key={`${point.kind}:${point.label}`}>
        <td>{point.rank}</td>
        <td><strong>{point.label}</strong> <span className="badge">{point.kind}</span><details><summary>Why</summary><p>{point.explanation}</p></details></td>
        <td>{point.routes_interrupted}/{point.routes_total}</td>
        <td><meter min={0} max={1} value={point.risk_reduction} aria-label={`Risk reduction ${formatPercent(point.risk_reduction)}`} /> {formatPercent(point.risk_reduction)}</td>
        <td>{formatPercent(point.residual_risk)}{point.alternative_routes_remaining > 0 ? ` · ${point.alternative_routes_remaining} alt route(s)` : ""}</td>
        <td>{point.kind === "node" && !betweennessSkipped ? `#${point.betweenness_rank}` : "—"}</td>
        <td>{formatCost(point)}</td>
      </tr>)}</tbody>
    </table></div></>}
    {report.mitigation_plan.length > 0 ? <section aria-label="Mitigation plan"><span className="eyebrow">GREEDY MITIGATION PLAN</span><ol>{report.mitigation_plan.map((step) => <li key={step.label}>{step.label} — cumulative reduction {formatPercent(step.cumulative_risk_reduction)}, {step.routes_remaining} route(s) left</li>)}</ol></section> : null}
    {report.dangerous_trusts.length > 0 ? <section aria-label="Dangerous trust relationships"><span className="eyebrow">TRUST RELATIONSHIPS CROSSING ZONES</span><ul>{report.dangerous_trusts.map((t) => <li key={`${t.source}${t.target}${t.relationship}`}>{t.source} —{t.relationship}→ {t.target}</li>)}</ul></section> : null}
  </div>;
}
