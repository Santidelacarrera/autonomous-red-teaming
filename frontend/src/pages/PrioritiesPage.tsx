import { useEffect, useState } from "react";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import { AttackGraph } from "../components/AttackGraph";
import { InventoryImport } from "../components/InventoryImport";
import type { IntelFeedStatus, InventoryExposure, InventoryGraph, PrioritiesReport, PriorityItem } from "../api/types";
import { ExposureView } from "../components/ExposurePanel";
import { MetricCard, Panel } from "../components/Panel";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { FEED_HEALTH_LABEL, barWidth, confirmedCount, feedHealth, missingLabel, riskBand, topRisk } from "../utils/priorities";

interface Loaded { readonly loading: boolean; readonly error: unknown; readonly data: PrioritiesReport | null; }

export function PrioritiesPage({ api, canWrite = false }: { readonly api: SimulationApi; readonly canWrite?: boolean }) {
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<Loaded>({ loading: true, error: null, data: null });
  useEffect(() => {
    let active = true;
    void Promise.resolve().then(async () => {
      if (active) setState({ loading: true, error: null, data: null });
      const data = await api.priorities(100);
      if (active) setState({ loading: false, error: null, data });
    }).catch((error: unknown) => { if (active) setState({ loading: false, error, data: null }); });
    return () => { active = false; };
  }, [api, revision]);
  return <>
    <section className="page-hero compact"><div><span className="eyebrow">REMEDIATION PRIORITIES · YOUR INVENTORY</span><h2>What to fix first.</h2><p>Findings ranked by exploitability, business impact and how much of your attack surface passes through the affected asset. Every score is explained, and anything the platform does not know is shown as unknown, never assumed.</p></div></section>
    {canWrite ? <InventoryImport api={api} onImported={() => setRevision((value) => value + 1)} /> : null}
    <button className="secondary-button" disabled={state.loading} onClick={() => setRevision((value) => value + 1)}>Refresh priorities</button>
    {state.loading ? <LoadingState /> : state.error ? <Unavailable error={state.error} /> : state.data ? <><PrioritiesView report={state.data} /><TenantExposure key={revision} api={api} /></> : null}
  </>;
}

function Unavailable({ error }: { readonly error: unknown }) {
  if (error instanceof ApiClientError && error.isPendingResult) return <p className="state pending">Inventory is not configured on this deployment.</p>;
  return <ErrorState error={error} />;
}

export function PrioritiesView({ report }: { readonly report: PrioritiesReport }) {
  const { items } = report;
  const top = topRisk(items);
  return <>
    <IntelBanner report={report} />
    <div className="metrics-grid">
      <MetricCard label="Assets" value={report.assets} detail="in your inventory" />
      <MetricCard label="Findings" value={report.findings} detail={`${confirmedCount(items)} confirmed by validation evidence`} accent="violet" />
      <MetricCard label="Relationships" value={report.relationships} detail="edges used for attack-path analysis" accent="amber" />
      <MetricCard label="Highest risk" value={top === null ? "N/A" : top.toFixed(1)} detail="0-100, higher means act sooner" accent="green" />
    </div>
    <ul className="exposure-notes" aria-label="Analysis basis">
      <li>Attack-path factor: {report.attack_path_basis}.</li>
      {report.attack_path_lower_bound ? <li>Route enumeration hit its bound: attack-path shares are lower bounds.</li> : null}
    </ul>
    {items.length === 0 ? <Panel><EmptyState>{report.assets === 0 ? "Your inventory is empty. An operator can upload a JSON export, review its preview and confirm the import above. You can also try the clearly marked fictional example in a development workspace." : "No findings are recorded for your assets. Importing assets alone does not demonstrate that no vulnerabilities exist."}</EmptyState>{report.assets > 0 ? <p className="state"><a href="#/operations">Open security operations</a> to review attributable observations and incidents for the same inventory.</p> : null}</Panel> : <Panel title="Ranked findings" eyebrow={report.truncated ? "TOP RESULTS ONLY" : "ALL FINDINGS"}>
      <div className="table-wrap"><table><thead><tr><th>#</th><th>Finding</th><th>Asset</th><th>Status</th><th>Risk</th><th>Exploit.</th><th>Impact</th><th>Path</th></tr></thead>
        <tbody>{items.map((item, index) => <PriorityRow key={item.vulnerability_id} item={item} rank={index + 1} />)}</tbody></table></div>
    </Panel>}
  </>;
}

function PriorityRow({ item, rank }: { readonly item: PriorityItem; readonly rank: number }) {
  const [open, setOpen] = useState(false);
  return <>
    <tr className="priority-row">
      <td>{rank}</td>
      <td><button className="text-button" aria-expanded={open} onClick={() => setOpen(!open)}>{item.cve_id ?? item.title}</button>{item.cve_id ? <div className="priority-sub">{item.title}</div> : null}</td>
      <td>{item.asset_name}</td>
      <td><span className={`badge badge-${item.status === "confirmed" ? "completed" : "created"}`}>{item.status}</span></td>
      <td><div className={`priority-bar ${riskBand(item.risk)}`} role="img" aria-label={`risk ${item.risk}`}><i style={{ width: barWidth(item.risk) }} /></div><b>{item.risk.toFixed(1)}</b></td>
      <td>{item.exploitability.toFixed(0)}</td><td>{item.business_impact.toFixed(0)}</td><td>{item.attack_path.toFixed(0)}</td>
    </tr>
    {open ? <tr className="priority-detail"><td colSpan={8}>
      <p>{item.explanation}</p>
      <ul className="priority-factors">{item.factors.map((factor) => <li key={factor.name}><b>{factor.name}</b> {factor.detail} <small>(weight {factor.weight})</small></li>)}</ul>
      {item.missing_factors.length ? <p className="priority-missing">{item.missing_factors.map((name) => <span key={name} className="badge">{missingLabel(name)}</span>)}</p> : null}
      {item.evidence_refs.length ? <p className="priority-sub">Evidence: {item.evidence_refs.join(", ")}</p> : null}
    </td></tr> : null}
  </>;
}

function IntelBanner({ report }: { readonly report: PrioritiesReport }) {
  if (!report.intel.available) return <p className="state pending" role="status">{report.intel.note ?? "No threat-intelligence feed is loaded: EPSS and KEV are excluded from the ranking, not assumed."}</p>;
  const status = report.intel.status;
  return <ul className="exposure-notes" aria-label="Threat intelligence freshness">
    <FeedLine name="CISA KEV" feed={status?.kev} />
    <FeedLine name="FIRST EPSS" feed={status?.epss} />
  </ul>;
}

function FeedLine({ name, feed }: { readonly name: string; readonly feed: IntelFeedStatus | undefined }) {
  const health = feedHealth(feed);
  const detail = feed && feed.loaded ? `${feed.entries ?? 0} entries, published ${feed.published ?? "unknown"}${feed.age_days !== null ? ` (${feed.age_days} d ago)` : ""}` : "no data";
  return <li>{name}: <b>{FEED_HEALTH_LABEL[health]}</b> · {detail}{feed?.error ? ` · ${feed.error}` : ""}</li>;
}

function TenantExposure({ api }: { readonly api: SimulationApi }) {
  const [state, setState] = useState<{ readonly loading: boolean; readonly error: unknown; readonly data: InventoryExposure | null }>({ loading: true, error: null, data: null });
  useEffect(() => {
    let active = true;
    void Promise.resolve().then(async () => {
      const data = await api.inventoryExposure();
      if (active) setState({ loading: false, error: null, data });
    }).catch((error: unknown) => { if (active) setState({ loading: false, error, data: null }); });
    return () => { active = false; };
  }, [api]);
  const chokeLabels = state.data && state.data.available ? state.data.choke_points.filter((c) => c.kind === "node").slice(0, 5).map((c) => c.label) : [];
  return <>
    <Panel title="Choke points in your attack surface" eyebrow="YOUR INVENTORY · ATTACK-ROUTE ANALYSIS">
      {state.loading ? <LoadingState /> : state.error ? <FeatureOrError error={state.error} /> : state.data ? <ExposureResult exposure={state.data} /> : null}
    </Panel>
    <TopologyGraph api={api} chokeLabels={chokeLabels} />
  </>;
}

function TopologyGraph({ api, chokeLabels }: { readonly api: SimulationApi; readonly chokeLabels: string[] }) {
  const [state, setState] = useState<{ readonly loading: boolean; readonly error: unknown; readonly data: InventoryGraph | null }>({ loading: true, error: null, data: null });
  useEffect(() => {
    let active = true;
    void Promise.resolve().then(async () => {
      const data = await api.inventoryGraph();
      if (active) setState({ loading: false, error: null, data });
    }).catch((error: unknown) => { if (active) setState({ loading: false, error, data: null }); });
    return () => { active = false; };
  }, [api]);
  return <Panel title="Attack surface topology" eyebrow="YOUR INVENTORY · INTERACTIVE GRAPH">
    {state.loading ? <LoadingState /> : state.error ? <ErrorState error={state.error} /> : state.data ? <AttackGraph nodes={state.data.nodes} edges={state.data.edges} chokeLabels={chokeLabels} truncated={state.data.truncated} /> : null}
  </Panel>;
}

export function ExposureResult({ exposure }: { readonly exposure: InventoryExposure }) {
  if (!exposure.available) return <p className="state pending" role="status">{exposure.reason}</p>;
  return <ExposureView report={exposure} />;
}

function FeatureOrError({ error }: { readonly error: unknown }) {
  if (error instanceof ApiClientError && error.code === "FEATURE_NOT_IN_PLAN") return <p className="state pending">Your plan does not include attack-route analysis.</p>;
  return <ErrorState error={error} />;
}
