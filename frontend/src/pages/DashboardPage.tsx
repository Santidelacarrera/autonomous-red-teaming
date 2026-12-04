import { useEffect, useState } from "react";
import type { SimulationApi } from "../api/simulations";
import type { Page, SimulationRun, SimulationSummary } from "../api/types";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { MetricCard, Panel } from "../components/Panel";
import { SimulationTable } from "../components/SimulationTable";

export function DashboardPage({ page, loading, error, onSelect, onViewAll, onCreate, canCreate, api }: { readonly page: Page<SimulationRun> | null; readonly loading: boolean; readonly error: unknown; readonly onSelect: (runId: string) => void; readonly onViewAll: () => void; readonly onCreate: () => void; readonly canCreate: boolean; readonly api?: SimulationApi }) {
  const [overview, setOverview] = useState<{ api: SimulationApi; data: SimulationSummary | null; error: unknown } | null>(null);
  useEffect(() => {
    if (!api) return;
    let active = true;
    void api.summary().then((data) => {
      if (active) setOverview({ api, data, error: null });
    }).catch((reason: unknown) => { if (active) setOverview({ api, data: null, error: reason }); });
    return () => { active = false; };
  }, [api, page]);
  const summary = overview?.api === api ? overview?.data : null;
  const summaryError = overview?.api === api ? overview?.error : null;
  const runs = page?.items ?? [];
  const active = runs.filter((run) => ["created", "running", "waiting_approval", "resuming"].includes(run.status)).length;
  const completed = runs.filter((run) => ["succeeded", "completed"].includes(run.status)).length;
  const assessed = runs.filter((run) => run.risk_before !== null).length;
  return <>
    <section className="page-hero"><div><span className="eyebrow">SHADOW ENVIRONMENT · OBSERVABILITY</span><h2>Defensive simulation visibility.</h2><p>Operate within the API-controlled simulation boundary. No infrastructure changes are available from this console.</p></div>{canCreate ? <button className="primary-button" onClick={onCreate}>New simulation <span aria-hidden="true">+</span></button> : null}</section>
    {loading ? <LoadingState /> : error ? <ErrorState error={error} /> : <>
      {summaryError ? <ErrorState error={summaryError} /> : null}
      {summary ? <>
        <div className="metrics-grid"><MetricCard label="Organization runs" value={summary.total} detail="All retained simulations" /><MetricCard label="Active" value={summary.active} detail={`${summary.waiting_approval} waiting for human approval`} accent="violet" /><MetricCard label="Risk assessed" value={summary.risk_assessed} detail="All retained simulations" accent="amber" /><MetricCard label="Completed" value={summary.completed} detail={`${summary.failed} failed`} accent="green" /></div>
        <Panel title="Verified simulation outcomes" eyebrow="YOUR ORGANIZATION · ALL RETAINED RUNS">
          {summary.verified_comparisons > 0 ? <div className="metrics-grid"><MetricCard label="Paired verifications" value={summary.verified_comparisons} detail="Successfully verified terminal runs" /><MetricCard label="Average risk before" value={summary.average_risk_before?.toFixed(1) ?? "N/A"} detail="Model score, 0–100" /><MetricCard label="Average risk after" value={summary.average_risk_after?.toFixed(1) ?? "N/A"} detail="Same paired simulations" /><MetricCard label="Average reduction" value={summary.average_risk_reduction?.toFixed(1) ?? "N/A"} detail="Risk score points per comparison" accent="green" /></div> : <EmptyState>No paired, successfully verified simulations yet. Risk reduction is unknown.</EmptyState>}
          <p className="state">Simulation scores describe the shadow model. They do not measure production fixes or financial savings.</p>
        </Panel>
      </> : <div className="metrics-grid"><MetricCard label="Loaded runs" value={runs.length} detail={`Current API page · offset ${page?.offset ?? 0}`} /><MetricCard label="Active" value={active} detail="Current API page · created, running or awaiting approval" accent="violet" /><MetricCard label="Risk assessed" value={assessed} detail="Current API page · runs with API-provided risk" accent="amber" /><MetricCard label="Completed" value={completed} detail="Current API page" accent="green" /></div>}
      <Panel title="Recent simulations" eyebrow="LIVE API DATA" className="recent-panel">{runs.length ? <SimulationTable items={runs.slice(0, 6)} onSelect={onSelect} /> : <EmptyState>No simulations have been created through this API yet.</EmptyState>}<div className="panel-footer"><button className="text-button" onClick={onViewAll}>View all simulations →</button></div></Panel>
    </>}
  </>;
}
