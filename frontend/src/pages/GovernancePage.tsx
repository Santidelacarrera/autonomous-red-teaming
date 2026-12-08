import { useEffect, useState } from "react";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { BillingApi } from "../api/billing";
import { BillingReconciliationPanel } from "./BillingReconciliationPanel";
import type { BillingUsage, ComplianceReport } from "../api/types";
import { MetricCard, Panel } from "../components/Panel";
import { ErrorState, LoadingState } from "../components/States";
import { UnitEconomics } from "../components/UnitEconomics";
import { FRAMEWORKS, STATUS_LABEL, formatLimit, formatPrice, formatUsed, totalsByStatus } from "../utils/governance";
import { formatTimestamp } from "../utils/format";

interface Loaded<T> { readonly loading: boolean; readonly error: unknown; readonly data: T | null; }

function useLoaded<T>(load: () => Promise<T>, deps: readonly unknown[]): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ loading: true, error: null, data: null });
  useEffect(() => {
    let active = true;
    void Promise.resolve().then(async () => {
      if (active) setState({ loading: true, error: null, data: null });
      const data = await load();
      if (active) setState({ loading: false, error: null, data });
    }).catch((error: unknown) => { if (active) setState({ loading: false, error, data: null }); });
    return () => { active = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return state;
}

function NotConfigured({ what, error }: { readonly what: string; readonly error: unknown }) {
  // RESULT_NOT_AVAILABLE here means the deployment did not compose this capability, not that a worker is pending.
  if (error instanceof ApiClientError && error.isPendingResult) return <p className="state pending">{what} is not configured on this deployment.</p>;
  return <ErrorState error={error} />;
}

export function GovernancePage({ api, canCompliance, canBilling, billingApi, canManageBilling = false, onStepUp }: { readonly api: SimulationApi; readonly canCompliance: boolean; readonly canBilling: boolean; readonly billingApi?: BillingApi; readonly canManageBilling?: boolean; readonly onStepUp?: () => void }) {
  return <>
    <section className="page-hero compact"><div><span className="eyebrow">ADMINISTRATIVE READ-ONLY VIEW</span><h2>Governance</h2><p>Plan usage for your organization and, for platform operators, control-evidence availability for the platform. Nothing here is an audit opinion, a certification or an invoice.</p></div></section>
    {canCompliance ? <CompliancePanel api={api} /> : null}
    {canBilling ? <BillingPanel api={api} /> : null}
    {canBilling && billingApi ? <BillingReconciliationPanel api={billingApi} canManage={canManageBilling} onStepUp={onStepUp} /> : null}
    {canBilling ? <UnitEconomics api={api} /> : null}
  </>;
}

export function CompliancePanel({ api }: { readonly api: SimulationApi }) {
  const [framework, setFramework] = useState("");
  const { loading, error, data } = useLoaded(() => api.complianceReport(framework || undefined), [api, framework]);
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<unknown>(null);
  const download = async () => {
    setDownloading(true);
    setDownloadError(null);
    try {
      const url = URL.createObjectURL(await api.complianceReportPdf(framework || undefined));
      const link = document.createElement("a");
      link.href = url;
      link.download = "control-evidence-report.pdf";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 0);
    } catch (reason: unknown) { setDownloadError(reason); } finally { setDownloading(false); }
  };
  return <Panel title="Control evidence" eyebrow="REPOSITORY ARTIFACTS + OPERATOR ATTESTATIONS" className="governance">
    <div className="governance-body">
      <label className="governance-select">Framework
        <select value={framework} onChange={(event) => setFramework(event.target.value)}>{FRAMEWORKS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}</select>
      </label>
      <button className="secondary-button" disabled={downloading || loading || Boolean(error)} onClick={() => void download()}>{downloading ? "Preparing PDF…" : "Download PDF"}</button>
      {downloadError ? <ErrorState error={downloadError} /> : null}
      {loading ? <LoadingState /> : error ? <NotConfigured what="Compliance reporting" error={error} /> : data ? <ComplianceView report={data} /> : null}
    </div>
  </Panel>;
}

export function ComplianceView({ report }: { readonly report: ComplianceReport }) {
  const totals = totalsByStatus(report.summary);
  return <>
    <ul className="exposure-notes" aria-label="Report disclaimers">{report.disclaimers.map((d) => <li key={d}>{d}</li>)}{!report.test_results_supplied ? <li>No test execution results were supplied: {report.test_evidence_without_execution_result} test artifact(s) show the test exists, not that it passed.</li> : null}</ul>
    <div className="metrics-grid">
      <MetricCard label="Evidence available" value={totals.evidence_available} detail="all artifacts and attestations present" accent="green" />
      <MetricCard label="Partial evidence" value={totals.partial_evidence} detail="named gaps remain" accent="amber" />
      <MetricCard label="No evidence" value={totals.no_evidence} detail="not evidenced by this platform" accent="violet" />
      <MetricCard label="Out of platform scope" value={totals.out_of_platform_scope} detail="organizational evidence needed" />
    </div>
    <div className="table-wrap"><table aria-label="Controls">
      <thead><tr><th>Framework</th><th>Control</th><th>Status</th><th>Gaps</th></tr></thead>
      <tbody>{report.controls.map((c) => <tr key={`${c.framework}:${c.control_id}`}>
        <td>{c.framework}</td>
        <td><strong>{c.control_id}</strong> {c.title}{c.note ? <details><summary>Note</summary><p>{c.note}</p></details> : null}</td>
        <td><span className={`badge control-${c.status}`}>{STATUS_LABEL[c.status]}</span></td>
        <td>{c.gaps.length === 0 ? "—" : <details><summary>{c.gaps.length} gap(s)</summary><ul>{c.gaps.map((g) => <li key={g}>{g}</li>)}</ul></details>}</td>
      </tr>)}</tbody>
    </table></div>
    <p className="state">Generated {formatTimestamp(report.generated_at)} · data source {report.data_source}</p>
  </>;
}

export function BillingPanel({ api }: { readonly api: SimulationApi }) {
  const { loading, error, data } = useLoaded(() => api.billingUsage(), [api]);
  return <Panel title="Plan and usage" eyebrow="CURRENT BILLING PERIOD · NON-BINDING" className="governance">
    <div className="governance-body">{loading ? <LoadingState /> : error ? <NotConfigured what="Billing" error={error} /> : data ? <BillingView usage={data} /> : null}</div>
  </Panel>;
}

export function BillingView({ usage }: { readonly usage: BillingUsage }) {
  if (!usage.subscription) return <p className="state pending">{usage.note ?? "No subscription."}</p>;
  const rows = Object.entries(usage.usage ?? {});
  return <>
    <div className="metrics-grid">
      <MetricCard label="Plan" value={usage.subscription.plan_id} detail={usage.subscription.status} accent="violet" />
      <MetricCard label="Period" value={usage.period ? formatTimestamp(usage.period.end) : "n/a"} detail="current period ends" />
      <MetricCard label="Invoice preview" value={formatPrice(usage.invoice_preview?.amount ?? null, usage.invoice_preview?.currency ?? "USD", usage.invoice_preview?.interval)} detail="preview only, nothing is billed" accent="amber" />
    </div>
    {usage.invoice_preview ? <ul className="exposure-notes" aria-label="Invoice basis">{usage.invoice_preview.basis.map((line) => <li key={line}>{line}</li>)}<li>{usage.invoice_preview.note}</li></ul> : null}
    {usage.ledger_durable === false ? <ul className="exposure-notes" aria-label="Billing notes"><li>Usage is held in memory and is lost on restart; do not use these figures for invoicing.</li></ul> : null}
    <div className="table-wrap"><table aria-label="Usage">
      <thead><tr><th>Metric</th><th>Used</th><th>Limit</th><th>Remaining</th></tr></thead>
      <tbody>{rows.map(([metric, row]) => <tr key={metric}><td>{metric}</td><td>{formatUsed(row.used)}</td><td>{formatLimit(row.limit)}</td><td>{row.remaining === null ? "unlimited" : row.remaining}</td></tr>)}</tbody>
    </table></div>
  </>;
}
