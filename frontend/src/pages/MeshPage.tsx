import { useCallback, useEffect, useRef, useState } from "react";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { AttackCatalogStatus, MeshAudit, MeshIncident, MeshStatus } from "../api/types";
import { MetricCard, Panel } from "../components/Panel";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { STATE_TONE, canClose, canDecide, outcome, riskLabel, scopeNotice } from "../utils/mesh";

interface Loaded { readonly loading: boolean; readonly error: unknown; readonly incidents: MeshIncident[]; readonly total: number; readonly audit: MeshAudit | null; readonly status: MeshStatus | null; readonly partial: boolean; }

export function MeshPage({ api, canOperate, onStepUp }: { readonly api: SimulationApi; readonly canOperate: boolean; readonly onStepUp?: () => void }) {
  const [state, setState] = useState<Loaded>({ loading: true, error: null, incidents: [], total: 0, audit: null, status: null, partial: false });
  const [notice, setNotice] = useState<string | null>(null);
  // Set only by a real 403 MFA_REQUIRED from the server; the session claims alone cannot tell whether the server enforces MFA.
  const [mfaRequired, setMfaRequired] = useState(false);
  const [asset, setAsset] = useState("");
  const [downloading, setDownloading] = useState(false);
  // undefined = still loading, null = unavailable; a catalog failure must never break the page.
  const [catalog, setCatalog] = useState<AttackCatalogStatus | null | undefined>(undefined);
  useEffect(() => { let active = true; void Promise.resolve().then(() => api.attackCatalog()).then((value) => { if (active) setCatalog(value); }).catch(() => { if (active) setCatalog(null); }); return () => { active = false; }; }, [api]);
  // Only the latest reload may update the page: an action's reload can overlap the initial one and resolve out of order.
  const requestSeq = useRef(0);
  const reload = useCallback(async () => {
    const mine = ++requestSeq.current;
    // allSettled: a 429/503 on the audit or status call must not wipe the incident list.
    const [incidents, audit, status] = await Promise.allSettled([api.meshIncidents(), api.meshAudit(50), api.meshStatus()]);
    if (mine !== requestSeq.current) return;
    if (incidents.status === "rejected") { setState({ loading: false, error: incidents.reason, incidents: [], total: 0, audit: null, status: null, partial: false }); return; }
    setState({
      loading: false, error: null, incidents: incidents.value.incidents, total: incidents.value.total,
      audit: audit.status === "fulfilled" ? audit.value : null, status: status.status === "fulfilled" ? status.value : null,
      partial: audit.status === "rejected" || status.status === "rejected",
    });
  }, [api]);
  useEffect(() => { void Promise.resolve().then(reload); }, [reload]);
  const act = async (run: () => Promise<unknown>, done: string) => {
    setNotice(null);
    setMfaRequired(false);
    try { await run(); setNotice(done); } catch (error: unknown) { setMfaRequired(error instanceof ApiClientError && error.code === "MFA_REQUIRED"); setNotice(error instanceof ApiClientError ? `${error.code}: ${error.message}` : "The operation failed; nothing was applied."); }
    await reload();
  };
  const download = async () => {
    setDownloading(true);
    try {
      const url = URL.createObjectURL(await api.meshReportPdf());
      const link = document.createElement("a");
      link.href = url; link.download = "mesh-cycle-report.pdf"; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 0);
    } catch (error: unknown) { setNotice(error instanceof ApiClientError ? `${error.code}: ${error.message}` : "The report could not be generated."); }
    finally { setDownloading(false); }
  };
  return <>
    <section className="page-hero compact"><div><span className="eyebrow">AUTONOMOUS MESH DEFENSE · CONTROLLED AUTONOMY</span><h2>Detect. Understand. Remediate. Verify.</h2><p>Only validated, reversible, low-risk changes on allow-listed assets run on their own. Everything else waits for a person, and every step is recorded in a tamper-evident audit trail. Findings, patches and results below come from your organization's authorised assets.</p></div></section>
    {state.loading ? <LoadingState /> : state.error ? <Unavailable error={state.error} /> : <>
      {state.partial ? <p className="state pending" role="status">The audit chain or scope status could not be loaded right now; incidents are shown without it. Reload to retry.</p> : null}
      {state.status ? <ScopeBanner status={state.status} /> : null}
      {catalog === undefined ? null : <p className="state" role="status">{catalogLine(catalog)}</p>}
      <MeshView incidents={state.incidents} total={state.total} audit={state.audit} canOperate={canOperate} stepUpRequired={mfaRequired} onStepUp={onStepUp}
        onApprove={(i) => i.artifact ? act(() => api.meshApprove(i.incident_id, i.artifact!.sha256), "Approved: the change was bound to the exact patch you reviewed.") : Promise.resolve()}
        onReject={(i) => act(() => api.meshReject(i.incident_id), "Rejected: nothing was applied.")}
        onMonitor={(i) => act(() => api.meshMonitor(i.incident_id), "Observation tick recorded.")}
        onClose={(i) => act(() => api.meshClose(i.incident_id), "Incident closed.")} />
      <p><button className="secondary-button" disabled={downloading} onClick={() => void download()}>{downloading ? "Preparing PDF…" : "Download cycle report (PDF)"}</button></p>
      {canOperate ? <Panel title="Scan an authorised asset" eyebrow="DETECTION">
        <form className="table-tools" onSubmit={(event) => { event.preventDefault(); if (asset.trim()) void act(() => api.meshScan(asset.trim()), "Scan complete."); }}>
          <label>Asset id<input value={asset} onChange={(event) => setAsset(event.target.value)} maxLength={128} placeholder="an asset in your policy allowlist" /></label>
          <button className="primary-button" type="submit" disabled={!asset.trim()}>Scan</button>
        </form>
      </Panel> : null}
      {notice ? <p className="state pending" role="status">{notice}</p> : null}
    </>}
  </>;
}

function ScopeBanner({ status }: { readonly status: MeshStatus }) {
  const notice = scopeNotice(status);
  return <p className={notice.tone === "error" ? "state error" : notice.tone === "warn" ? "state pending" : "state"} role="status">{notice.text}</p>;
}

function catalogLine(catalog: AttackCatalogStatus | null): string {
  if (!catalog?.available) return "ATT&CK catalog: not loaded.";
  return `ATT&CK catalog: ${catalog.version ?? "unknown version"}${catalog.age_days === null ? "" : `, ${catalog.age_days} days old`}.`;
}

function Unavailable({ error }: { readonly error: unknown }) {
  if (error instanceof ApiClientError && (error.isPendingResult || error.code === "MESH_NOT_CONFIGURED")) return <p className="state pending">Mesh defense is not configured on this deployment.</p>;
  return <ErrorState error={error} />;
}

interface ViewProps {
  readonly incidents: MeshIncident[]; readonly total?: number; readonly audit: MeshAudit | null; readonly canOperate: boolean; readonly stepUpRequired?: boolean; readonly onStepUp?: () => void;
  readonly onApprove: (incident: MeshIncident) => Promise<unknown>; readonly onReject: (incident: MeshIncident) => Promise<unknown>;
  readonly onMonitor?: (incident: MeshIncident) => Promise<unknown>;
  readonly onClose?: (incident: MeshIncident) => Promise<unknown>;
}

export function MeshView({ incidents, total, audit, canOperate, stepUpRequired = false, onStepUp, onApprove, onReject, onMonitor, onClose }: ViewProps) {
  const count = (state: string) => incidents.filter((i) => i.state === state).length;
  return <>
    <div className="metrics-grid">
      <MetricCard label="Incidents" value={total ?? incidents.length} detail={total !== undefined && total > incidents.length ? `showing the ${incidents.length} most recent` : "persisted for your organization"} />
      <MetricCard label="Awaiting approval" value={count("AWAITING_APPROVAL")} detail="no change applied yet" accent="amber" />
      <MetricCard label="Verified" value={count("VERIFIED")} detail="fix observed on the live state" accent="green" />
      <MetricCard label="Blocked" value={count("BLOCKED") + count("VALIDATION_FAILED")} detail="stopped by policy or validation" accent="violet" />
    </div>
    {audit ? <p className={audit.intact ? "state" : "state error"} role="status">{audit.intact ? `Audit chain verified (${audit.total} events).` : "Audit chain FAILED verification: the trail was altered or is incomplete. No new change will run until this is investigated."}</p> : null}
    {incidents.length === 0 ? <Panel><EmptyState>No incidents yet. Scan an asset that your policy authorises.</EmptyState></Panel> : <Panel title="Incidents" eyebrow="DETECTION → VERIFICATION">
      <div className="table-wrap"><table><thead><tr><th>Rule</th><th>Asset</th><th>State</th><th>Change risk</th><th>Outcome</th></tr></thead>
        <tbody>{incidents.map((incident) => <IncidentRow key={incident.incident_id} incident={incident} canOperate={canOperate} stepUpRequired={stepUpRequired} onStepUp={onStepUp} onApprove={onApprove} onReject={onReject} onMonitor={onMonitor} onClose={onClose} />)}</tbody></table></div>
    </Panel>}
  </>;
}

function IncidentRow({ incident, canOperate, stepUpRequired, onStepUp, onApprove, onReject, onMonitor, onClose }: { readonly incident: MeshIncident; readonly canOperate: boolean; readonly stepUpRequired: boolean; readonly onStepUp?: () => void; readonly onApprove: ViewProps["onApprove"]; readonly onReject: ViewProps["onReject"]; readonly onMonitor: ViewProps["onMonitor"]; readonly onClose: ViewProps["onClose"] }) {
  const [open, setOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const art = incident.artifact;
  // Disable both buttons while a decision is in flight so it cannot be submitted twice.
  const decide = async (run: ViewProps["onApprove"]): Promise<void> => {
    setSubmitting(true);
    try { await run(incident); } finally { setSubmitting(false); }
  };
  return <>
    <tr>
      <td><button className="text-button" aria-expanded={open} onClick={() => setOpen(!open)}>{incident.finding.rule_id}</button></td>
      <td>{incident.finding.asset_id}</td>
      <td><span className={`badge badge-${STATE_TONE(incident.state)}`}>{incident.state}</span></td>
      <td>{riskLabel(art?.risk ?? null)}</td>
      <td>{outcome(incident)}</td>
    </tr>
    {open ? <tr className="priority-detail"><td colSpan={5}>
      {incident.analysis ? <><p><b>Facts</b> {incident.analysis.facts.join(" ")}</p><p><b>Inference (not confirmed)</b> {incident.analysis.inferences.join(" ")}</p></> : null}
      {art ? <p><b>Proposed change</b> {art.changes.map((c) => `${c.key}: ${String(c.expected_old)} → ${String(c.new_value)}`).join("; ")} <small>({art.reversible ? "reversible" : "not reversible"}, patch {art.sha256.slice(0, 12)})</small></p> : null}
      {incident.validation ? <p><b>Validation</b> {incident.validation.status} in {incident.validation.environment}: {Object.entries(incident.validation.checks).map(([k, v]) => `${k}=${v ? "ok" : "fail"}`).join(", ")}</p> : null}
      {incident.verifications.length ? <p><b>Verification</b> {incident.verifications.map((v) => `${v.status} (residual risk ${riskLabel(v.residual_risk)})`).join(" → ")}</p> : null}
      <ul className="priority-factors">{incident.history.map(([state, reason], index) => <li key={index}><b>{state}</b> {reason}</li>)}</ul>
      {canOperate && incident.state === "VERIFIED" && onMonitor ? <p><button className="secondary-button" onClick={() => void onMonitor(incident)}>Run observation check</button></p> : null}
      {canClose(incident, canOperate) && onClose ? <p><button className="secondary-button" onClick={() => void onClose(incident)}>Close incident</button> <small>Closing reopens detection for this finding.</small></p> : null}
      {canDecide(incident, canOperate) ? <p>
        <button className="primary-button" disabled={submitting} onClick={() => void decide(onApprove)}>Approve this exact patch</button>{" "}
        <button className="danger-button" disabled={submitting} onClick={() => void decide(onReject)}>Reject</button>
        {stepUpRequired ? <><br /><small>Approval requires step-up sign-in (MFA); your current session did not use it.</small>{onStepUp ? <> <button className="secondary-button" onClick={onStepUp}>Sign in again with MFA</button></> : null}</> : null}
      </p> : null}
    </td></tr> : null}
  </>;
}
