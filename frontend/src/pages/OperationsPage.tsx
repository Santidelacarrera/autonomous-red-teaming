import { useEffect, useState } from "react";
import { ApiClientError } from "../api/client";
import type { IncidentEvidence, IncidentStatus, OperationsApi, OperationsPageData, OperationsSummary, SecurityIncident } from "../api/operations";
import { MetricCard, Panel } from "../components/Panel";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { formatTimestamp } from "../utils/format";
import { IncidentExport } from "../components/IncidentExport";

function OperationsError({ error }: { error: unknown }) {
  if (error instanceof ApiClientError && error.code === "OPERATIONS_NOT_CONFIGURED") return <p className="state pending" role="status">Security operations is not configured on this deployment.</p>;
  return <ErrorState error={error} />;
}
export function OperationsOverview({ api }: { readonly api: OperationsApi }) {
  const [state, setState] = useState<{ owner: OperationsApi; data: OperationsSummary | null; error: unknown } | null>(null);
  useEffect(() => {
    let active = true;
    void api.summary().then((data) => { if (active) setState({ owner: api, data, error: null }); }).catch((error: unknown) => { if (active) setState({ owner: api, data: null, error }); });
    return () => { active = false; };
  }, [api]);
  return <Panel title="Security operations" eyebrow="YOUR INVENTORY · SOURCE OBSERVATIONS">{state?.owner !== api ? <LoadingState /> : state.error ? <OperationsError error={state.error} /> : state.data ? <Summary data={state.data} /> : null}</Panel>;
}
function Summary({ data }: { readonly data: OperationsSummary }) {
  return <><div className="metrics-grid"><MetricCard label="Observed events" value={data.events} detail="Retained source observations" /><MetricCard label="Rule detections" value={data.detections} detail="Rule matches, not confirmed compromise" accent="amber" /><MetricCard label="Active incidents" value={data.active_incidents} detail="Open or investigating" accent="violet" /><MetricCard label="Inventoried assets" value={data.inventory?.assets ?? "Unknown"} detail="Same organization inventory" accent="green" /></div><p className="state">{data.evidence_basis}{!data.durable ? " Development evidence is held in memory and is lost on restart." : ""}</p></>;
}
export function OperationsPage({ api, canIngest, canManage, canRun, onStepUp }: { readonly api: OperationsApi; readonly canIngest: boolean; readonly canManage: boolean; readonly canRun: boolean; readonly onStepUp?: () => void }) {
  const [loaded, setLoaded] = useState<{ owner: OperationsApi; summary: OperationsSummary; page: OperationsPageData<SecurityIncident> } | null>(null);
  const [loading, setLoading] = useState(true); const [error, setError] = useState<unknown>(null);
  const [status, setStatus] = useState<IncidentStatus | "">(""); const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0); const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    let active = true;
    void Promise.resolve().then(async () => {
      if (active) { setLoading(true); setError(null); }
      const summary = await api.summary(); // sequential snapshots respect tenant admission
      const page = await api.incidents(status || undefined, offset);
      if (active) setLoaded({ owner: api, summary, page });
    }).catch((reason: unknown) => { if (active) setError(reason); }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [api, status, offset, revision]);
  const current = loaded?.owner === api ? loaded : null;
  return <><section className="page-hero compact"><div><span className="eyebrow">DETECT · UNDERSTAND · VALIDATE · VERIFY</span><h2>Security operations.</h2><p>Observed events, attributable rule evidence and governed investigations. Resolution records collector-attested verification, not an independently tested production fix.</p></div></section>
    {canIngest ? <TelemetryIntake api={api} onIngested={() => setRevision((value) => value + 1)} /> : null}
    <div className="operations-toolbar"><label>Incident status <select aria-label="Incident status filter" value={status} disabled={loading} onChange={(event) => { setStatus(event.target.value as IncidentStatus | ""); setOffset(0); setSelected(null); }}><option value="">All</option>{["open", "investigating", "resolved", "closed"].map((item) => <option key={item} value={item}>{item}</option>)}</select></label><button className="secondary-button" disabled={loading} onClick={() => { setSelected(null); setRevision((value) => value + 1); }}>Refresh operations</button></div>
    {loading ? <LoadingState /> : error ? <OperationsError error={error} /> : current ? <><Summary data={current.summary} /><Panel title="Security incidents" eyebrow={`${current.page.total} MATCHING INCIDENTS`}>
      {current.page.items.length ? <div className="table-wrap"><table aria-label="Security incidents"><thead><tr><th>Incident</th><th>Asset</th><th>Severity</th><th>Status</th><th>Assignee</th></tr></thead><tbody>{current.page.items.map((item) => <tr key={item.incident_id}><td><button className="text-button" onClick={() => setSelected(item.incident_id)}>{item.title}</button></td><td><code>{item.asset_id}</code></td><td>{item.severity}</td><td>{item.status}</td><td>{item.assignee ?? "Unassigned"}</td></tr>)}</tbody></table></div> : <EmptyState>No incidents match this view. Absence of telemetry is not evidence of security.</EmptyState>}
      <div className="panel-footer"><button className="secondary-button" disabled={offset === 0} onClick={() => { setOffset(Math.max(0, offset - 25)); setSelected(null); }}>Previous incidents</button><span>{offset}–{offset + current.page.items.length} of {current.page.total}</span><button className="secondary-button" disabled={offset + current.page.items.length >= current.page.total} onClick={() => { setOffset(offset + 25); setSelected(null); }}>Next incidents</button></div></Panel>
      </> : null}
      {selected && current && !error ? <IncidentInspector key={selected} api={api} id={selected} canManage={canManage} canRun={canRun} onStepUp={onStepUp} onChanged={() => setRevision((value) => value + 1)} /> : null}</>;
}
function TelemetryIntake({ api, onIngested }: { readonly api: OperationsApi; readonly onIngested: () => void }) {
  const [text, setText] = useState(""); const [busy, setBusy] = useState(false); const [error, setError] = useState<unknown>(null); const [message, setMessage] = useState("");
  const ingest = async () => {
    setError(null); setMessage(""); let batch: Record<string, unknown>;
    try { const parsed: unknown = JSON.parse(text); if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed) || new TextEncoder().encode(text).length > 65_536) throw new Error(); batch = parsed as Record<string, unknown>; }
    catch { setMessage("Enter a JSON event-batch object up to 64 KiB."); return; }
    setBusy(true);
    try { const result = await api.ingest(batch); setMessage(`Accepted ${result.accepted}; replayed ${result.duplicates}; created ${result.detections_created} detections and ${result.incidents_created} incidents.`); onIngested(); }
    catch (reason: unknown) { setError(reason); } finally { setBusy(false); }
  };
  return <Panel title="Authorized telemetry intake" eyebrow="STRUCTURED OBSERVATIONS · ADMINISTRATOR ACCESS"><div className="inventory-import"><p>Submit observations for inventoried assets. Stable event IDs preserve retries. The server binds your authenticated collector identity. Raw logs and credential fields are rejected.</p><label htmlFor="telemetry-batch">Telemetry event batch</label><textarea id="telemetry-batch" value={text} maxLength={65_536} rows={5} disabled={busy} onChange={(event) => { setText(event.target.value); setMessage(""); }} /><button className="secondary-button" disabled={busy || !text.trim()} onClick={() => void ingest()}>{busy ? "Ingesting…" : "Ingest observations"}</button>{message ? <p role="status">{message}</p> : null}{error ? <OperationsError error={error} /> : null}</div></Panel>;
}
function IncidentInspector({ api, id, canManage, canRun, onChanged, onStepUp }: { readonly api: OperationsApi; readonly id: string; readonly canManage: boolean; readonly canRun: boolean; readonly onChanged: () => void; readonly onStepUp?: () => void }) {
  const [incident, setIncident] = useState<SecurityIncident | null>(null); const [evidence, setEvidence] = useState<IncidentEvidence | null>(null);
  const [error, setError] = useState<unknown>(null); const [busy, setBusy] = useState(true);
  const [reason, setReason] = useState(""); const [assignee, setAssignee] = useState(""); const [nextStatus, setNextStatus] = useState<IncidentStatus>("investigating");
  const [verification, setVerification] = useState(""); const [includePaths, setIncludePaths] = useState(false);
  useEffect(() => { let active = true;
    void api.incident(id).then(async (data) => { const proof = await api.evidence(id); if (active) { setIncident(data); setEvidence(proof); setAssignee(data.assignee ?? ""); setNextStatus(data.status === "resolved" ? "closed" : "investigating"); } }).catch((failure: unknown) => { if (active) setError(failure); }).finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, [api, id]);
  const mutate = async (work: (current: SecurityIncident) => Promise<SecurityIncident>) => {
    if (!incident || busy) return; setBusy(true); setError(null);
    try { const updated = await work(incident); setIncident(updated); setNextStatus(updated.status === "resolved" ? "closed" : "investigating"); setReason(""); onChanged(); }
    catch (failure: unknown) { setError(failure); if (failure instanceof ApiClientError && failure.status === 409) { try { setIncident(await api.incident(id)); } catch { /* retain the original safe conflict */ } } }
    finally { setBusy(false); }
  };
  return <Panel title="Incident investigation" eyebrow="EVIDENCE · TIMELINE · CONTROLLED RESPONSE"><div className="inventory-import">{busy ? <LoadingState /> : null}{error ? <OperationsError error={error} /> : null}{error instanceof ApiClientError && error.code === "MFA_REQUIRED" && onStepUp ? <button className="secondary-button" onClick={onStepUp}>Sign in again with MFA</button> : null}{incident ? <>
    <h3>{incident.title}</h3><p>Status: {incident.status} · version {incident.version} · {incident.severity}. Last observation {formatTimestamp(incident.last_observed_at)}.</p><p>Asset <code>{incident.asset_id}</code> · source {incident.source} · collector <code>{incident.collector_id}</code>.</p>
    <IncidentExport api={api} incidentId={incident.incident_id} />
    <details><summary>Source evidence ({evidence?.events.length ?? 0} linked observations)</summary>{evidence?.detections.map((item) => <p key={item.detection_id}><strong>{item.rule_id}</strong>: {item.evidence_basis}</p>)}{evidence?.events.map((item) => <p key={item.event.event_id}><code>{item.event.event_id}</code> {item.event.category}/{item.event.outcome} at {formatTimestamp(item.event.occurred_at)} · digest <code>{item.content_sha256}</code></p>)}</details>
    {evidence?.verification_candidates.length ? <div><strong>Eligible collector-attested verification observations</strong>{evidence.verification_candidates.map((item) => <p key={item.event.event_id}><code>{item.event.event_id}</code> {formatTimestamp(item.event.occurred_at)}</p>)}</div> : null}
    <ol aria-label="Incident timeline">{incident.timeline.map((item, index) => <li key={`${item.at}:${index}`}>{formatTimestamp(item.at)} · {item.action} · {item.actor}: {item.reason}</li>)}</ol>
    {canManage && incident.status !== "closed" ? <fieldset disabled={busy} className="economics-fields"><legend>Governed incident update</legend><label>Assignee<input aria-label="Incident assignee" maxLength={128} value={assignee} onChange={(event) => setAssignee(event.target.value)} /></label><label>Next status<select aria-label="Next incident status" value={nextStatus} onChange={(event) => setNextStatus(event.target.value as IncidentStatus)}>{(incident.status === "resolved" ? ["closed"] : ["investigating", "resolved"]).map((value) => <option key={value} value={value}>{value}</option>)}</select></label><label>Reason<textarea aria-label="Incident update reason" maxLength={512} value={reason} onChange={(event) => setReason(event.target.value)} /></label>{nextStatus === "resolved" ? <label>Verification event UUID<input aria-label="Verification event UUID" value={verification} onChange={(event) => setVerification(event.target.value)} /></label> : null}<button className="secondary-button" disabled={reason.trim().length < 10 || nextStatus === "resolved" && !/^[0-9a-f-]{36}$/i.test(verification)} onClick={() => void mutate((current) => api.update(id, { expected_version: current.version, status: nextStatus, assignee: assignee.trim() || null, reason: reason.trim(), ...(nextStatus === "resolved" ? { verification_event_id: verification } : {}) }))}>Save incident update</button></fieldset> : null}
    {canRun && ["open", "investigating"].includes(incident.status) ? <div className="operations-toolbar"><label><input type="checkbox" checked={includePaths} disabled={busy} onChange={(event) => setIncludePaths(event.target.checked)} /> Include modelled attack paths (plan entitlement and usage apply)</label><button className="secondary-button" disabled={busy} onClick={() => void mutate((current) => api.playbook(id, current.version, "incident-triage", includePaths))}>Run evidence triage</button><button className="secondary-button" disabled={busy} onClick={() => void mutate((current) => api.playbook(id, current.version, "verification-review", false))}>Review verification evidence</button></div> : null}
    {incident.playbook_runs.map((run) => <details key={run.run_id}><summary>{run.playbook_id} · {run.status} · {formatTimestamp(run.generated_at)}</summary><p>Inventory fingerprint <code>{run.inventory_digest}</code>. Recommendations only; no infrastructure changes.</p><ul>{run.steps.map((step) => <li key={`${step.agent_id}:${step.tool}`}>{step.agent_id} / {step.tool}: {step.status} — {step.detail}</li>)}</ul><ul>{run.recommendations.map((item) => <li key={item}>{item}</li>)}</ul></details>)}
    </> : null}</div></Panel>;
}
