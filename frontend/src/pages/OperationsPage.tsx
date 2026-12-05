import { useEffect, useRef, useState } from "react";
import { ApiClientError } from "../api/client";
import type { IncidentEvidence, IncidentStatus, OperationsApi, OperationsPageData, OperationsSummary, SecurityIncident } from "../api/operations";
import { MetricCard, Panel } from "../components/Panel";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { formatTimestamp } from "../utils/format";
import { IncidentExport } from "../components/IncidentExport";
import { TelemetryIntake } from "../components/TelemetryIntake";
import { UUID_PATTERN } from "../utils/telemetry";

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
  const storage = data.storage;
  const nearCapacity = storage && (storage.retained_byte_limit > 0 && storage.retained_bytes / storage.retained_byte_limit >= 0.8 || storage.replay_id_limit > 0 && storage.replay_ids / storage.replay_id_limit >= 0.8);
  return <><div className="metrics-grid"><MetricCard label="Observed events" value={data.events} detail="Retained source observations" /><MetricCard label="Rule detections" value={data.detections} detail="Rule matches, not confirmed compromise" accent="amber" /><MetricCard label="Active incidents" value={data.active_incidents} detail="Open or investigating" accent="violet" /><MetricCard label="Inventoried assets" value={data.inventory?.assets ?? "Unknown"} detail="Same organization inventory" accent="green" /></div><p className="state">{data.evidence_basis}{!data.durable ? " Development evidence is held in memory and is lost on restart." : ""}</p>
    {storage ? <section className="inventory-import" aria-label="Security evidence storage"><p><strong>Retained security evidence:</strong> {(storage.retained_bytes / 1_048_576).toFixed(2)} / {(storage.retained_byte_limit / 1_048_576).toFixed(2)} MiB. <strong>Archived replay IDs:</strong> {storage.replay_ids.toLocaleString("en-US")} / {storage.replay_id_limit.toLocaleString("en-US")}.</p>{nearCapacity ? <p className="state pending" role="status">Security evidence storage is at or above 80% of a limit. Ask an authorized operator to review retention before intake reaches capacity.</p> : null}<p>Archival is a separate operator maintenance task for eligible closed investigations. Archived replay IDs remain protected.</p></section> : <p className="state">Security evidence storage usage is unavailable from this deployment.</p>}
  </>;
}
function GettingStarted({ data, canIngest }: { readonly data: OperationsSummary; readonly canIngest: boolean }) {
  if (data.events > 0 && (data.inventory?.assets ?? 0) > 0) return null;
  return <Panel title="Start with your first investigation" eyebrow="GUIDED FIRST USE">
    <ol className="onboarding-steps" aria-label="First investigation steps">
      <li><strong>Import the assets you own.</strong> <a href="#/priorities">Open inventory and priorities</a> to review existing assets{canIngest ? " or preview an import before saving it" : "; ask an operator to import if it is empty"}. {data.inventory ? `${data.inventory.assets} assets are currently recorded.` : "Inventory availability is unknown."}</li>
      <li><strong>Submit an attributable observation.</strong> {canIngest ? "Use Guided observation below, choose an inventoried asset, add a source/evidence reference and review the preview before confirming." : "Ask an administrator or an authorized collector to submit structured source observations."}</li>
      <li><strong>Investigate before resolving.</strong> Open the rule evidence and run triage if your role permits it. A correction happens through your authorized change process; collect later verification from the original authenticated collector.</li>
    </ol>
    <p className="state">No observations is a data gap. It does not demonstrate that your assets are secure.</p>
  </Panel>;
}
export function OperationsPage({ api, canIngest, canManage, canRun, onStepUp, selectedIncidentId, onSelectIncident }: { readonly api: OperationsApi; readonly canIngest: boolean; readonly canManage: boolean; readonly canRun: boolean; readonly onStepUp?: () => void; readonly selectedIncidentId?: string | null; readonly onSelectIncident?: (id: string | null) => void }) {
  const [loaded, setLoaded] = useState<{ owner: OperationsApi; summary: OperationsSummary; page: OperationsPageData<SecurityIncident> } | null>(null);
  const [loading, setLoading] = useState(true); const [error, setError] = useState<unknown>(null);
  const [status, setStatus] = useState<IncidentStatus | "">(""); const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0); const [localSelection, setLocalSelection] = useState<string | null>(null);
  const selected = selectedIncidentId === undefined ? localSelection : selectedIncidentId;
  const setSelected = (id: string | null) => { setLocalSelection(id); onSelectIncident?.(id); };
  useEffect(() => {
    let active = true;
    let correctingPage = false;
    void Promise.resolve().then(async () => {
      if (active) { setLoading(true); setError(null); }
      const summary = await api.summary(); // sequential snapshots respect tenant admission
      const page = await api.incidents(status || undefined, offset);
      if (active && offset > 0 && offset >= page.total) {
        correctingPage = true;
        setOffset(Math.max(0, Math.floor((page.total - 1) / 25) * 25));
        return;
      }
      if (active) setLoaded({ owner: api, summary, page });
    }).catch((reason: unknown) => { if (active) setError(reason); }).finally(() => { if (active && !correctingPage) setLoading(false); });
    return () => { active = false; };
  }, [api, status, offset, revision]);
  const current = loaded?.owner === api ? loaded : null;
  const refresh = (clearSelection: boolean) => {
    setLoading(true);
    if (clearSelection) setSelected(null);
    setRevision((value) => value + 1);
  };
  return <><section className="page-hero compact"><div><span className="eyebrow">DETECT · UNDERSTAND · VALIDATE · VERIFY</span><h2>Security operations.</h2><p>Observed events, attributable rule evidence and governed investigations. Resolution records collector-attested verification, not an independently tested production fix.</p></div></section>
    {current && !error ? <GettingStarted data={current.summary} canIngest={canIngest} /> : null}
    {canIngest ? <TelemetryIntake api={api} onIngested={() => refresh(false)} /> : null}
    <div className="operations-toolbar"><label>Incident status <select aria-label="Incident status filter" value={status} disabled={loading} onChange={(event) => { setLoading(true); setStatus(event.target.value as IncidentStatus | ""); setOffset(0); setSelected(null); }}><option value="">All</option>{["open", "investigating", "resolved", "closed"].map((item) => <option key={item} value={item}>{item}</option>)}</select></label><button className="secondary-button" disabled={loading} onClick={() => refresh(true)}>Refresh operations</button></div>
    {loading ? <LoadingState /> : error ? <OperationsError error={error} /> : current ? <><Summary data={current.summary} /><Panel title="Security incidents" eyebrow={`${current.page.total} MATCHING INCIDENTS`}>
      {current.page.items.length ? <div className="table-wrap"><table aria-label="Security incidents"><thead><tr><th>Incident</th><th>Asset</th><th>Severity</th><th>Status</th><th>Assignee</th></tr></thead><tbody>{current.page.items.map((item) => <tr key={item.incident_id}><td><button className="text-button" onClick={() => setSelected(item.incident_id)}>{item.title}</button></td><td><code>{item.asset_id}</code></td><td>{item.severity}</td><td>{item.status}</td><td>{item.assignee ?? "Unassigned"}</td></tr>)}</tbody></table></div> : <EmptyState>No incidents match this view. Absence of telemetry is not evidence of security.</EmptyState>}
      <div className="panel-footer"><button className="secondary-button" disabled={offset === 0} onClick={() => { setLoading(true); setOffset(Math.max(0, offset - 25)); setSelected(null); }}>Previous incidents</button><span>{offset}–{offset + current.page.items.length} of {current.page.total}</span><button className="secondary-button" disabled={offset + current.page.items.length >= current.page.total} onClick={() => { setLoading(true); setOffset(offset + 25); setSelected(null); }}>Next incidents</button></div></Panel>
      </> : null}
      {selected && current && !error ? <><button className="secondary-button" onClick={() => setSelected(null)}>Back to incident list</button><IncidentInspector key={selected} api={api} id={selected} canManage={canManage} canRun={canRun} refreshing={loading} onStepUp={onStepUp} onChanged={() => refresh(false)} /></> : null}</>;
}
function IncidentInspector({ api, id, canManage, canRun, refreshing, onChanged, onStepUp }: { readonly api: OperationsApi; readonly id: string; readonly canManage: boolean; readonly canRun: boolean; readonly refreshing: boolean; readonly onChanged: () => void; readonly onStepUp?: () => void }) {
  const [incident, setIncident] = useState<SecurityIncident | null>(null); const [evidence, setEvidence] = useState<IncidentEvidence | null>(null);
  const [error, setError] = useState<unknown>(null); const [busy, setBusy] = useState(true);
  const [evidenceError, setEvidenceError] = useState<{ failure: unknown; recorded: boolean } | null>(null);
  const generation = useRef(0); const mutationLock = useRef(false);
  const [reason, setReason] = useState(""); const [assignee, setAssignee] = useState(""); const [nextStatus, setNextStatus] = useState<IncidentStatus>("investigating");
  const [verification, setVerification] = useState(""); const [includePaths, setIncludePaths] = useState(false);
  useEffect(() => { const ticket = ++generation.current;
    void api.incident(id).then(async (data) => { if (ticket !== generation.current) return; const proof = await api.evidence(id); if (ticket === generation.current) { setIncident(data); setEvidence(proof); setAssignee(data.assignee ?? ""); setNextStatus(data.status === "resolved" ? "closed" : "investigating"); } }).catch((failure: unknown) => { if (ticket === generation.current) setError(failure); }).finally(() => { if (ticket === generation.current) setBusy(false); });
    return () => { generation.current += 1; };
  }, [api, id]);
  const mutate = async (work: (current: SecurityIncident) => Promise<SecurityIncident>) => {
    if (!incident || busy || refreshing || mutationLock.current) return;
    mutationLock.current = true; const ticket = generation.current; setBusy(true); setError(null); setEvidenceError(null);
    try {
      const updated = await work(incident);
      if (ticket !== generation.current) return;
      setIncident(updated); setAssignee(updated.assignee ?? ""); setNextStatus(updated.status === "resolved" ? "closed" : "investigating"); setReason(""); setVerification(""); setEvidence(null);
      try { const proof = await api.evidence(id); if (ticket === generation.current) setEvidence(proof); }
      catch (failure: unknown) { if (ticket === generation.current) setEvidenceError({ failure, recorded: true }); }
      if (ticket === generation.current) onChanged();
    } catch (failure: unknown) {
      if (ticket !== generation.current) return;
      setError(failure);
      if (failure instanceof ApiClientError && failure.status === 409) {
        try {
          const current = await api.incident(id); const proof = await api.evidence(id);
          if (ticket === generation.current) { setIncident(current); setEvidence(proof); setAssignee(current.assignee ?? ""); setNextStatus(current.status === "resolved" ? "closed" : "investigating"); setVerification(""); }
        } catch (reloadFailure: unknown) { if (ticket === generation.current) { setEvidence(null); setEvidenceError({ failure: reloadFailure, recorded: false }); } }
      }
    } finally { mutationLock.current = false; if (ticket === generation.current) setBusy(false); }
  };
  return <Panel title="Incident investigation" eyebrow="EVIDENCE · TIMELINE · CONTROLLED RESPONSE"><div className="inventory-import">{busy ? <LoadingState /> : null}{error ? <OperationsError error={error} /> : null}{error instanceof ApiClientError && error.code === "MFA_REQUIRED" && onStepUp ? <button className="secondary-button" onClick={onStepUp}>Sign in again with MFA</button> : null}{incident ? <>
    <h3>{incident.title}</h3><p>Status: {incident.status} · version {incident.version} · {incident.severity}. Last observation {formatTimestamp(incident.last_observed_at)}.</p><p>Asset <code>{incident.asset_id}</code> · source {incident.source} · collector <code>{incident.collector_id}</code>.</p>
    <IncidentExport api={api} incidentId={incident.incident_id} />
    {evidenceError ? <div role="status"><p>{evidenceError.recorded ? "The incident update was recorded. Its latest evidence could not be refreshed; reopen the investigation before making another decision." : "The incident changed elsewhere and its current evidence could not be loaded. Refresh operations and reopen the investigation before making another decision."}</p><OperationsError error={evidenceError.failure} /></div> : null}
    <details><summary>Source evidence ({evidence ? `${evidence.events.length} linked observations` : "not loaded"})</summary>{evidence?.detections.map((item) => <p key={item.detection_id}><strong>{item.rule_id}</strong>: {item.evidence_basis}</p>)}{evidence?.events.map((item) => <div key={item.event.event_id}><p><code>{item.event.event_id}</code> {item.event.category}/{item.event.outcome} at {formatTimestamp(item.event.occurred_at)} · digest <code>{item.content_sha256}</code>.</p><p>{item.event.control ? `Control: ${item.event.control}. ` : ""}{item.event.configuration_state ? `Reported state: ${item.event.configuration_state}. ` : ""}{item.event.subject ? `Subject: ${item.event.subject}. ` : ""}{item.event.vulnerability_id ? `Inventory finding: ${item.event.vulnerability_id}.` : ""}</p><ul aria-label={`Evidence references for ${item.event.event_id}`}>{item.event.evidence_refs.map((reference, index) => <li key={`${reference}:${index}`}><code>{reference}</code></li>)}</ul></div>)}</details>
    {evidence?.verification_candidates.length ? <div><strong>Eligible collector-attested verification observations</strong>{evidence.verification_candidates.map((item) => <p key={item.event.event_id}><code>{item.event.event_id}</code> {formatTimestamp(item.event.occurred_at)}</p>)}{canManage && (["open", "investigating"].includes(incident.status) || incident.status === "resolved" && nextStatus === "resolved") ? <label>Use a retained verification observation<select aria-label="Retained verification observation" value={verification} disabled={busy || refreshing || evidenceError !== null} onChange={(event) => setVerification(event.target.value)}><option value="">Choose an observation to review</option>{evidence.verification_candidates.map((item) => <option key={item.event.event_id} value={item.event.event_id}>{formatTimestamp(item.event.occurred_at)} · {item.event.event_id}</option>)}</select></label> : null}</div> : null}
    <ol aria-label="Incident timeline">{incident.timeline.map((item, index) => <li key={`${item.at}:${index}`}>{formatTimestamp(item.at)} · {item.action} · {item.actor}: {item.reason}</li>)}</ol>
    {canManage && incident.status !== "closed" ? <fieldset disabled={busy || refreshing || evidenceError !== null} className="economics-fields"><legend>Governed incident update</legend>{incident.status === "resolved" ? <p>Closing rechecks the retained verification against later source evidence. Choose Renew verification to review a newer observation from the original collector before closing.</p> : null}<label>Assignee<input aria-label="Incident assignee" maxLength={128} value={assignee} onChange={(event) => setAssignee(event.target.value)} /></label><label>Next status<select aria-label="Next incident status" value={nextStatus} onChange={(event) => setNextStatus(event.target.value as IncidentStatus)}>{(incident.status === "resolved" ? ["closed", "resolved"] : ["investigating", "resolved"]).map((value) => <option key={value} value={value}>{incident.status === "resolved" && value === "resolved" ? "Renew verification" : value}</option>)}</select></label><label>Reason<textarea aria-label="Incident update reason" maxLength={512} value={reason} onChange={(event) => setReason(event.target.value)} /></label>{nextStatus === "resolved" ? <label>Verification event UUID<input aria-label="Verification event UUID" value={verification} onChange={(event) => setVerification(event.target.value)} /></label> : null}<button className="secondary-button" disabled={reason.trim().length < 10 || nextStatus === "resolved" && (!evidence || !UUID_PATTERN.test(verification) || incident.status === "resolved" && verification.toLowerCase() === incident.verification_event_id?.toLowerCase())} onClick={() => void mutate((current) => api.update(id, { expected_version: current.version, status: nextStatus, assignee: assignee.trim() || null, reason: reason.trim(), ...(nextStatus === "resolved" ? { verification_event_id: verification } : {}) }))}>Save incident update</button></fieldset> : null}
    {canRun && ["open", "investigating"].includes(incident.status) ? <div className="operations-toolbar"><label><input type="checkbox" checked={includePaths} disabled={busy} onChange={(event) => setIncludePaths(event.target.checked)} /> Include modelled attack paths (plan entitlement and usage apply)</label><button className="secondary-button" disabled={busy || refreshing || evidenceError !== null} onClick={() => void mutate((current) => api.playbook(id, current.version, "incident-triage", includePaths))}>Run evidence triage</button><button className="secondary-button" disabled={busy || refreshing || evidenceError !== null} onClick={() => void mutate((current) => api.playbook(id, current.version, "verification-review", false))}>Review verification evidence</button></div> : null}
    {incident.playbook_runs.map((run) => <details key={run.run_id}><summary>{run.playbook_id} · {run.status} · {formatTimestamp(run.generated_at)}</summary><p>Inventory fingerprint <code>{run.inventory_digest}</code>. Recommendations only; no infrastructure changes.</p><ul>{run.steps.map((step) => <li key={`${step.agent_id}:${step.tool}`}>{step.agent_id} / {step.tool}: {step.status} — {step.detail}</li>)}</ul><ul>{run.recommendations.map((item) => <li key={item}>{item}</li>)}</ul></details>)}
    </> : null}</div></Panel>;
}
