import { useEffect, useRef, useState } from "react";
import type { OperationsApi } from "../api/operations";
import type { GraphNode } from "../api/types";
import { buildObservationBatch, newObservationDraft } from "../utils/telemetry";
import type { ObservationCategory, ObservationDraft, VerificationTarget } from "../utils/telemetry";
import { ErrorState } from "./States";
import { Panel } from "./Panel";
import { InventoryFindingPicker } from "./InventoryFindingPicker";

export function TelemetryIntake({ api, onIngested }: { readonly api: OperationsApi; readonly onIngested: () => void }) {
  const [context, setContext] = useState({ api, generation: 0 });
  if (context.api !== api) setContext({ api, generation: context.generation + 1 });
  return <TelemetryIntakeForm key={context.generation} api={api} onIngested={onIngested} />;
}

function TelemetryIntakeForm({ api, onIngested }: { readonly api: OperationsApi; readonly onIngested: () => void }) {
  const [mode, setMode] = useState<"form" | "json">("form");
  const [draft, setDraft] = useState(newObservationDraft);
  const [text, setText] = useState("");
  const [preview, setPreview] = useState<Record<string, unknown> | null>(null);
  const [pending, setPending] = useState<OperationsApi | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState("");
  const [message, setMessage] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [assets, setAssets] = useState<{ api: OperationsApi; nodes: GraphNode[]; truncated: boolean } | null>(null);
  const generation = useRef(0);
  useEffect(() => () => { generation.current += 1; }, [api]);
  const busy = pending === api;
  const currentAssets = assets?.api === api ? assets : null;
  const invalidate = () => { generation.current += 1; setPreview(null); setError(null); setLocalError(""); setMessage(""); setSubmitted(false); };
  const edit = <K extends keyof ObservationDraft>(key: K, value: ObservationDraft[K]) => {
    invalidate();
    setDraft((current) => ({ ...current, [key]: value, ...(["assetId", "category", "verificationTarget"].includes(key) ? { vulnerabilityId: "" } : {}) }));
  };
  const loadAssets = async () => {
    const ticket = ++generation.current; setPending(api); setError(null);
    try { const graph = await api.inventoryAssets(); if (ticket === generation.current) setAssets({ api, nodes: graph.nodes, truncated: graph.truncated }); }
    catch (failure: unknown) { if (ticket === generation.current) setError(failure); }
    finally { if (ticket === generation.current) setPending(null); }
  };
  const prepare = () => {
    setError(null); setLocalError("");
    try {
      if (!globalThis.crypto?.randomUUID) throw new Error("Use HTTPS or localhost to prepare stable event IDs.");
      setPreview(buildObservationBatch(draft, crypto.randomUUID()));
    } catch (failure: unknown) { setLocalError(failure instanceof Error ? failure.message : "Review the observation fields."); }
  };
  const ingest = async () => {
    if (busy || submitted) return;
    let batch = preview;
    if (mode === "json") {
      try {
        const parsed: unknown = JSON.parse(text);
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed) || new TextEncoder().encode(text).length > 65_536) throw new Error();
        batch = parsed as Record<string, unknown>;
      } catch { setLocalError("Enter a JSON event-batch object up to 64 KiB."); return; }
    }
    if (!batch) return;
    const ticket = ++generation.current; setPending(api); setError(null); setLocalError(""); setMessage("");
    try {
      const result = await api.ingest(batch);
      if (ticket !== generation.current) return;
      setMessage(`Accepted ${result.accepted}; replayed ${result.duplicates}; created ${result.detections_created} detections and ${result.incidents_created} incidents.`);
      setSubmitted(true); onIngested();
    } catch (failure: unknown) { if (ticket === generation.current) setError(failure); }
    finally { if (ticket === generation.current) setPending(null); }
  };
  const target = draft.category === "verification" ? draft.verificationTarget : draft.category;
  return <Panel title="Authorized telemetry intake" eyebrow="STRUCTURED OBSERVATIONS · ADMINISTRATOR ACCESS">
    <div className="inventory-import">
      <p>Record a source observation for an inventoried asset. Review before sending. The server binds your authenticated collector identity; no connection to the asset is made.</p>
      <div className="operations-toolbar" role="group" aria-label="Observation input method">
        <button className="secondary-button" disabled={busy} aria-pressed={mode === "form"} onClick={() => { invalidate(); setMode("form"); }}>Guided observation</button>
        <button className="secondary-button" disabled={busy} aria-pressed={mode === "json"} onClick={() => { invalidate(); setMode("json"); }}>Advanced JSON batch</button>
      </div>
      {mode === "form" ? <>
        <p id="observation-help">Use the time and facts reported by the source. Missing intelligence and a rule match do not prove compromise. Evidence references should identify records without containing raw logs, credentials or personal details.</p>
        <fieldset className="economics-fields" disabled={busy || submitted} aria-describedby="observation-help">
          <legend>Source observation</legend>
          <label>Observation category<select value={draft.category} onChange={(event) => edit("category", event.target.value as ObservationCategory)}><option value="configuration">Configuration observation</option><option value="authentication">Authentication observation</option><option value="vulnerability">Inventory vulnerability observation</option><option value="verification">Post-change verification</option></select></label>
          <label>Asset UUID<input value={draft.assetId} maxLength={36} onChange={(event) => edit("assetId", event.target.value)} /></label>
          <label>Source alias<input value={draft.source} maxLength={128} onChange={(event) => edit("source", event.target.value)} placeholder="approved-export" /></label>
          <label>Observed at (ISO 8601 with timezone)<input value={draft.occurredAt} maxLength={64} onChange={(event) => edit("occurredAt", event.target.value)} /></label>
          <label>Source severity<select value={draft.severity} onChange={(event) => edit("severity", event.target.value as ObservationDraft["severity"])}>{["low", "medium", "high", "critical"].map((value) => <option key={value}>{value}</option>)}</select></label>
          {draft.category === "verification" ? <label>Verification target<select value={draft.verificationTarget} onChange={(event) => edit("verificationTarget", event.target.value as VerificationTarget)}><option value="configuration">Configuration control</option><option value="authentication">Authentication subject</option><option value="vulnerability">Inventory finding</option></select></label> : null}
          {target === "configuration" ? <label>Observed control<select value={draft.control} onChange={(event) => edit("control", event.target.value as ObservationDraft["control"])}><option value="public_access">Public access</option><option value="privileged_access">Privileged access</option><option value="security_logging">Security logging</option><option value="transport_security">Transport security</option></select></label> : null}
          {draft.category === "configuration" ? <label>Observed configuration state<select value={draft.configurationState} onChange={(event) => edit("configurationState", event.target.value as ObservationDraft["configurationState"])}><option value="insecure">Insecure</option><option value="secure">Secure</option><option value="unknown">Unknown</option></select></label> : null}
          {target === "authentication" ? <label>Authentication subject (opaque identifier)<input value={draft.subject} maxLength={128} onChange={(event) => edit("subject", event.target.value)} /></label> : null}
          {target === "vulnerability" ? <InventoryFindingPicker key={`${draft.assetId.trim().toLowerCase()}:${draft.category}:${draft.verificationTarget}`} api={api} assetId={draft.assetId} value={draft.vulnerabilityId} onChange={(value) => edit("vulnerabilityId", value)} /> : null}
          {["verification", "authentication"].includes(draft.category) ? <label>Observed outcome<select value={draft.outcome} onChange={(event) => edit("outcome", event.target.value as ObservationDraft["outcome"])}><option value="failure">Failure</option><option value="success">Success</option><option value="unknown">Unknown</option></select></label> : null}
          <label>Evidence references (one per line)<textarea value={draft.evidence} rows={3} maxLength={2_056} onChange={(event) => edit("evidence", event.target.value)} /></label>
        </fieldset>
        <div className="operations-toolbar"><button className="secondary-button" disabled={busy || submitted} onClick={() => void loadAssets()}>Choose from inventory</button>{currentAssets ? <label>Inventory asset<select value={draft.assetId} disabled={busy || submitted} onChange={(event) => edit("assetId", event.target.value)}><option value="">Select an inventoried asset</option>{currentAssets.nodes.map((asset) => <option key={asset.id} value={asset.id}>{asset.name} · {asset.id}</option>)}</select></label> : null}</div>
        {currentAssets?.nodes.length === 0 ? <p>No inventoried assets are available. <a href="#/priorities">Import your inventory first.</a></p> : null}
        {currentAssets?.truncated ? <p>Only a bounded part of the inventory is shown. You can paste another asset UUID; the server checks ownership.</p> : null}
        {draft.category === "verification" ? <p className="state pending">Verification must come from the same authenticated collector and source as the incident. A console administrator may have a different collector identity from an integration.</p> : null}
        <button className="secondary-button" disabled={busy || submitted || preview !== null} onClick={prepare}>Prepare observation preview</button>
        {preview ? <div className="inventory-preview" role="region" aria-label="Observation preview"><p>{submitted ? "The server processed this exact payload. Keep its event UUID for reconciliation." : "Review this exact payload. Its event UUID is kept for retries. Nothing has been sent."}</p><pre className="evidence-json">{JSON.stringify(preview, null, 2)}</pre><button className="primary-button" disabled={busy || submitted} onClick={() => void ingest()}>{busy ? "Submitting…" : "Confirm observation submission"}</button></div> : null}
      </> : <>
        <p>Submit a JSON batch with stable event IDs. The server validates every observation and rejects unknown fields. Nothing is submitted automatically.</p>
        <label htmlFor="telemetry-batch">Telemetry event batch</label><textarea id="telemetry-batch" value={text} maxLength={65_536} rows={5} disabled={busy} spellCheck={false} onChange={(event) => { invalidate(); setText(event.target.value); }} />
        <button className="secondary-button" disabled={busy || submitted || !text.trim()} onClick={() => void ingest()}>{busy ? "Ingesting…" : "Ingest observations"}</button>
      </>}
      {localError ? <p className="state error" role="alert">{localError}</p> : null}
      {error ? <ErrorState error={error} /> : null}
      {message ? <p className="state" role="status">{message}</p> : null}
      {submitted ? <button className="secondary-button" onClick={() => { invalidate(); setDraft(newObservationDraft()); setText(""); }}>Start another observation</button> : null}
    </div>
  </Panel>;
}
