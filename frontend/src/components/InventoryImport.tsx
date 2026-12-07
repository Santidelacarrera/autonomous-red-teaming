import { useEffect, useRef, useState } from "react";
import type { SimulationApi } from "../api/simulations";
import type { InventoryImportPreview, InventoryImportReceipt } from "../api/types";
import { ErrorState } from "./States";
import { Panel } from "./Panel";

const MAX_BYTES = 65_536;
const EXAMPLE = {
  assets: [
    { asset_id: "00000000-0000-4000-8000-000000000001", name: "example-internet", asset_type: "internet", environment: "shadow", provider: "example" },
    { asset_id: "00000000-0000-4000-8000-000000000002", name: "example-web", asset_type: "compute", environment: "shadow", provider: "example", criticality: "high" },
    { asset_id: "00000000-0000-4000-8000-000000000003", name: "example-database", asset_type: "database", environment: "shadow", provider: "example", criticality: "critical", is_crown_jewel: true },
  ],
  relationships: [
    { source_asset_id: "00000000-0000-4000-8000-000000000001", target_asset_id: "00000000-0000-4000-8000-000000000002", relationship_type: "NETWORK_REACHABLE" },
    { source_asset_id: "00000000-0000-4000-8000-000000000002", target_asset_id: "00000000-0000-4000-8000-000000000003", relationship_type: "ACCESS" },
  ],
  findings: [
    { vulnerability: { vulnerability_id: "00000000-0000-4000-8000-000000000004", title: "Fictional exposed application", severity: "high", cvss_score: 8, affected_asset_id: "00000000-0000-4000-8000-000000000002" }, status: "inferred" },
  ],
};

export function InventoryImport({ api, onImported }: { readonly api: SimulationApi; readonly onImported: () => void }) {
  const [context, setContext] = useState({ api, generation: 0 });
  if (context.api !== api) setContext({ api, generation: context.generation + 1 });
  return <InventoryImportForm key={context.generation} api={api} onImported={onImported} />;
}

function InventoryImportForm({ api, onImported }: { readonly api: SimulationApi; readonly onImported: () => void }) {
  const [text, setText] = useState("");
  const [preview, setPreview] = useState<InventoryImportPreview | null>(null);
  const [receipt, setReceipt] = useState<InventoryImportReceipt | null>(null);
  const [pendingApi, setPendingApi] = useState<SimulationApi | null>(null);
  const busy = pendingApi === api;
  const [localError, setLocalError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<unknown>(null);
  const generation = useRef(0);
  useEffect(() => () => { generation.current++; }, [api]);

  const edit = (next: string) => {
    generation.current++;
    setText(next); setPreview(null); setReceipt(null); setLocalError(null); setApiError(null);
  };
  const readFile = (file: File | undefined) => {
    if (!file) return;
    edit("");
    if (file.size > MAX_BYTES) { setLocalError("The file exceeds 64 KiB. Split large inventories into smaller imports."); return; }
    const mine = generation.current;
    setPendingApi(api);
    const reader = new FileReader();
    reader.onload = () => {
      if (generation.current === mine) { setText(String(reader.result ?? "").replace(/^\uFEFF/, "")); setPendingApi(null); }
    };
    reader.onerror = () => {
      if (generation.current === mine) { setLocalError("The file could not be read."); setPendingApi(null); }
    };
    reader.readAsText(file, "utf-8");
  };
  const validate = async () => {
    setLocalError(null); setApiError(null); setPreview(null); setReceipt(null);
    let bundle: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error();
      bundle = parsed as Record<string, unknown>;
      if (new TextEncoder().encode(JSON.stringify(bundle)).length > MAX_BYTES) {
        setLocalError("The JSON exceeds 64 KiB. Split large inventories into smaller imports."); return;
      }
    } catch { setLocalError("Enter a JSON object containing assets, relationships or findings."); return; }
    const mine = ++generation.current;
    setPendingApi(api);
    try {
      const result = await api.validateInventory(bundle);
      if (generation.current !== mine) return;
      if (new TextEncoder().encode(JSON.stringify(result.normalized_bundle)).length > MAX_BYTES) {
        setLocalError("The normalized inventory exceeds 64 KiB. Use a smaller import."); return;
      }
      setPreview(result);
      setText(JSON.stringify(result.normalized_bundle, null, 2));
    } catch (reason: unknown) { if (generation.current === mine) setApiError(reason); }
    finally { if (generation.current === mine) setPendingApi(null); }
  };
  const commit = async () => {
    if (!preview || busy) return;
    const mine = ++generation.current;
    setPendingApi(api); setApiError(null);
    try {
      const result = await api.importInventory(preview.normalized_bundle);
      if (generation.current !== mine) return;
      setReceipt(result); setPreview(null); onImported();
    } catch (reason: unknown) { if (generation.current === mine) setApiError(reason); }
    finally { if (generation.current === mine) setPendingApi(null); }
  };
  return <Panel title="Import your inventory" eyebrow="PREVIEW BEFORE SAVING · YOUR ORGANIZATION ONLY">
    <div className="inventory-import">
      <p>Upload a normalized export or paste JSON. Preview checks the format, asset references and plan limit without saving. Import merges records by ID. Nothing connects to the described assets.</p>
      <div className="inventory-import-actions">
        <label>JSON file <input type="file" accept=".json,application/json" disabled={busy} onChange={(event) => { readFile(event.target.files?.[0]); event.target.value = ""; }} /></label>
        <button className="secondary-button" disabled={busy} onClick={() => edit(JSON.stringify(EXAMPLE, null, 2))}>Use fictional example</button>
      </div>
      <label htmlFor="inventory-json">Inventory JSON</label>
      <textarea id="inventory-json" rows={8} maxLength={200_000} spellCheck={false} value={text} disabled={busy} onChange={(event) => edit(event.target.value)} aria-describedby="inventory-limits" />
      <p id="inventory-limits" className="priority-sub">Per import: up to 100 assets, 200 relationships, 100 findings and 64 KiB. Keep stable IDs for future updates.</p>
      <button className="secondary-button" disabled={busy || !text.trim()} onClick={() => void validate()}>{busy ? "Working…" : "Validate and preview"}</button>
      {localError ? <p className="state error" role="alert">{localError}</p> : null}
      {apiError ? <ErrorState error={apiError} /> : null}
      {preview ? <div className="inventory-preview" role="region" aria-label="Import preview">
        <p><strong>{preview.assets_added} new assets</strong>, {preview.assets_updated} existing assets updated, {preview.relationships_submitted} relationships and {preview.findings_submitted} findings submitted. Expected asset total: {preview.assets_total_if_unchanged}.</p>
        {preview.warnings.length ? <ul>{preview.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul> : null}
        <p>{preview.note}</p>
        <button className="primary-button" disabled={busy} onClick={() => void commit()}>Confirm inventory import</button>
      </div> : null}
      {receipt ? <div><p className="state" role="status">Import saved. {receipt.assets_added} assets, {receipt.relationships_added} relationships and {receipt.findings_added} findings added. Your inventory now has {receipt.assets_total} assets. Receipt: {receipt.receipt_id}.</p><p><a href="#/operations">Continue to security operations</a> to submit source observations for those same assets and investigate their evidence.</p></div> : null}
    </div>
  </Panel>;
}
