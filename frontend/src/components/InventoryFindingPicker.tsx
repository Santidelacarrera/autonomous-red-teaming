import { useEffect, useRef, useState } from "react";
import { ApiClientError } from "../api/client";
import type { InventoryFinding, OperationsApi, OperationsPageData } from "../api/operations";
import { UUID_PATTERN } from "../utils/telemetry";
import { ErrorState } from "./States";

const PAGE_SIZE = 50;

function validPage(page: OperationsPageData<InventoryFinding>, assetId: string, offset: number): boolean {
  return Array.isArray(page.items) && page.items.length <= PAGE_SIZE
    && page.limit === PAGE_SIZE && page.offset === offset
    && Number.isSafeInteger(page.total) && page.total >= 0
    && (page.items.length === 0 || page.total >= page.offset + page.items.length)
    && page.items.every((item) => UUID_PATTERN.test(item.finding_id)
      && item.finding_id === item.vulnerability?.vulnerability_id
      && item.vulnerability.affected_asset_id.toLowerCase() === assetId.toLowerCase()
      && typeof item.vulnerability.title === "string" && typeof item.vulnerability.severity === "string"
      && typeof item.status === "string" && Array.isArray(item.evidence_refs)
      && item.evidence_refs.every((reference) => typeof reference === "string"))
    && new Set(page.items.map((item) => item.finding_id)).size === page.items.length;
}

/** Requests are deliberate and asset-scoped; changing the enclosing context remounts it. */
export function InventoryFindingPicker({ api, assetId, value, onChange }: {
  readonly api: OperationsApi; readonly assetId: string; readonly value: string; readonly onChange: (value: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState<OperationsPageData<InventoryFinding> | null>(null);
  const [selected, setSelected] = useState<InventoryFinding | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const generation = useRef(0);
  const normalizedAsset = assetId.trim();
  const validAsset = UUID_PATTERN.test(normalizedAsset);
  useEffect(() => () => { generation.current += 1; }, [api, assetId]);

  const search = async (offset = 0) => {
    if (!validAsset || loading) return;
    const ticket = ++generation.current;
    setLoading(true); setError(null);
    try {
      const result = await api.inventoryFindings(normalizedAsset, query, offset);
      if (ticket !== generation.current) return;
      if (!validPage(result, normalizedAsset, offset)) throw new ApiClientError("The inventory response did not match this asset. Reload its findings before choosing evidence.", 0, "INVENTORY_RESPONSE_INVALID", null);
      setPage(result);
    } catch (failure: unknown) { if (ticket === generation.current) { setPage(null); setError(failure); } }
    finally { if (ticket === generation.current) setLoading(false); }
  };
  const editQuery = (next: string) => {
    generation.current += 1;
    setQuery(next); setPage(null); setSelected(null); setLoading(false); setError(null); onChange("");
  };
  const choose = (identifier: string) => {
    const finding = page?.items.find((item) => item.finding_id === identifier) ?? null;
    setSelected(finding); onChange(finding?.finding_id ?? "");
  };
  const currentSelection = selected?.finding_id === value ? selected : null;
  return <div className="finding-picker" role="group" aria-label="Choose an inventory finding">
    <p>Find a vulnerability already recorded for this asset. Its reported severity, evidence and status remain source claims; selecting it does not confirm a compromise.</p>
    <label>Findings search<input value={query} maxLength={128} disabled={!validAsset} placeholder="Title, CVE or finding UUID" onChange={(event) => editQuery(event.target.value)} /></label>
    <button className="secondary-button" type="button" disabled={!validAsset || loading} onClick={() => void search()}>Load findings for this asset</button>
    {!validAsset ? <p className="state">Choose an asset or enter its complete UUID before looking up findings.</p> : null}
    {loading ? <p className="state" role="status">Loading this asset’s findings…</p> : null}
    {error ? <ErrorState error={error} /> : null}
    {page ? <>
      <p className="state">{page.total === 0 ? "No matching findings are recorded for this asset. Import its findings in Priorities or change the search; this does not establish that the asset is free of vulnerabilities." : `Showing ${page.offset + (page.items.length ? 1 : 0)}–${page.offset + page.items.length} of ${page.total} matching findings.`}</p>
      {page.items.length ? <label>Inventory finding<select value={page.items.some((item) => item.finding_id === value) ? value : ""} disabled={loading} onChange={(event) => choose(event.target.value)}><option value="">Select a recorded finding</option>{page.items.map((item) => <option value={item.finding_id} key={item.finding_id}>{item.vulnerability.cve_id ? `${item.vulnerability.cve_id} · ` : ""}{item.vulnerability.title} · {item.vulnerability.severity} · {item.status}</option>)}</select></label> : null}
      <div className="operations-toolbar" role="group" aria-label="Finding result pages"><button type="button" className="secondary-button" disabled={loading || page.offset === 0} onClick={() => void search(Math.max(0, page.offset - PAGE_SIZE))}>Previous findings</button><button type="button" className="secondary-button" disabled={loading || page.offset + PAGE_SIZE >= page.total || page.offset + PAGE_SIZE > 200_000} onClick={() => void search(page.offset + PAGE_SIZE)}>Next findings</button></div>
    </> : null}
    {currentSelection ? <div role="region" aria-label="Selected finding context"><p><strong>{currentSelection.vulnerability.title}</strong> · Reported severity: {currentSelection.vulnerability.severity} · Inventory status: {currentSelection.status}</p><p>Finding UUID: {currentSelection.finding_id}</p><p>Asset UUID: {currentSelection.vulnerability.affected_asset_id}</p>{currentSelection.evidence_refs.length ? <ul aria-label="Inventory finding source references">{currentSelection.evidence_refs.map((reference, index) => <li key={`${index}:${reference}`}>{reference}</li>)}</ul> : <p>No source evidence references are recorded for this finding.</p>}<p>Use the observation’s own evidence references and source alias below; imported finding references are not silently copied into telemetry.</p></div> : null}
    <details><summary>Enter a finding UUID manually</summary><label>Inventory finding UUID<input value={value} maxLength={36} onChange={(event) => { setSelected(null); onChange(event.target.value); }} /></label><p>The server checks that this finding belongs to the same asset and organization. A pasted UUID is not source verification.</p></details>
  </div>;
}
