import { useEffect, useRef, useState } from "react";
import type { OperationsApi } from "../api/operations";
import { ErrorState } from "./States";
import { verifyIncidentArchive } from "../utils/incidentArchive";


export function IncidentExport({ api, incidentId }: { readonly api: OperationsApi; readonly incidentId: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const revision = useRef(0);
  useEffect(() => () => { revision.current += 1; }, [api, incidentId]);
  const download = async () => {
    const ticket = revision.current;
    setBusy(true); setError(null);
    try {
      const archive = await api.exportIncident(incidentId);
      await verifyIncidentArchive(archive, incidentId);
      if (ticket !== revision.current) return;
      const url = URL.createObjectURL(new Blob([JSON.stringify(archive)], { type: "application/json" }));
      try {
        const link = document.createElement("a");
        link.href = url; link.download = `incident-${incidentId}.json`; link.click();
      } finally { setTimeout(() => URL.revokeObjectURL(url), 0); }
    } catch (failure: unknown) { if (ticket === revision.current) setError(failure); }
    finally { if (ticket === revision.current) setBusy(false); }
  };
  return <div className="inventory-import">
    <button className="secondary-button" disabled={busy} onClick={() => void download()}>{busy ? "Verifying evidence…" : "Export verified evidence"}</button>
    <small>Case and retained supporting evidence with a checked SHA-256 digest. Integrity checking is not a digital signature or independent security verification.</small>
    {error ? <ErrorState error={error} /> : null}
  </div>;
}
