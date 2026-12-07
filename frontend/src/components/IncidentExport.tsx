import { useEffect, useRef, useState } from "react";
import type { OperationsApi } from "../api/operations";
import { ErrorState } from "./States";
import { verifyIncidentArchive } from "../utils/incidentArchive";


export function IncidentExport({ api, incidentId }: { readonly api: OperationsApi; readonly incidentId: string }) {
  const [state, setState] = useState<{ api: OperationsApi; incidentId: string; busy: boolean; error: unknown }>({ api, incidentId, busy: false, error: null });
  const current = state.api === api && state.incidentId === incidentId;
  if (!current) setState({ api, incidentId, busy: false, error: null });
  const busy = current && state.busy;
  const revision = useRef(0);
  useEffect(() => () => { revision.current += 1; }, [api, incidentId]);
  const download = async () => {
    const ticket = revision.current;
    setState({ api, incidentId, busy: true, error: null });
    try {
      const archive = await api.exportIncident(incidentId);
      await verifyIncidentArchive(archive, incidentId);
      if (ticket !== revision.current) return;
      const url = URL.createObjectURL(new Blob([JSON.stringify(archive)], { type: "application/json" }));
      try {
        const link = document.createElement("a");
        link.href = url; link.download = `incident-${incidentId}.json`; link.click();
      } finally { setTimeout(() => URL.revokeObjectURL(url), 0); }
    } catch (error: unknown) { if (ticket === revision.current) setState({ api, incidentId, busy: false, error }); }
    finally { if (ticket === revision.current) setState((value) => ({ ...value, busy: false })); }
  };
  return <div className="inventory-import">
    <button className="secondary-button" disabled={busy} onClick={() => void download()}>{busy ? "Verifying evidence…" : "Export verified evidence"}</button>
    <small>Case and retained supporting evidence with a checked SHA-256 digest. Integrity checking is not a digital signature or independent security verification.</small>
    {current && state.error ? <ErrorState error={state.error} /> : null}
  </div>;
}
