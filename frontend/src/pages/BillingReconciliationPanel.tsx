import { useEffect, useRef, useState, type FormEvent } from "react";
import type { BillingApi, BillingBinding, ReconciledBilling } from "../api/billing";
import { ApiClientError } from "../api/client";
import { Panel } from "../components/Panel";
import { ErrorState, LoadingState } from "../components/States";

interface Props { readonly api: BillingApi; readonly canManage: boolean; readonly onStepUp?: () => void; }
const empty: BillingBinding = { customer_id: "", subscription_id: "", price_id: "", plan_id: "", period_anchor: "", interval: "monthly" };
export function BillingReconciliationPanel(props: Props) {
  const [context, setContext] = useState({ api: props.api, generation: 0 });
  if (context.api !== props.api) setContext({ api: props.api, generation: context.generation + 1 });
  return <BillingForm key={context.generation} {...props} />;
}
function BillingForm({ api, canManage, onStepUp }: Props) {
  const [data, setData] = useState<ReconciledBilling | null>(null);
  const [draft, setDraft] = useState(empty);
  const [loading, setLoading] = useState(true), [busy, setBusy] = useState(false), [ready, setReady] = useState(false);
  const [error, setError] = useState<unknown>(null), [notice, setNotice] = useState("");
  const [clearHold, setClearHold] = useState(false);
  const active = useRef(true), pending = useRef(false);
  const reload = async () => {
    const value = await api.state();
    if (active.current) { setData(value); setDraft(value.state?.binding ?? empty); setReady(true); setClearHold(false); }
  };
  useEffect(() => {
    active.current = true;
    void Promise.resolve().then(async () => { if (active.current) await reload(); })
      .catch((reason: unknown) => { if (active.current) setError(reason); })
      .finally(() => { if (active.current) setLoading(false); });
    return () => { active.current = false; };
    // A new authenticated API context remounts the form.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);
  const refresh = async () => {
    if (pending.current) return;
    setLoading(true); setReady(false); setError(null); setNotice("");
    try { await reload(); } catch (reason: unknown) { if (active.current) setError(reason); }
    finally { if (active.current) setLoading(false); }
  };
  const mutate = async (operation: () => Promise<ReconciledBilling>) => {
    if (!ready || pending.current) return;
    pending.current = true; setBusy(true); setError(null); setNotice("");
    try {
      await operation();
      if (active.current) { await reload(); setNotice("Billing state refreshed from the provider. No payment was created."); }
    } catch (reason: unknown) {
      if (active.current) {
        setError(reason); setReady(false);
        setNotice("Refresh billing before retrying. The request may already have changed the retained state.");
      }
    } finally { pending.current = false; if (active.current) setBusy(false); }
  };
  const save = (event: FormEvent) => { event.preventDefault(); void mutate(() => api.bind({ ...draft, expected_version: data?.state?.version ?? 0 })); };
  const disabled = busy || loading || !ready;
  const notConfigured = error instanceof ApiClientError && error.code === "BILLING_NOT_CONFIGURED";
  return <Panel title="Subscription reconciliation" eyebrow="PROVIDER VERIFICATION" className="governance"><div className="governance-body">
    <p>Server-approved prices and verified paid invoices control access. This panel does not create subscriptions or charge cards.</p>
    <button className="secondary-button" disabled={busy || loading} onClick={() => void refresh()}>Refresh billing</button>
    {loading ? <LoadingState /> : null}
    {notConfigured ? <p>Provider reconciliation is not configured on this deployment.</p> : error ? <ErrorState error={error} /> : null}
    {error instanceof ApiClientError && error.code === "MFA_REQUIRED" && onStepUp ? <button className="secondary-button" onClick={onStepUp}>Authenticate with MFA</button> : null}
    {notice ? <p role="status">{notice}</p> : null}
    {data ? <p>Mode: {data.livemode ? "LIVE" : "TEST"}. {data.state ? `Status: ${data.state.status}. Reason: ${data.state.reason}. Hold: ${data.state.hold ? "yes" : "no"}.` : "No subscription binding."}</p> : null}
    {data?.state ? <p>Verified: {data.state.verified_at ?? "never"}. Paid until: {data.state.paid_until ?? "not verified"}.</p> : null}
    {canManage && data ? <>
      <form onSubmit={save}><fieldset disabled={disabled}>
        {(["customer_id", "subscription_id", "price_id", "plan_id", "period_anchor"] as const).map((field) => <label key={field}>{field.replaceAll("_", " ")}<input required maxLength={160} value={draft[field]} onChange={(event) => setDraft({ ...draft, [field]: event.target.value })} /></label>)}
        <p>Period anchor must be an ISO timestamp with timezone on day 1 through 28. The operator configures the price-to-plan mapping.</p>
        <label>Billing interval<select value={draft.interval} onChange={(event) => setDraft({ ...draft, interval: event.target.value as BillingBinding["interval"] })}><option value="monthly">Monthly</option><option value="annual">Annual</option></select></label>
        <button className="secondary-button" type="submit">Verify and save binding</button>
      </fieldset></form>
      <label><input type="checkbox" checked={clearHold} disabled={disabled || !data.state?.hold} onChange={(event) => setClearHold(event.target.checked)} />Clear refund or dispute hold after manual review</label>
      <button className="primary-button" disabled={disabled || !data.state} onClick={() => void mutate(() => api.reconcile({ expected_version: data.state!.version, clear_hold: clearHold }))}>Reconcile subscription</button>
    </> : null}
  </div></Panel>;
}
