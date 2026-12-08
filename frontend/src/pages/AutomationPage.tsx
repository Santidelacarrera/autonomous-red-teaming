import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiClientError } from "../api/client";
import { AutomationApi, type AutomationSchedule, type NotificationDelivery, type NotificationDraft, type SchedulePage } from "../api/automation";
import { Panel } from "../components/Panel";
import { ErrorState, LoadingState } from "../components/States";
import { formatTimestamp } from "../utils/format";
import { UUID_PATTERN } from "../utils/telemetry";

interface Props { readonly api: AutomationApi; readonly canCreate: boolean; readonly canNotify: boolean; readonly onStepUp?: () => void; }
export function AutomationPage(props: Props) {
  const [context, setContext] = useState({ api: props.api, generation: 0 });
  if (context.api !== props.api) setContext({ api: props.api, generation: context.generation + 1 });
  return <AutomationForm key={context.generation} {...props} />;
}
function AutomationForm({ api, canCreate, canNotify, onStepUp }: Props) {
  const [page, setPage] = useState<SchedulePage | null>(null);
  const [destinations, setDestinations] = useState<string[]>([]);
  const [deliveries, setDeliveries] = useState<NotificationDelivery[]>([]);
  const [deliveryDurable, setDeliveryDurable] = useState(false);
  const [scenario, setScenario] = useState("");
  const [minutes, setMinutes] = useState("60");
  const [firstRun, setFirstRun] = useState("");
  const [destination, setDestination] = useState("");
  const [kind, setKind] = useState<NotificationDraft["kind"]>("test");
  const [status, setStatus] = useState<NotificationDraft["status"]>("test");
  const [reference, setReference] = useState("");
  const [notificationIntent, setNotificationIntent] = useState<NotificationDraft | null>(null);
  const [loading, setLoading] = useState(true);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const active = useRef(true), pending = useRef(false), sequence = useRef(0);
  const reload = async () => {
    if (!active.current) return;
    const mine = ++sequence.current; setLoading(true);
    try {
      const [schedules, targets, outbox] = await Promise.all([api.schedules(), canNotify ? api.destinations() : Promise.resolve({ items: [] }), canNotify ? api.deliveries() : Promise.resolve({ items: [], durable: false })]);
      if (!active.current || mine !== sequence.current) return;
      setPage(schedules); setDestinations(targets.items.map((item) => item.destination_id)); setDeliveries(outbox.items); setDeliveryDurable(outbox.durable); setReady(true);
    } finally { if (active.current && mine === sequence.current) setLoading(false); }
  };
  useEffect(() => {
    active.current = true;
    void Promise.resolve().then(reload).catch((reason: unknown) => { if (active.current) { setError(reason); setReady(false); } });
    return () => { active.current = false; };
    // A new API context remounts the form.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, canNotify]);
  const action = async <T,>(work: () => Promise<T>, message: string): Promise<T | undefined> => {
    if (pending.current || !ready) return undefined;
    pending.current = true; setBusy(true); setError(null); setNotice(null);
    try {
      const result = await work(); if (!active.current) return undefined;
      setNotice(message);
      try { await reload(); } catch (reason: unknown) { if (active.current) { setError(reason); setReady(false); } }
      return active.current ? result : undefined;
    } catch (reason: unknown) {
      if (!active.current) return undefined;
      if (reason instanceof ApiClientError && reason.status === 409) { try { await reload(); } catch { if (active.current) setReady(false); } }
      if (reason instanceof ApiClientError && (reason.status === 0 || reason.status >= 500 || reason.code === "INVALID_API_RESPONSE")) {
        setReady(false); setNotice("The result could not be confirmed. Refresh before retrying; existing work may already have been saved.");
      }
      if (active.current) setError(reason);
      return undefined;
    } finally { pending.current = false; if (active.current) setBusy(false); }
  };
  const refresh = async () => {
    if (busy) return; setError(null); setNotice(null);
    try { await reload(); } catch (reason: unknown) { if (active.current) { setError(reason); setReady(false); } }
  };
  const create = async (event: FormEvent) => {
    event.preventDefault();
    const date = new Date(firstRun);
    if (!Number.isFinite(date.getTime())) { setError(new ApiClientError("Choose a valid first run time.", 422, "INVALID_SCHEDULE_TIME", null)); return; }
    const result = await action(() => api.create({ scenario_id: scenario, interval_minutes: Number(minutes), next_due: date.toISOString(), enabled: true }), "Schedule saved. Execution still requires due-work processing and the normal approvals and quotas.");
    if (result && active.current) setFirstRun("");
  };
  const queue = async (event: FormEvent) => {
    event.preventDefault();
    let body = notificationIntent;
    if (!body) {
      if (!UUID_PATTERN.test(reference.trim())) { setError(new ApiClientError("Enter a complete reference UUID.", 422, "INVALID_NOTIFICATION_REFERENCE", null)); return; }
      if (!globalThis.crypto?.randomUUID) { setError(new ApiClientError("Use HTTPS or localhost to prepare stable notification IDs.", 0, "SECURE_CONTEXT_REQUIRED", null)); return; }
      body = { destination_id: destination, kind, status, reference_id: reference.trim().toLowerCase(), event_id: crypto.randomUUID() }; setNotificationIntent(body);
    }
    const draft = body;
    const result = await action(() => api.queue(draft), "Notification queued. No delivery is proved until the destination accepts it.");
    if (result && active.current) setNotificationIntent(null);
  };
  const editNotification = (change: () => void) => { change(); setNotificationIntent(null); };
  const disabled = busy || loading || !ready;
  const statuses: NotificationDraft["status"][] = kind === "test" ? ["test"] : kind === "simulation" ? ["succeeded", "failed"] : ["open", "investigating", "resolved", "closed"];
  return <>
    <Panel title="Automation" eyebrow="YOUR ORGANIZATION · EXPLICIT PROCESSING" className="administration"><div className="inventory-import">
      <p>Schedules use the configured shadow scenarios. Normal quotas and approval requirements remain in effect. Automatic processing requires the deployment's automation worker.</p>
      <button className="secondary-button" disabled={busy || loading} onClick={() => void refresh()}>Refresh automation</button>
      {loading ? <LoadingState /> : null}{error ? <ErrorState error={error} /> : null}
      {error instanceof ApiClientError && error.code === "MFA_REQUIRED" && onStepUp ? <button className="secondary-button" onClick={onStepUp}>Authenticate with MFA</button> : null}
      {notice ? <p role="status" className="state">{notice}</p> : null}
      {page && !page.durable ? <p className="state pending">Schedules are held in memory on this deployment and are lost on restart.</p> : null}
      {canCreate ? <><form onSubmit={(event) => void create(event)}><fieldset disabled={disabled}>
        <label htmlFor="schedule-scenario">Scheduled scenario</label><select id="schedule-scenario" required value={scenario} onChange={(event) => setScenario(event.target.value)}><option value="">Choose a configured scenario</option>{page?.scenarios.map((id) => <option key={id} value={id}>{id}</option>)}</select>
        <label htmlFor="schedule-minutes">Repeat interval (minutes)</label><input id="schedule-minutes" type="number" required min="1" max="10080" step="1" value={minutes} onChange={(event) => setMinutes(event.target.value)} />
        <label htmlFor="schedule-first-run">First run (your local time)</label><input id="schedule-first-run" type="datetime-local" required value={firstRun} onChange={(event) => setFirstRun(event.target.value)} />
        <button className="primary-button" type="submit" disabled={!scenario || !firstRun}>Create schedule</button>
      </fieldset></form><p>Run due schedules processes due work for this organization and may create metered simulation runs.</p><button className="secondary-button" disabled={disabled} onClick={() => void action(() => api.runDue(), "Due schedules processed. Refresh the simulation list to inspect resulting runs.")}>Run due schedules</button></> : null}
      {page ? <p>Up to {page.limit} schedule records shown.</p> : null}
      {page?.items.map((schedule) => <ScheduleEditor key={`${schedule.job_id}:${schedule.version}`} schedule={schedule} canCreate={canCreate} disabled={disabled} onSave={(value) => void action(() => api.update(schedule.job_id, { ...value, expected_version: schedule.version }), "Schedule updated.")} />)}
      {ready && !page?.items.length ? <p>No schedules.</p> : null}
    </div></Panel>
    {canNotify ? <Panel title="Notification outbox" eyebrow="APPROVED DESTINATIONS · NO CREDENTIALS IN MESSAGES" className="administration"><div className="inventory-import">
      <p>Choose a destination configured by the operator. This form accepts references and statuses, never URLs, credentials or raw logs. Incident and simulation references are checked by the server.</p>
      {!deliveryDurable && ready ? <p className="state pending">This outbox is in memory and is lost on restart.</p> : null}
      {!destinations.length && ready ? <p>No notification destinations are configured for your organization.</p> : null}
      <form onSubmit={(event) => void queue(event)}><fieldset disabled={disabled || !destinations.length}>
        <label htmlFor="notification-destination">Notification destination</label><select id="notification-destination" required value={destination} onChange={(event) => editNotification(() => setDestination(event.target.value))}><option value="">Choose a configured destination</option>{destinations.map((id) => <option key={id} value={id}>{id}</option>)}</select>
        <label htmlFor="notification-kind">Notification kind</label><select id="notification-kind" value={kind} onChange={(event) => editNotification(() => { const next = event.target.value as NotificationDraft["kind"]; setKind(next); setStatus(next === "test" ? "test" : next === "simulation" ? "succeeded" : "open"); })}><option value="test">Test</option><option value="incident">Incident</option><option value="simulation">Simulation</option></select>
        <label htmlFor="notification-reference">Reference UUID</label><input id="notification-reference" required value={reference} maxLength={36} onChange={(event) => editNotification(() => setReference(event.target.value))} />
        <label htmlFor="notification-status">Referenced status</label><select id="notification-status" value={status} onChange={(event) => editNotification(() => setStatus(event.target.value as NotificationDraft["status"]))}>{statuses.map((value) => <option key={value} value={value}>{value}</option>)}</select>
        <button type="submit" className="secondary-button" disabled={!destination || !reference.trim()}>Queue notification</button>
      </fieldset></form>
      <p>Queueing does not send. Send due notifications may contact every due configured destination for this organization.</p>
      <button className="primary-button" disabled={disabled || !destinations.length} onClick={() => void action(() => api.deliver(), "Due notification deliveries processed. Inspect each outbox state; this does not prove an operator read the message.")}>Send due notifications</button>
      <div className="table-wrap"><table aria-label="Notification deliveries"><thead><tr><th>Event</th><th>Destination</th><th>State</th><th>Attempts</th><th>Next attempt</th></tr></thead><tbody>{deliveries.map((delivery) => <tr key={delivery.job_id}><td><code>{delivery.notification.event_id}</code></td><td>{delivery.notification.destination_id}</td><td>{delivery.state}{delivery.last_error ? ` · ${delivery.last_error}` : ""}</td><td>{delivery.attempts}</td><td>{formatTimestamp(delivery.next_due)}</td></tr>)}</tbody></table></div>
    </div></Panel> : null}
  </>;
}
function ScheduleEditor({ schedule, canCreate, disabled, onSave }: { readonly schedule: AutomationSchedule; readonly canCreate: boolean; readonly disabled: boolean; readonly onSave: (next: { enabled: boolean; interval_minutes: number }) => void }) {
  const [enabled, setEnabled] = useState(schedule.enabled), [minutes, setMinutes] = useState(String(schedule.interval_minutes));
  return <section className="inventory-preview" aria-label={`Schedule ${schedule.job_id}`}><h3>{schedule.scenario_id}</h3><p>Next processing time: {formatTimestamp(schedule.next_due)} · {schedule.enabled ? "enabled" : "disabled"} · attempts: {schedule.attempts}{schedule.last_error ? ` · ${schedule.last_error}` : ""}</p>{canCreate ? <form onSubmit={(event) => { event.preventDefault(); onSave({ enabled, interval_minutes: Number(minutes) }); }}><fieldset disabled={disabled}><label>Schedule enabled<input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /></label><label>Repeat interval<input type="number" required min="1" max="10080" step="1" value={minutes} onChange={(event) => setMinutes(event.target.value)} /></label><button type="submit" className="secondary-button">Save schedule</button></fieldset></form> : null}</section>;
}
