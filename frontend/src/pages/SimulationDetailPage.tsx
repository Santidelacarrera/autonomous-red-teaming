import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type {
  SimulationLifecycleEvent,
  SimulationReview,
  SimulationRun,
  SimulationStatus,
} from "../api/types";
import { Panel } from "../components/Panel";
import { ExposurePanel } from "../components/ExposurePanel";
import { ResultPanel, type ResultSection } from "../components/ResultPanel";
import { RiskCard } from "../components/RiskCard";
import { ErrorState, LoadingState } from "../components/States";
import { StatusBadge } from "../components/StatusBadge";
import { formatTimestamp } from "../utils/format";
import { loadReasonDraft, saveReasonDraft } from "../utils/reasonDraft";
import {
  isSuccessfulSimulation,
  shouldPollSimulation,
  shouldRetryPolling,
} from "./simulationPolling";

type DetailTab = "overview" | "risk" | "exposure" | ResultSection | "approval";

const tabs: ReadonlyArray<{ readonly key: DetailTab; readonly label: string }> = [
  { key: "overview", label: "Overview" },
  { key: "risk", label: "Risk" },
  { key: "attack-paths", label: "Attack paths" },
  { key: "exposure", label: "Choke points" },
  { key: "blast-radius", label: "Blast radius" },
  { key: "remediations", label: "Remediations" },
  { key: "approval", label: "Approval" },
  { key: "verification", label: "Verification" },
  { key: "report", label: "Report" },
];

// Permission each result endpoint requires (src/art_sim/api/app.py); tabs the caller cannot read would only ever 403.
const tabPermission: Partial<Record<DetailTab, string>> = {
  "attack-paths": "attack_path:read",
  exposure: "attack_path:read",
  "blast-radius": "blast_radius:read",
  remediations: "remediation:read",
  verification: "verification:read",
  report: "report:read",
};

interface SimulationDetailProps {
  readonly api: SimulationApi;
  readonly runId: string;
  readonly canApprove: boolean;
  readonly onStepUp?: () => void;
  readonly canCancel?: boolean;
  readonly canReadAudit?: boolean;
  readonly canReadRisk?: boolean;
  readonly canRead?: (permission: string) => boolean;
  readonly onBack: () => void;
}

export function SimulationDetailPage({
  api,
  runId,
  canApprove,
  onStepUp,
  canCancel = false,
  canReadAudit = false,
  canReadRisk = true,
  canRead = () => true,
  onBack,
}: SimulationDetailProps) {
  const [run, setRun] = useState<SimulationRun | null>(null);
  const [risk, setRisk] = useState<{
    risk_before: number | null;
    risk_after: number | null;
    risk_delta: number | null;
  } | null>(null);
  const [riskError, setRiskError] = useState<unknown>(null);
  const [events, setEvents] = useState<SimulationLifecycleEvent[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [tab, setTab] = useState<DetailTab>("overview");
  // Bumped around every decision/cancel: a poll GET that started before it may resolve after it and must not restore the old state.
  const mutationVersion = useRef(0);
  const [reloadTick, setReloadTick] = useState(0);

  // `isActive` is false once the effect that started the refresh was cleaned up (runId changed or unmount): late responses must not touch state.
  const refresh = useCallback(async (isActive: () => boolean): Promise<SimulationRun> => {
    const ticket = mutationVersion.current;
    const isCurrent = () => isActive() && mutationVersion.current === ticket;
    try {
      const runValue = await api.get(runId);
      if (isCurrent()) setRun(runValue);
      // allSettled: a risk 409/503 must not hide the audit timeline (or vice versa); the risk error is shown in the Risk tab only.
      const [riskResult, eventsResult] = await Promise.allSettled([
        canReadRisk && isSuccessfulSimulation(runValue.status) ? api.risk(runId) : Promise.resolve(null),
        canReadAudit ? api.events(runId) : Promise.resolve(null),
      ]);
      if (isCurrent()) {
        if (riskResult.status === "fulfilled") { setRisk(riskResult.value); setRiskError(null); } else setRiskError(riskResult.reason);
        if (eventsResult.status === "fulfilled" && eventsResult.value) setEvents(eventsResult.value.items);
        setError(null);
      }
      return runValue;
    } catch (reason: unknown) {
      if (isCurrent()) setError(reason);
      throw reason;
    }
  }, [api, canReadAudit, canReadRisk, runId]);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof globalThis.setTimeout> | undefined;
    let delay = pollInterval();
    const poll = async (): Promise<void> => {
      try {
        const current = await refresh(() => active);
        delay = pollInterval();
        if (active && shouldPollSimulation(current.status)) {
          timer = globalThis.setTimeout(() => void poll(), delay);
        }
      } catch (reason: unknown) {
        if (active && shouldRetryPolling(reason)) {
          delay = Math.min(delay * 2, 60_000);
          timer = globalThis.setTimeout(() => void poll(), delay);
        }
      }
    };
    void poll();
    return () => {
      active = false;
      if (timer !== undefined) globalThis.clearTimeout(timer);
    };
  }, [refresh, reloadTick]);

  // A 409/410 means the server state moved on (decided elsewhere, expired): drop the stale view and poll again now.
  const resync = (reason: unknown): void => {
    if (reason instanceof ApiClientError && (reason.status === 409 || reason.status === 410)) setReloadTick((tick) => tick + 1);
  };

  const decide = async (decision: "approved" | "rejected", reason: string): Promise<void> => {
    setActionError(null);
    mutationVersion.current += 1;
    try {
      const decided = await api.decide(runId, decision, reason);
      mutationVersion.current += 1;
      setRun(decided);
    } catch (reason: unknown) {
      mutationVersion.current += 1;
      setActionError(reason);
      resync(reason);
    }
  };

  const cancel = async (): Promise<void> => {
    if (!globalThis.confirm("Cancel this simulation cooperatively?")) return;
    setActionError(null);
    mutationVersion.current += 1;
    try {
      const cancelled = await api.cancel(runId);
      mutationVersion.current += 1;
      setRun(cancelled);
    } catch (reason: unknown) {
      mutationVersion.current += 1;
      setActionError(reason);
      resync(reason);
    }
  };

  if (error && !run) {
    return <><button className="back-button" onClick={onBack}>← Simulations</button><ErrorState error={error} /></>;
  }
  if (!run) return <LoadingState />;

  // Without risk:read the Risk tab would only ever show an empty card; the approval tab needs the review evidence (remediation:read) unless the caller can decide.
  const visibleTabs = tabs.filter((item) => {
    if (item.key === "risk") return canReadRisk;
    if (item.key === "approval") return canApprove || canRead("remediation:read");
    const needed = tabPermission[item.key];
    return needed === undefined || canRead(needed);
  });
  const onTabKey = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (step === 0) return;
    event.preventDefault();
    const next = visibleTabs[(index + step + visibleTabs.length) % visibleTabs.length].key;
    setTab(next);
    document.getElementById(`tab-${next}`)?.focus();
  };
  const cancellable = ["created", "running", "waiting_approval", "resuming"].includes(run.status);
  return <>
    <button className="back-button" onClick={onBack}>← Simulations</button>
    <section className="detail-hero">
      <div>
        <span className="eyebrow">SIMULATION RUN</span>
        <h2><code>{run.run_id}</code></h2>
        <p>{run.scenario_id} · created by <code>{run.created_by}</code></p>
      </div>
      <div>
        <StatusBadge status={run.status} />
        {canCancel && cancellable
          ? <button className="danger-button" onClick={() => void cancel()}>Cancel simulation</button>
          : null}
      </div>
    </section>
    {error ? <ErrorState error={error} /> : null}
    {actionError ? <ErrorState error={actionError} /> : null}
    <div className="tabs" role="tablist" aria-label="Simulation detail">
      {visibleTabs.map((item, index) => <button key={item.key} id={`tab-${item.key}`} className={tab === item.key ? "tab active" : "tab"} onClick={() => setTab(item.key)} onKeyDown={(event) => onTabKey(event, index)} role="tab" aria-selected={tab === item.key} aria-controls="detail-tabpanel" tabIndex={tab === item.key ? 0 : -1}>{item.label}</button>)}
    </div>
    <div id="detail-tabpanel" role="tabpanel" aria-labelledby={`tab-${tab}`}><Panel>
      {tab === "overview"
        ? <Overview run={run} events={events} />
        : tab === "risk"
          ? riskError ? <ErrorState error={riskError} /> : <RiskCard before={risk?.risk_before ?? null} after={risk?.risk_after ?? null} />
          : tab === "exposure"
            ? <ExposurePanel key={run.status} api={api} runId={runId} />
          : tab === "approval"
            ? <Approval api={api} run={run} canApprove={canApprove} onStepUp={onStepUp} error={actionError} onDecision={decide} />
            : <ResultPanel key={run.status} api={api} runId={runId} section={tab} />}
    </Panel></div>
  </>;
}

function Overview({
  run,
  events,
}: {
  readonly run: SimulationRun;
  readonly events: readonly SimulationLifecycleEvent[];
}) {
  const lifecycle: readonly SimulationStatus[] = [
    "created",
    "running",
    "waiting_approval",
    "resuming",
    "succeeded",
  ];
  return <div className="overview-grid">
    <div className="lifecycle">
      <span className="eyebrow">LIFECYCLE</span>
      {events.length > 0
        ? events.map((event) => <div key={event.event_id} className="life-step"><i />{event.event_type.replace("simulation.", "")} · {formatTimestamp(event.timestamp)}</div>)
        : lifecycle.map((step) => <div key={step} className={step === run.status ? "life-step current" : "life-step"}><i />{step.replace("_", " ")}</div>)}
    </div>
    <dl className="metadata">
      <div><dt>Scenario</dt><dd>{run.scenario_id}</dd></div>
      <div><dt>Created</dt><dd>{formatTimestamp(run.created_at)}</dd></div>
      <div><dt>Updated</dt><dd>{formatTimestamp(run.updated_at)}</dd></div>
      <div><dt>Graph version</dt><dd><code>{run.graph_version}</code></dd></div>
      <div><dt>Workflow</dt><dd><code>{run.workflow_version}</code></dd></div>
      <div><dt>Verification</dt><dd>{run.verification_status}</dd></div>
      <div><dt>Artifacts</dt><dd>{run.artifacts.length}</dd></div>
      <div><dt>Error code</dt><dd>{run.error_code ?? "None"}</dd></div>
      <div><dt>Cancellation</dt><dd>{run.cancellation_requested ? "Requested" : "Not requested"}</dd></div>
    </dl>
  </div>;
}

function Approval({
  api,
  run,
  canApprove,
  onStepUp,
  error,
  onDecision,
}: {
  readonly api: SimulationApi;
  readonly run: SimulationRun;
  readonly canApprove: boolean;
  readonly onStepUp?: () => void;
  readonly error: unknown;
  readonly onDecision: (decision: "approved" | "rejected", reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState(() => loadReasonDraft(run.run_id));
  const [review, setReview] = useState<SimulationReview | null>(null);
  const [reviewError, setReviewError] = useState<unknown>(null);
  const [submitting, setSubmitting] = useState(false);
  const pending = run.status === "waiting_approval" && run.approval_status === "pending";
  // Decided (or no longer pending): the kept draft is spent.
  useEffect(() => { if (!pending) saveReasonDraft(run.run_id, ""); }, [pending, run.run_id]);
  useEffect(() => {
    let active = true;
    if (!run.review_ready) return () => { active = false; };
    void api.review(run.run_id)
      .then((value) => {
        if (active) {
          setReview(value);
          setReviewError(null);
        }
      })
      .catch((failure: unknown) => {
        if (active) setReviewError(failure);
      });
    return () => { active = false; };
  }, [api, run.review_ready, run.run_id]);
  // Block a second click while the first decision is in flight (a double submit would hit the approval gate twice).
  const submit = async (decision: "approved" | "rejected"): Promise<void> => {
    setSubmitting(true);
    try { await onDecision(decision, reason.trim()); } finally { setSubmitting(false); }
  };
  const reasonOk = !submitting && reason.trim().length >= 10;
  // The backend only gates approval on the pre-approval/review; rejecting stays possible when it is blocked or the review is not ready.
  const approveReady = reasonOk && review?.automated_preapproval.status === "recommended_for_human_approval";
  const rejectReady = reasonOk;
  return <div className="approval">
    <span className="proposal-label">SIMULATED REMEDIATION · HUMAN REVIEW GATE</span>
    <h3>{run.approval_status}</h3>
    <p>Review the generated countermeasure and its simulated effect. Approval cannot apply, deploy, or modify infrastructure.</p>
    {reviewError ? <ErrorState error={reviewError} /> : null}
    {run.review_ready && review === null && !reviewError ? <LoadingState /> : null}
    {review ? <div className="review-package">
      <p><strong>Automated pre-approval: {review.automated_preapproval.status.replaceAll("_", " ")}</strong></p>
      <p>{review.automated_preapproval.summary}</p>
      <dl className="metadata">
        <div><dt>Action</dt><dd>{review.remediation.action}</dd></div>
        <div><dt>Relationship</dt><dd>{review.remediation.relationship_type}</dd></div>
        <div><dt>Risk</dt><dd>{review.verification_preview.risk_before} → {review.verification_preview.risk_after}</dd></div>
        <div><dt>Path result</dt><dd>{review.verification_preview.paths_removed} removed · {review.verification_preview.remaining_paths} remaining</dd></div>
        <div><dt>Candidate file</dt><dd><code>{review.remediation_artifact.file_path}</code></dd></div>
        <div><dt>SHA-256</dt><dd><code>{review.remediation_artifact.content_sha256}</code></dd></div>
      </dl>
      <p>{review.remediation_artifact.summary}</p>
      <pre>{review.remediation_artifact.content}</pre>
    </div> : null}
    {run.approval_timestamp ? <p>Decision recorded {formatTimestamp(run.approval_timestamp)}.</p> : null}
    {run.approval_reason ? <p>Reviewer rationale: {run.approval_reason}</p> : null}
    {error ? <ErrorState error={error} /> : null}
    {pending && canApprove
      ? <>
        <label className="review-reason">Cybersecurity review rationale
          <textarea value={reason} minLength={10} maxLength={512} onChange={(event) => { setReason(event.target.value); saveReasonDraft(run.run_id, event.target.value); }} placeholder="Explain why this countermeasure should be approved or rejected." />
        </label>
        {onStepUp && error instanceof ApiClientError && error.code === "MFA_REQUIRED"
          ? <p><button className="secondary-button" onClick={onStepUp}>Sign in again with MFA</button></p>
          : null}
        <div className="decision-actions">
          <button className="primary-button" disabled={!approveReady} onClick={() => void submit("approved")}>Approve simulated workflow</button>
          <button className="danger-button" disabled={!rejectReady} onClick={() => void submit("rejected")}>Reject proposal</button>
        </div>
      </>
      : <p className="permission-note">{pending ? "Your verified identity cannot approve this workflow." : "No pending approval is available for this run."}</p>}
  </div>;
}

function pollInterval(): number {
  const configured = Number(import.meta.env.VITE_POLL_INTERVAL_MS ?? 10_000);
  return Number.isFinite(configured) ? Math.max(3_000, configured) : 10_000;
}
