import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { SimulationRun, SimulationStatus } from "../api/types";
import { SimulationDetailPage } from "./SimulationDetailPage";
import { shouldPollSimulation } from "./simulationPolling";

const baseRun: SimulationRun = {
  run_id: "12345678-1234-4234-9234-123456789abc",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  status: "created",
  scenario_id: "shadow-demo",
  graph_version: "shadow-fixture-v1",
  workflow_version: "worker-v1",
  created_by: "alice",
  request_id: "request-1",
  trace_id: null,
  risk_before: null,
  risk_after: null,
  blast_radius_before: null,
  blast_radius_after: null,
  approval_status: "pending",
  approval_timestamp: null,
  approval_actor: null,
  approval_reason: null,
  review_ready: false,
  verification_status: "not_run",
  artifacts: [],
  error_code: null,
  cancellation_requested: false,
  cancellation_requested_at: null,
  cancellation_actor: null,
};

function run(status: SimulationStatus, updates: Partial<SimulationRun> = {}): SimulationRun {
  return { ...baseRun, ...updates, status };
}

function apiFor(value: SimulationRun) {
  return {
    get: vi.fn().mockResolvedValue(value),
    risk: vi.fn().mockResolvedValue({ risk_before: 70, risk_after: 0, risk_delta: 70 }),
    decide: vi.fn().mockResolvedValue(run("resuming", { approval_status: "approved" })),
    review: vi.fn().mockResolvedValue({
      run_id: baseRun.run_id,
      generated_at: "2026-01-01T00:00:00Z",
      risk: { score: 70 },
      remediation: {
        action: "restrict_trust",
        relationship_type: "assumes_role",
        reason: "Break the simulated path.",
        expected_risk_reduction: 70,
      },
      remediation_artifact: {
        remediation_kind: "aws_iam_policy",
        file_path: "aws/iam-policies/candidate.json",
        content: "{\"Effect\":\"Deny\"}",
        summary: "Review-only IAM countermeasure.",
        idempotency_key: "a".repeat(64),
        content_sha256: "b".repeat(64),
      },
      verification_preview: {
        status: "verified",
        paths_removed: 1,
        remaining_paths: 0,
        risk_before: 70,
        risk_after: 0,
        risk_reduction: 70,
      },
      automated_preapproval: {
        status: "recommended_for_human_approval",
        evaluated_at: "2026-01-01T00:00:00Z",
        checks: {
          simulation_only: true,
          artifact_integrity_valid: true,
          verification_succeeded: true,
          risk_reduced: true,
          attack_path_removed: true,
        },
        summary: "Automated controls passed; human approval is still required.",
        requires_human_approval: true,
      },
    }),
    cancel: vi.fn().mockResolvedValue(run("cancelled", { cancellation_requested: true })),
    events: vi.fn().mockResolvedValue({ items: [] }),
    result: vi.fn().mockResolvedValue({ items: [{ path: "persisted" }] }),
  };
}

afterEach(() => { cleanup(); vi.useRealTimers(); sessionStorage.clear(); });

describe("SimulationDetailPage durable lifecycle", () => {
  it("polls CREATED, RUNNING, WAITING_APPROVAL and RESUMING only", () => {
    for (const status of ["created", "running", "waiting_approval", "resuming"] as const) expect(shouldPollSimulation(status)).toBe(true);
    for (const status of ["succeeded", "failed", "cancelled", "rejected", "completed"] as const) expect(shouldPollSimulation(status)).toBe(false);
  });

  it("polls an active run and stops after successful terminal state", async () => {
    vi.useFakeTimers();
    const api = apiFor(run("created"));
    api.get.mockResolvedValueOnce(run("created")).mockResolvedValueOnce(run("succeeded"));
    const view = render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(api.get).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(api.get).toHaveBeenCalledTimes(2);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(api.get).toHaveBeenCalledTimes(2);
    view.unmount();
  });

  it("does not show an up-front step-up banner", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: true }));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onStepUp={vi.fn()} onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    expect(await screen.findByRole("button", { name: "Approve simulated workflow" })).toBeInTheDocument();
    expect(screen.queryByText(/requires step-up sign-in/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Sign in again with MFA" })).toBeNull();
  });

  it("keeps the audit timeline and shows a risk failure only in the Risk tab", async () => {
    const api = apiFor(run("succeeded"));
    api.risk.mockRejectedValue(new ApiClientError("risk unavailable", 503, "UNAVAILABLE", null));
    api.events.mockResolvedValue({ items: [{ event_id: "e1", event_type: "simulation.created", timestamp: "2026-01-01T00:00:00Z" }] });
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove canReadAudit onBack={vi.fn()} />);
    expect(await screen.findByText(/created · /)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Risk" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });

  it("restores the approval rationale after a re-login and drops it once decided", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: true }));
    const props = { api: api as unknown as SimulationApi, runId: baseRun.run_id, canApprove: true, onBack: vi.fn() };
    const first = render(<SimulationDetailPage {...props} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    fireEvent.change(await screen.findByRole("textbox", { name: "Cybersecurity review rationale" }), { target: { value: "Typed before the session expired." } });
    first.unmount(); // a 401 replaces the app with the login page
    render(<SimulationDetailPage {...props} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    expect(await screen.findByDisplayValue("Typed before the session expired.")).toBeInTheDocument();
    expect(sessionStorage.length).toBe(1);
    api.get.mockResolvedValue(run("resuming", { approval_status: "approved" }));
    fireEvent.click(screen.getByRole("button", { name: "Approve simulated workflow" }));
    await waitFor(() => expect(sessionStorage.length).toBe(0));
  });

  it("shows approval controls only for a waiting authorized operator", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: true }));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    expect(await screen.findByText("Review-only IAM countermeasure.")).toBeInTheDocument();
    const approve = screen.getByRole("button", { name: "Approve simulated workflow" });
    expect(approve).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox", { name: "Cybersecurity review rationale" }), {
      target: { value: "Reviewed by the cybersecurity owner." },
    });
    expect(approve).toBeEnabled();
    fireEvent.click(approve);
    await waitFor(() => expect(api.decide).toHaveBeenCalledWith(
      baseRun.run_id,
      "approved",
      "Reviewed by the cybersecurity owner.",
    ));
  });

  it("loads persisted risk and selected result after SUCCEEDED", async () => {
    const api = apiFor(run("succeeded", { verification_status: "verified" }));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await waitFor(() => expect(api.risk).toHaveBeenCalledOnce());
    fireEvent.click(screen.getByRole("tab", { name: "Attack paths" }));
    await waitFor(() => expect(api.result).toHaveBeenCalledWith(baseRun.run_id, "attack-paths"));
    expect(await screen.findByText(/persisted/)).toBeInTheDocument();
  });

  it("renders a safe FAILED state and does not request result data", async () => {
    const api = apiFor(run("failed", { error_code: "WORKFLOW_EXECUTION_FAILED" }));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    expect(await screen.findByText("WORKFLOW_EXECUTION_FAILED")).toBeInTheDocument();
    expect(api.risk).not.toHaveBeenCalled();
    expect(api.result).not.toHaveBeenCalled();
  });

  it("confirms cooperative cancellation and renders CANCELLED", async () => {
    vi.spyOn(globalThis, "confirm").mockReturnValue(true);
    const api = apiFor(run("running"));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove canCancel onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("button", { name: "Cancel simulation" }));
    await waitFor(() => expect(api.cancel).toHaveBeenCalledWith(baseRun.run_id));
    expect(await screen.findByText("cancelled")).toBeInTheDocument();
  });

  it("moves between tabs with the arrow keys and keeps a single tab stop", async () => {
    const api = apiFor(run("created"));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    const overview = screen.getByRole("tab", { name: "Overview" });
    expect(overview).toHaveAttribute("tabindex", "0");
    expect(screen.getByRole("tab", { name: "Risk" })).toHaveAttribute("tabindex", "-1");
    expect(screen.getByRole("tabpanel")).toHaveAttribute("aria-labelledby", overview.id);
    fireEvent.keyDown(overview, { key: "ArrowRight" });
    const risk = screen.getByRole("tab", { name: "Risk" });
    expect(risk).toHaveAttribute("aria-selected", "true");
    expect(risk).toHaveFocus();
    fireEvent.keyDown(risk, { key: "ArrowLeft" });
    fireEvent.keyDown(screen.getByRole("tab", { name: "Overview" }), { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "Report" })).toHaveAttribute("aria-selected", "true");
  });

  it("ignores a late response for the previous run after the runId changes", async () => {
    const idB = "bbbbbbbb-1234-4234-9234-123456789abc";
    let resolveA: (value: SimulationRun) => void = () => undefined;
    const api = apiFor(run("created"));
    api.get.mockImplementation((id: string) => id === idB
      ? Promise.resolve(run("failed", { run_id: idB, error_code: "B_ERROR" }))
      : new Promise<SimulationRun>((resolve) => { resolveA = resolve; }));
    const view = render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    view.rerender(<SimulationDetailPage api={api as unknown as SimulationApi} runId={idB} canApprove onBack={vi.fn()} />);
    expect(await screen.findByText("B_ERROR")).toBeInTheDocument();
    await act(async () => { resolveA(run("created")); await Promise.resolve(); });
    expect(screen.getByText(idB)).toBeInTheDocument();
    expect(screen.queryByText(baseRun.run_id)).toBeNull();
  });

  it("sends an approval decision only once when the button is double-clicked", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: true }));
    let finish: (value: SimulationRun) => void = () => undefined;
    api.decide.mockImplementation(() => new Promise<SimulationRun>((resolve) => { finish = resolve; }));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    await screen.findByText("Review-only IAM countermeasure.");
    fireEvent.change(screen.getByRole("textbox", { name: "Cybersecurity review rationale" }), { target: { value: "Reviewed by the cybersecurity owner." } });
    const approve = screen.getByRole("button", { name: "Approve simulated workflow" });
    fireEvent.click(approve);
    fireEvent.click(approve);
    expect(api.decide).toHaveBeenCalledTimes(1);
    expect(approve).toBeDisabled();
    expect(screen.getByRole("button", { name: "Reject proposal" })).toBeDisabled();
    await act(async () => { finish(run("resuming", { approval_status: "approved" })); await Promise.resolve(); });
  });

  it("keeps Reject available when the pre-approval is blocked but disables Approve", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: true }));
    const review = await api.review();
    api.review.mockResolvedValue({ ...review, automated_preapproval: { ...review.automated_preapproval, status: "blocked" } });
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    await screen.findByText("Review-only IAM countermeasure.");
    fireEvent.change(screen.getByRole("textbox", { name: "Cybersecurity review rationale" }), { target: { value: "  Blocked by automated controls.  " } });
    expect(screen.getByRole("button", { name: "Approve simulated workflow" })).toBeDisabled();
    const reject = screen.getByRole("button", { name: "Reject proposal" });
    expect(reject).toBeEnabled();
    fireEvent.click(reject);
    await waitFor(() => expect(api.decide).toHaveBeenCalledWith(baseRun.run_id, "rejected", "Blocked by automated controls."));
  });

  it("allows Reject (trimmed reason of 10+ chars) when the review is not ready, never Approve", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: false }));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    const box = screen.getByRole("textbox", { name: "Cybersecurity review rationale" });
    fireEvent.change(box, { target: { value: "  too short  " } });
    expect(screen.getByRole("button", { name: "Reject proposal" })).toBeDisabled();
    fireEvent.change(box, { target: { value: "Review is not ready, rejecting." } });
    expect(screen.getByRole("button", { name: "Reject proposal" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Approve simulated workflow" })).toBeDisabled();
    expect(api.review).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Reject proposal" }));
    await waitFor(() => expect(api.decide).toHaveBeenCalledWith(baseRun.run_id, "rejected", "Review is not ready, rejecting."));
  });

  it("does not call api.risk or show an error without risk:read, and still loads audit events", async () => {
    const api = apiFor(run("succeeded", { verification_status: "verified" }));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove canReadAudit canReadRisk={false} onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    await waitFor(() => expect(api.events).toHaveBeenCalled());
    expect(api.risk).not.toHaveBeenCalled();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("tab", { name: "Risk" })).toBeNull();
  });

  it("refetches the result panel when the run changes status", async () => {
    vi.useFakeTimers();
    const api = apiFor(run("running"));
    api.get.mockResolvedValueOnce(run("running")).mockResolvedValue(run("succeeded", { verification_status: "verified" }));
    const view = render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    fireEvent.click(screen.getByRole("tab", { name: "Attack paths" }));
    await act(async () => { await Promise.resolve(); });
    const before = api.result.mock.calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(api.result.mock.calls.length).toBeGreaterThan(before);
    view.unmount();
  });

  it("ignores a poll GET that was in flight when the decision was sent", async () => {
    vi.useFakeTimers();
    try {
      const initial = run("waiting_approval", { review_ready: true });
      const api = apiFor(initial);
      let resolveStale: (value: SimulationRun) => void = () => undefined;
      const flush = () => act(async () => { await vi.advanceTimersByTimeAsync(0); });
      render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
      await flush();
      fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
      await flush();
      fireEvent.change(screen.getByRole("textbox", { name: "Cybersecurity review rationale" }), { target: { value: "Reviewed by the cybersecurity owner." } });
      // The next poll starts before the click and resolves after the decision.
      api.get.mockImplementationOnce(() => new Promise<SimulationRun>((resolve) => { resolveStale = resolve; }));
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
      fireEvent.click(screen.getByRole("button", { name: "Approve simulated workflow" }));
      await flush();
      expect(api.decide).toHaveBeenCalledOnce();
      await act(async () => { resolveStale(initial); await Promise.resolve(); });
      expect(screen.getByRole("heading", { name: "approved" })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Approve simulated workflow" })).toBeNull();
    } finally { vi.useRealTimers(); }
  });

  it("shows a curated message and refreshes the run when the approval expired (410)", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: true }));
    api.get.mockResolvedValueOnce(run("waiting_approval", { review_ready: true })).mockResolvedValue(run("rejected", { approval_status: "rejected", error_code: "APPROVAL_EXPIRED" }));
    api.decide.mockRejectedValue(new ApiClientError("expired", 410, "APPROVAL_EXPIRED", "req-410"));
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    await screen.findByText("Review-only IAM countermeasure.");
    fireEvent.change(screen.getByRole("textbox", { name: "Cybersecurity review rationale" }), { target: { value: "Reviewed by the cybersecurity owner." } });
    fireEvent.click(screen.getByRole("button", { name: "Approve simulated workflow" }));
    expect((await screen.findAllByText(/approval window expired.*\(APPROVAL_EXPIRED\)/)).length).toBeGreaterThan(0);
    await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Approve simulated workflow" })).toBeNull());
  });

  it("offers a step-up button only after the server answers MFA_REQUIRED", async () => {
    const api = apiFor(run("waiting_approval", { review_ready: true }));
    api.decide.mockRejectedValue(new ApiClientError("mfa", 403, "MFA_REQUIRED", null));
    const onStepUp = vi.fn();
    render(<SimulationDetailPage api={api as unknown as SimulationApi} runId={baseRun.run_id} canApprove onStepUp={onStepUp} onBack={vi.fn()} />);
    await screen.findByText(baseRun.run_id);
    fireEvent.click(screen.getByRole("tab", { name: "Approval" }));
    await screen.findByText("Review-only IAM countermeasure.");
    expect(screen.queryByRole("button", { name: "Sign in again with MFA" })).toBeNull();
    fireEvent.change(screen.getByRole("textbox", { name: "Cybersecurity review rationale" }), { target: { value: "Reviewed by the cybersecurity owner." } });
    fireEvent.click(screen.getByRole("button", { name: "Approve simulated workflow" }));
    fireEvent.click(await screen.findByRole("button", { name: "Sign in again with MFA" }));
    expect(onStepUp).toHaveBeenCalledOnce();
  });
});
