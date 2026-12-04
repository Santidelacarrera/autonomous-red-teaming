import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClientError } from "../api/client";
import type { OperationsApi, OperationsSummary, SecurityIncident } from "../api/operations";
import { OperationsOverview, OperationsPage } from "./OperationsPage";

const id = "00000000-0000-4000-8000-000000000001";
const summary: OperationsSummary = { events: 7, detections: 1, incidents: 1, active_incidents: 1, durable: true, evidence_basis: "Collector-attested observations, not confirmed compromise.", incident_status_counts: { open: 1, investigating: 0, resolved: 0, closed: 0 }, inventory: { assets: 3, findings: 1, relationships: 2 } };
const incident: SecurityIncident = { incident_id: id, asset_id: id, source: "edr-export", collector_id: "collector-opaque", severity: "high", title: "Insecure configuration observed", status: "open", assignee: null, version: 3, last_observed_at: "2026-12-03T12:00:00Z", detection_ids: [id], event_ids: [id], verification_event_id: null, timeline: [{ action: "rule_matched", actor: "collector-opaque", at: "2026-12-03T12:00:00Z", reason: "Source observed insecure public access.", evidence_event_id: id }], playbook_runs: [] };
function setup(overrides: Record<string, unknown> = {}) {
  const methods = {
    summary: vi.fn().mockResolvedValue(summary), incidents: vi.fn().mockResolvedValue({ items: [incident], limit: 25, offset: 0, total: 1 }),
    incident: vi.fn().mockResolvedValue(incident), evidence: vi.fn().mockResolvedValue({ events: [], detections: [], verification_candidates: [] }),
    update: vi.fn().mockResolvedValue({ ...incident, version: 4, status: "investigating" }),
    playbook: vi.fn().mockResolvedValue({ ...incident, version: 4 }),
    ingest: vi.fn().mockResolvedValue({ accepted: 1, duplicates: 0, detections_created: 1, incidents_created: 1 }),
    ...overrides,
  };
  return { methods, api: methods as unknown as OperationsApi };
}
afterEach(cleanup);

describe("Security operations", () => {
  it("renders actual inventory and event metrics with an explicit evidence qualification", async () => {
    const { api } = setup(); render(<OperationsOverview api={api} />);
    expect(await screen.findByText("Observed events")).toBeInTheDocument();
    expect(screen.getByText("7")).toBeInTheDocument();
    expect(screen.getByText(summary.evidence_basis)).toBeInTheDocument();
  });

  it("lets a viewer inspect attributable evidence without mutation controls", async () => {
    const { api } = setup(); render(<OperationsPage api={api} canIngest={false} canManage={false} canRun={false} />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    expect(await screen.findByRole("list", { name: "Incident timeline" })).toHaveTextContent("Source observed insecure public access");
    expect(screen.queryByText("Authorized telemetry intake")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save incident update" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run evidence triage" })).not.toBeInTheDocument();
  });

  it("reloads a CAS conflict without repeating the mutation", async () => {
    const { api, methods } = setup();
    methods.update.mockRejectedValue(new ApiClientError("Reload incident", 409, "EVIDENCE_CONFLICT", "request-1"));
    render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    await screen.findByLabelText("Incident update reason");
    fireEvent.change(screen.getByLabelText("Incident update reason"), { target: { value: "Assign to the incident response team." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("EVIDENCE_CONFLICT");
    await waitFor(() => expect(methods.incident).toHaveBeenCalledTimes(2));
    expect(methods.update).toHaveBeenCalledOnce();
    expect(methods.update).toHaveBeenCalledWith(id, expect.objectContaining({ expected_version: 3, status: "investigating" }));
  });

  it("requires verification evidence for resolution and binds investigations to the current version", async () => {
    const { api, methods } = setup(); render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    await screen.findByLabelText("Incident update reason");
    fireEvent.change(screen.getByLabelText("Next incident status"), { target: { value: "resolved" } });
    fireEvent.change(screen.getByLabelText("Incident update reason"), { target: { value: "We reviewed the later source evidence." } });
    expect(screen.getByRole("button", { name: "Save incident update" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Run evidence triage" }));
    await waitFor(() => expect(methods.playbook).toHaveBeenCalledExactlyOnceWith(id, 3, "incident-triage", false));
  });

  it("validates ingestion locally and never submits source text automatically", async () => {
    const { api, methods } = setup(); render(<OperationsPage api={api} canIngest canManage canRun />);
    await screen.findByRole("button", { name: incident.title });
    fireEvent.change(screen.getByLabelText("Telemetry event batch"), { target: { value: "[1,2]" } });
    fireEvent.click(screen.getByRole("button", { name: "Ingest observations" }));
    expect(await screen.findByText(/Enter a JSON event-batch/)).toBeInTheDocument();
    expect(methods.ingest).not.toHaveBeenCalled();
  });

  it("keeps the updated investigation visible while refreshing the incident counts", async () => {
    const { api, methods } = setup();
    render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    fireEvent.change(await screen.findByLabelText("Incident update reason"), { target: { value: "Assigned for investigation by the response team." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    await waitFor(() => expect(methods.summary).toHaveBeenCalledTimes(2));
    expect(await screen.findByText(/Status: investigating · version 4/)).toBeInTheDocument();
    expect(methods.incident).toHaveBeenCalledOnce();
  });

  it("offers real step-up sign-in after an MFA refusal without retrying the update", async () => {
    const onStepUp = vi.fn();
    const { api, methods } = setup({ update: vi.fn().mockRejectedValue(new ApiClientError("MFA required", 403, "MFA_REQUIRED", "r")) });
    render(<OperationsPage api={api} canIngest={false} canManage canRun onStepUp={onStepUp} />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    fireEvent.change(await screen.findByLabelText("Incident update reason"), { target: { value: "A source verification was reviewed by the operator." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    fireEvent.click(await screen.findByRole("button", { name: "Sign in again with MFA" }));
    expect(onStepUp).toHaveBeenCalledOnce();
    expect(methods.update).toHaveBeenCalledOnce();
  });

  it("shows not-configured honestly and never substitutes empty security totals", async () => {
    const { api } = setup({ summary: vi.fn().mockRejectedValue(new ApiClientError("not configured", 409, "OPERATIONS_NOT_CONFIGURED", "r")) });
    render(<OperationsPage api={api} canIngest={false} canManage={false} canRun={false} />);
    expect(await screen.findByText(/Security operations is not configured/)).toBeInTheDocument();
    expect(screen.queryByText("Observed events")).not.toBeInTheDocument();
  });
});
