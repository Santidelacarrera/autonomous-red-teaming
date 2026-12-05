import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClientError } from "../api/client";
import type { OperationsApi, OperationsSummary, SecurityIncident } from "../api/operations";
import { OperationsOverview, OperationsPage } from "./OperationsPage";

const id = "00000000-0000-4000-8000-000000000001";
const summary: OperationsSummary = { events: 7, detections: 1, incidents: 1, active_incidents: 1, durable: true, evidence_basis: "Collector-attested observations, not confirmed compromise.", incident_status_counts: { open: 1, investigating: 0, resolved: 0, closed: 0 }, inventory: { assets: 3, findings: 1, relationships: 2 } };
const incident: SecurityIncident = { incident_id: id, asset_id: id, source: "edr-export", collector_id: "collector-opaque", severity: "high", title: "Insecure configuration observed", status: "open", assignee: null, version: 3, last_observed_at: "2026-12-03T12:00:00Z", detection_ids: [id], event_ids: [id], verification_event_id: null, timeline: [{ action: "rule_matched", actor: "collector-opaque", at: "2026-12-03T12:00:00Z", reason: "Source observed insecure public access.", evidence_event_id: id }], playbook_runs: [] };
const verificationId = "00000000-0000-4000-8000-000000000002";
const proof = { event: { event_id: verificationId, asset_id: id, source: "edr-export", occurred_at: "2026-12-03T13:00:00Z", category: "verification", outcome: "success", severity: "high", subject: null, control: "public_access", configuration_state: null, vulnerability_id: null, evidence_refs: ["audit://verification/42"] }, collector_id: "collector-opaque", received_at: "2026-12-03T13:01:00Z", content_sha256: "a".repeat(64) };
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

  it.each(["bytes", "replay IDs"])("warns at 80 percent of the %s limit using reported usage and operator guidance", async (limit) => {
    const storage = { retained_bytes: (limit === "bytes" ? 16 : 2) * 1_048_576, retained_byte_limit: 20 * 1_048_576, replay_ids: limit === "replay IDs" ? 400_000 : 7, replay_id_limit: 500_000 };
    const { api } = setup({ summary: vi.fn().mockResolvedValue({ ...summary, storage }) });
    render(<OperationsOverview api={api} />);
    const usage = await screen.findByRole("region", { name: "Security evidence storage" });
    expect(usage).toHaveTextContent(`${limit === "bytes" ? "16.00" : "2.00"} / 20.00 MiB`);
    expect(usage).toHaveTextContent(`${storage.replay_ids.toLocaleString("en-US")} / 500,000`);
    expect(screen.getByRole("status")).toHaveTextContent("at or above 80%");
    expect(usage).toHaveTextContent("separate operator maintenance task");
    expect(screen.queryByRole("button", { name: /archive|delete|prune/i })).not.toBeInTheDocument();
  });

  it("keeps older summaries usable without inventing zero storage usage", async () => {
    const { api } = setup(); render(<OperationsOverview api={api} />);
    expect(await screen.findByText("Observed events")).toBeInTheDocument();
    expect(screen.getByText("Security evidence storage usage is unavailable from this deployment.")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Security evidence storage" })).not.toBeInTheDocument();
    expect(screen.queryByText(/0\.00.*MiB/)).not.toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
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
    await waitFor(() => expect(methods.evidence).toHaveBeenCalledTimes(2));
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
    fireEvent.click(screen.getByRole("button", { name: "Advanced JSON batch" }));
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

  it("removes stale incident actions immediately when refresh starts before its reads finish", async () => {
    let finish: ((value: OperationsSummary) => void) | undefined;
    const pending = new Promise<OperationsSummary>((resolve) => { finish = resolve; });
    const { api, methods } = setup({ summary: vi.fn().mockResolvedValueOnce(summary).mockImplementationOnce(() => pending) });
    render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    const oldAction = await screen.findByRole("button", { name: incident.title });
    fireEvent.click(screen.getByRole("button", { name: "Refresh operations" }));
    expect(screen.queryByRole("button", { name: incident.title })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh operations" })).toBeDisabled();
    fireEvent.click(oldAction);
    expect(methods.incident).not.toHaveBeenCalled();
    finish!(summary);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    await waitFor(() => expect(methods.incident).toHaveBeenCalledExactlyOnceWith(id));
  });

  it("keeps the investigation readable but blocks mutations while post-update summary refresh owns admission", async () => {
    let finish: ((value: OperationsSummary) => void) | undefined;
    const pending = new Promise<OperationsSummary>((resolve) => { finish = resolve; });
    const { api, methods } = setup({ summary: vi.fn().mockResolvedValueOnce(summary).mockImplementationOnce(() => pending) });
    render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    fireEvent.change(await screen.findByLabelText("Incident update reason"), { target: { value: "Keep this investigation open while refreshing its metrics." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    await waitFor(() => expect(methods.summary).toHaveBeenCalledTimes(2));
    expect(screen.getByText(/Status: investigating/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run evidence triage" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save incident update" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Run evidence triage" }));
    expect(methods.playbook).not.toHaveBeenCalled();
    finish!(summary);
    await waitFor(() => expect(screen.getByRole("button", { name: "Run evidence triage" })).toBeEnabled());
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

  it("guides an empty viewer through first use without offering administrative intake", async () => {
    const { api } = setup({ summary: vi.fn().mockResolvedValue({ ...summary, events: 0, inventory: { assets: 0, findings: 0, relationships: 0 } }), incidents: vi.fn().mockResolvedValue({ items: [], total: 0, limit: 25, offset: 0 }) });
    render(<OperationsPage api={api} canIngest={false} canManage={false} canRun={false} />);
    expect(await screen.findByRole("list", { name: "First investigation steps" })).toHaveTextContent("Ask an administrator or an authorized collector");
    expect(screen.getByRole("link", { name: "Open inventory and priorities" })).toHaveAttribute("href", "#/priorities");
    expect(screen.getByText(/No observations is a data gap/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Prepare observation preview" })).not.toBeInTheDocument();
  });

  it("lets an operator review linked references and choose verification without submitting a resolution automatically", async () => {
    const { api, methods } = setup({ evidence: vi.fn().mockResolvedValue({ events: [proof], detections: [], verification_candidates: [proof] }), update: vi.fn().mockResolvedValue({ ...incident, status: "resolved", version: 4 }) });
    render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    const selector = await screen.findByLabelText("Retained verification observation");
    expect(screen.getByRole("list", { name: `Evidence references for ${verificationId}`, hidden: true })).toHaveTextContent("audit://verification/42");
    fireEvent.change(selector, { target: { value: verificationId } });
    expect(methods.update).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("Next incident status"), { target: { value: "resolved" } });
    fireEvent.change(screen.getByLabelText("Incident update reason"), { target: { value: "The same source reported successful later verification." } });
    expect(screen.getByLabelText("Verification event UUID")).toHaveValue(verificationId);
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    await waitFor(() => expect(methods.update).toHaveBeenCalledExactlyOnceWith(id, expect.objectContaining({ verification_event_id: verificationId, expected_version: 3, status: "resolved" })));
    await waitFor(() => expect(methods.evidence).toHaveBeenCalledTimes(2));
  });

  it("retains a successful update but blocks further actions if the latest evidence refresh fails", async () => {
    const evidence = vi.fn().mockResolvedValueOnce({ events: [], detections: [], verification_candidates: [] }).mockRejectedValueOnce(new Error("Evidence unavailable"));
    const { api, methods } = setup({ evidence }); render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    fireEvent.change(await screen.findByLabelText("Incident update reason"), { target: { value: "Assigned for review by the response team." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    expect(await screen.findByText(/The incident update was recorded/)).toBeInTheDocument();
    expect(screen.getByText(/Status: investigating/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save incident update" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Run evidence triage" })).toBeDisabled();
    expect(methods.update).toHaveBeenCalledOnce();
  });

  it("blocks stale decisions when both the update conflicts and current evidence cannot be reloaded", async () => {
    const { api, methods } = setup({ update: vi.fn().mockRejectedValue(new ApiClientError("Reload incident", 409, "EVIDENCE_CONFLICT", "r")), incident: vi.fn().mockResolvedValueOnce(incident).mockRejectedValueOnce(new Error("Current incident unavailable")) });
    render(<OperationsPage api={api} canIngest={false} canManage canRun />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    fireEvent.change(await screen.findByLabelText("Incident update reason"), { target: { value: "Assigned for review by the response team." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    expect(await screen.findByText(/The incident changed elsewhere/)).toBeInTheDocument();
    expect(screen.queryByText(/The incident update was recorded/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run evidence triage" })).toBeDisabled(); expect(methods.update).toHaveBeenCalledOnce();
  });

  it("opens an incident selected by its route even when it is outside the current list page", async () => {
    const onSelectIncident = vi.fn();
    const { api, methods } = setup({ incidents: vi.fn().mockResolvedValue({ items: [], total: 0, limit: 25, offset: 0 }) });
    render(<OperationsPage api={api} canIngest={false} canManage={false} canRun={false} selectedIncidentId={id} onSelectIncident={onSelectIncident} />);
    expect(await screen.findByRole("list", { name: "Incident timeline" })).toHaveTextContent("Source observed insecure public access");
    expect(methods.incident).toHaveBeenCalledExactlyOnceWith(id);
    fireEvent.click(screen.getByRole("button", { name: "Back to incident list" }));
    expect(onSelectIncident).toHaveBeenCalledExactlyOnceWith(null);
  });

  it("discards a previous route's late incident before requesting its evidence", async () => {
    const otherId = "00000000-0000-4000-8000-000000000099";
    let finish!: (value: SecurityIncident) => void;
    const { api, methods } = setup({ incident: vi.fn().mockImplementation((requested: string) => requested === id
      ? new Promise<SecurityIncident>((resolve) => { finish = resolve; })
      : Promise.resolve({ ...incident, incident_id: otherId, title: "Current routed investigation" })) });
    const { rerender } = render(<OperationsPage api={api} canIngest={false} canManage={false} canRun={false} selectedIncidentId={id} />);
    await waitFor(() => expect(methods.incident).toHaveBeenCalledWith(id));
    rerender(<OperationsPage api={api} canIngest={false} canManage={false} canRun={false} selectedIncidentId={otherId} />);
    await screen.findByRole("heading", { name: "Current routed investigation" });
    finish(incident);
    await waitFor(() => expect(methods.evidence).toHaveBeenCalledExactlyOnceWith(otherId));
    expect(screen.queryByRole("heading", { name: incident.title })).not.toBeInTheDocument();
  });

  it("returns to the last valid page when closing the last resolved case on a filtered page", async () => {
    let closed = false;
    const resolved = { ...incident, status: "resolved" as const, verification_event_id: verificationId };
    const firstPage = Array.from({ length: 25 }, (_, index) => ({ ...resolved,
      incident_id: `11111111-0000-4000-8000-${String(index + 1).padStart(12, "0")}`, title: `Earlier case ${index + 1}` }));
    const { api, methods } = setup({
      incidents: vi.fn().mockImplementation((_status: unknown, offset = 0) => Promise.resolve({ items: offset === 0 ? firstPage : closed ? [] : [resolved], total: closed ? 25 : 26, limit: 25, offset })),
      incident: vi.fn().mockResolvedValue(resolved),
      update: vi.fn().mockImplementation(() => { closed = true; return Promise.resolve({ ...resolved, status: "closed", version: 4 }); }),
    });
    render(<OperationsPage api={api} canIngest={false} canManage canRun={false} />);
    await screen.findByRole("button", { name: "Earlier case 1" });
    fireEvent.change(screen.getByLabelText("Incident status filter"), { target: { value: "resolved" } });
    await waitFor(() => expect(methods.incidents).toHaveBeenLastCalledWith("resolved", 0));
    fireEvent.click(await screen.findByRole("button", { name: "Next incidents" }));
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    fireEvent.change(await screen.findByLabelText("Incident update reason"), { target: { value: "Closing the later verified synthetic investigation." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    expect(await screen.findByText(/Status: closed/)).toBeInTheDocument();
    await waitFor(() => expect(methods.incidents).toHaveBeenLastCalledWith("resolved", 0));
    expect(await screen.findByRole("button", { name: "Earlier case 1" })).toBeInTheDocument();
    expect(screen.getByText("0–25 of 25")).toBeInTheDocument();
    expect(methods.update).toHaveBeenCalledOnce();
  });

  it("lets an operator renew resolved verification after a stale close is refused, without retrying either mutation", async () => {
    const newId = "00000000-0000-4000-8000-000000000003";
    const resolved = { ...incident, status: "resolved" as const, verification_event_id: verificationId };
    const newer = { ...proof, event: { ...proof.event, event_id: newId, occurred_at: "2026-12-03T14:00:00Z" } };
    const evidence = vi.fn().mockResolvedValueOnce({ events: [proof], detections: [], verification_candidates: [] })
      .mockResolvedValue({ events: [proof, newer], detections: [], verification_candidates: [newer] });
    const { api, methods } = setup({ incident: vi.fn().mockResolvedValue(resolved), evidence,
      update: vi.fn().mockRejectedValueOnce(new ApiClientError("Verification was invalidated by later source evidence", 409, "INCIDENT_STATE", "r"))
        .mockResolvedValue({ ...resolved, verification_event_id: newId, version: 4 }),
    });
    render(<OperationsPage api={api} canIngest={false} canManage canRun={false} />);
    fireEvent.click(await screen.findByRole("button", { name: incident.title }));
    fireEvent.change(await screen.findByLabelText("Incident update reason"), { target: { value: "Close after reviewing the recorded verification." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    await waitFor(() => expect(methods.evidence).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save incident update" })).toBeEnabled());
    expect(methods.update).toHaveBeenCalledOnce();
    fireEvent.change(screen.getByLabelText("Next incident status"), { target: { value: "resolved" } });
    expect(screen.getByRole("option", { name: "Renew verification" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Verification event UUID"), { target: { value: verificationId } });
    expect(screen.getByRole("button", { name: "Save incident update" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Retained verification observation"), { target: { value: newId } });
    fireEvent.change(screen.getByLabelText("Incident update reason"), { target: { value: "Reviewed the newer verification from the original collector." } });
    fireEvent.click(screen.getByRole("button", { name: "Save incident update" }));
    await waitFor(() => expect(methods.update).toHaveBeenCalledTimes(2));
    expect(methods.update.mock.calls[1]).toEqual([id, expect.objectContaining({ status: "resolved", expected_version: 3, verification_event_id: newId })]);
  });
});
