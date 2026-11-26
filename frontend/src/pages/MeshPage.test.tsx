import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeshAudit, MeshIncident } from "../api/types";
import { MeshView } from "./MeshPage";

const base: MeshIncident = {
  incident_id: "11111111-1111-1111-1111-111111111111", organization_id: "org-a", state: "AWAITING_APPROVAL",
  finding: { rule_id: "LAB-TLS", asset_id: "lab-1", certainty: "confirmed", evidence_ref: "abc" },
  analysis: { facts: ["tls_min_version is not '1.2'"], inferences: ["drift"], alternatives: ["do nothing"], confirmed: true },
  artifact: { sha256: "a".repeat(64), risk: 2, reversible: true, environment: "lab", rationale: "x", changes: [{ key: "tls_min_version", expected_old: "1.0", new_value: "1.2" }] },
  validation: { status: "PASSED", checks: { finding_fixed: true }, environment: "sandbox:in-memory-copy" },
  execution: null, verifications: [], history: [["AWAITING_APPROVAL", "human_approval_required"]],
};
const audit = (intact: boolean): MeshAudit => ({ intact, total: 12, events: [] });

afterEach(cleanup);

describe("MeshView", () => {
  it("shows approve/reject only to operators and only while awaiting approval", () => {
    const { rerender } = render(<MeshView incidents={[base]} audit={audit(true)} canOperate={false} onApprove={vi.fn()} onReject={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "LAB-TLS" }));
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
    rerender(<MeshView incidents={[base]} audit={audit(true)} canOperate onApprove={vi.fn()} onReject={vi.fn()} />);
    expect(screen.getByRole("button", { name: /Approve this exact patch/ })).toBeTruthy();
    rerender(<MeshView incidents={[{ ...base, state: "VERIFIED" }]} audit={audit(true)} canOperate onApprove={vi.fn()} onReject={vi.fn()} />);
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
  });

  it("approves the exact artifact the operator reviewed", () => {
    const onApprove = vi.fn(() => Promise.resolve());
    render(<MeshView incidents={[base]} audit={audit(true)} canOperate onApprove={onApprove} onReject={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "LAB-TLS" }));
    fireEvent.click(screen.getByRole("button", { name: /Approve this exact patch/ }));
    expect(onApprove).toHaveBeenCalledWith(base);
  });

  it("separates facts from inference and states what has not been applied", () => {
    render(<MeshView incidents={[base]} audit={audit(true)} canOperate onApprove={vi.fn()} onReject={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "LAB-TLS" }));
    expect(screen.getByText(/Inference \(not confirmed\)/)).toBeTruthy();
    expect(screen.getAllByText(/Nothing has been applied/).length).toBeGreaterThan(0);
  });

  it("warns loudly when the audit chain fails verification", () => {
    render(<MeshView incidents={[base]} audit={audit(false)} canOperate onApprove={vi.fn()} onReject={vi.fn()} />);
    expect(screen.getByRole("status").textContent).toMatch(/FAILED verification/);
  });

  it("lets operators close a blocked incident and nobody else", () => {
    const blocked = { ...base, state: "BLOCKED", artifact: null };
    const onClose = vi.fn(() => Promise.resolve());
    const { rerender } = render(<MeshView incidents={[blocked]} audit={audit(true)} canOperate onApprove={vi.fn()} onReject={vi.fn()} onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "LAB-TLS" }));
    fireEvent.click(screen.getByRole("button", { name: /Close incident/ }));
    expect(onClose).toHaveBeenCalledWith(blocked);
    rerender(<MeshView incidents={[blocked]} audit={audit(true)} canOperate={false} onApprove={vi.fn()} onReject={vi.fn()} onClose={onClose} />);
    expect(screen.queryByRole("button", { name: /Close incident/ })).toBeNull();
  });

  it("says when only the most recent incidents are shown", () => {
    render(<MeshView incidents={[base]} total={250} audit={audit(true)} canOperate={false} onApprove={vi.fn()} onReject={vi.fn()} />);
    expect(screen.getByText(/showing the 1 most recent/)).toBeTruthy();
  });

  it("offers the observation check only for verified incidents and only to operators", () => {
    const verified = { ...base, state: "VERIFIED" };
    const onMonitor = vi.fn(() => Promise.resolve());
    const { rerender } = render(<MeshView incidents={[verified]} audit={audit(true)} canOperate onApprove={vi.fn()} onReject={vi.fn()} onMonitor={onMonitor} />);
    fireEvent.click(screen.getByRole("button", { name: "LAB-TLS" }));
    fireEvent.click(screen.getByRole("button", { name: /Run observation check/ }));
    expect(onMonitor).toHaveBeenCalledWith(verified);
    rerender(<MeshView incidents={[verified]} audit={audit(true)} canOperate={false} onApprove={vi.fn()} onReject={vi.fn()} onMonitor={onMonitor} />);
    expect(screen.queryByRole("button", { name: /Run observation check/ })).toBeNull();
  });
});
