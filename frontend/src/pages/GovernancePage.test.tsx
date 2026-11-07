import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { BillingUsage, ComplianceReport } from "../api/types";
import { formatPrice, totalsByStatus } from "../utils/governance";
import { BillingPanel, BillingView, CompliancePanel, ComplianceView } from "./GovernancePage";

const report: ComplianceReport = {
  generated_at: "2026-11-07T12:00:00+00:00",
  data_source: "repository-artifacts+operator-attestations",
  test_results_supplied: false,
  test_evidence_without_execution_result: 12,
  summary: { "soc2-tsc": { evidence_available: 3, partial_evidence: 5, no_evidence: 1, out_of_platform_scope: 2 } },
  disclaimers: ["Evidence availability is not an audit opinion, attestation or certification."],
  controls: [
    { framework: "soc2-tsc", control_id: "CC6.7", title: "Protection of data in transmission", status: "partial_evidence", capabilities: ["transport-security"], gaps: ["edge-tls: operator attestation missing or stale"], note: "", evidence: [] },
    { framework: "soc2-tsc", control_id: "CC7.4", title: "Incident response", status: "out_of_platform_scope", capabilities: [], gaps: ["organizational evidence required"], note: "Needs an incident-response plan.", evidence: [] },
  ],
};

const usage: BillingUsage = {
  organization_id: "org-a",
  subscription: { plan_id: "tiny", status: "active" },
  period: { start: "2026-11-01T00:00:00+00:00", end: "2026-12-01T00:00:00+00:00" },
  usage: { simulation_run: { used: 2, limit: 2, remaining: 0 }, exposure_analysis: { used: 1, limit: null, remaining: null }, assets_monitored: { used: null, limit: 50, remaining: null } },
  features: [],
  invoice_preview: { amount: null, currency: "USD", interval: "monthly", basis: ["no price configured for this plan: amount is unknown, not zero"], note: "preview only: nothing was billed" },
  ledger_durable: false,
};

const api = (overrides: Partial<Record<"complianceReport" | "billingUsage", () => Promise<unknown>>>) => overrides as unknown as SimulationApi;

describe("Governance", () => {
  afterEach(cleanup);

  it("states evidence availability with disclaimers, never a compliance verdict", async () => {
    render(<CompliancePanel api={api({ complianceReport: () => Promise.resolve(report) })} />);
    expect(await screen.findByText(/not an audit opinion/)).toBeTruthy();
    expect(screen.getByText(/12 test artifact\(s\) show the test exists, not that it passed/)).toBeTruthy();
    expect(screen.getByText("partial evidence")).toBeTruthy();
    expect(screen.getByText("out of platform scope")).toBeTruthy();
    expect(screen.queryByText(/compliant/i)).toBeNull();
  });

  it("sums statuses across frameworks", () => {
    expect(totalsByStatus(report.summary)).toEqual({ evidence_available: 3, partial_evidence: 5, no_evidence: 1, out_of_platform_scope: 2 });
    render(<ComplianceView report={report} />);
    expect(screen.getAllByText("1 gap(s)", { selector: "summary" })).toHaveLength(2);
  });

  it("shows an unconfigured price as not configured, never zero, and warns the ledger is volatile", () => {
    expect(formatPrice(null, "USD")).toBe("unknown");
    expect(formatPrice("299.00", "USD", "monthly")).toBe("299.00 USD / month");
    expect(formatPrice("2870.40", "USD", "annual")).toBe("2870.40 USD / year");
    render(<BillingView usage={usage} />);
    expect(screen.getByText("unknown")).toBeTruthy();
    expect(screen.getByText("not measured")).toBeTruthy();
    expect(screen.getByText(/unknown, not zero/)).toBeTruthy();
    expect(screen.getByText(/lost on restart/)).toBeTruthy();
    expect(screen.getAllByText("unlimited").length).toBeGreaterThan(0);
  });

  it("says when a capability is not configured instead of pretending a worker is pending", async () => {
    const unconfigured = () => Promise.reject(new ApiClientError("x", 409, "RESULT_NOT_AVAILABLE", "r1"));
    render(<BillingPanel api={api({ billingUsage: unconfigured })} />);
    await waitFor(() => expect(screen.getByText(/Billing is not configured on this deployment/)).toBeTruthy());
  });

  it("renders a subscription-less organization honestly", () => {
    render(<BillingView usage={{ organization_id: "x", subscription: null, note: "No subscription: every metered action is denied." }} />);
    expect(screen.getByText(/every metered action is denied/)).toBeTruthy();
  });
});
