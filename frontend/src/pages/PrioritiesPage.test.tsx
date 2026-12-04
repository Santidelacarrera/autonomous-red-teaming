import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { PrioritiesReport, PriorityItem } from "../api/types";
import { barWidth, feedHealth, riskBand } from "../utils/priorities";
import { ExposureResult, PrioritiesPage, PrioritiesView } from "./PrioritiesPage";

const item = (overrides: Partial<PriorityItem> = {}): PriorityItem => ({
  vulnerability_id: "11111111-1111-4111-8111-111111111111", cve_id: "CVE-2021-44228", title: "Log4Shell", asset_id: "a", asset_name: "payments-api",
  status: "detected", evidence_refs: [], cvss: 10, exploitability: 91.5, business_impact: 75, attack_path: 62, risk: 66.2, remediation_priority: 66.2,
  factors: [{ name: "kev", value: 1, weight: 0.3, detail: "listed in CISA KEV" }, { name: "epss", value: 0.97, weight: 0.25, detail: "EPSS 0.970 (p99%)" }],
  missing_factors: ["mitigation_cost"], explanation: "CVE-2021-44228 on payments-api risk 66.2 = exploitability 91.5 x (impact 75 / attack-path 62).", ...overrides,
});

const report = (overrides: Partial<PrioritiesReport> = {}): PrioritiesReport => ({
  data_source: "tenant-inventory", assets: 12, relationships: 20, findings: 3,
  attack_path_basis: "route mass through the asset", attack_path_lower_bound: false,
  intel: { available: true, status: { configured: true,
    kev: { configured: true, loaded: true, entries: 1779, published: "2026-11-10", age_days: 0, error: null },
    epss: { configured: true, loaded: true, entries: 402773, published: "2026-11-01", age_days: 9, error: null } } },
  items: [item(), item({ vulnerability_id: "22222222-2222-4222-8222-222222222222", cve_id: null, title: "Weak TLS", asset_name: "legacy-vpn", risk: 12, status: "confirmed", evidence_refs: ["bas:run-1"] })],
  truncated: false, ...overrides,
});

describe("Remediation priorities", () => {
  afterEach(cleanup);

  it("ranks findings and explains the score and the unknowns on demand", () => {
    render(<PrioritiesView report={report()} />);
    expect(screen.getByText("Highest risk")).toBeTruthy();
    expect(screen.getAllByText("66.2", { selector: "strong, b" }).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: "CVE-2021-44228" }));
    expect(screen.getByText(/listed in CISA KEV/)).toBeTruthy();
    expect(screen.getByText("mitigation cost unknown")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Weak TLS" }));
    expect(screen.getByText(/Evidence: bas:run-1/)).toBeTruthy();
  });

  it("flags a stale feed instead of presenting old intelligence as current", () => {
    render(<PrioritiesView report={report()} />);
    expect(screen.getByText(/FIRST EPSS:/).textContent).toContain("stale");
    expect(screen.getByText(/CISA KEV:/).textContent).toContain("fresh");
  });

  it("says so when no intelligence is loaded", () => {
    render(<PrioritiesView report={report({ intel: { available: false, note: "No threat-intelligence feed is loaded: EPSS and KEV factors are excluded, not assumed." } })} />);
    expect(screen.getByRole("status").textContent).toContain("excluded, not assumed");
  });

  it("guides an empty inventory instead of showing a blank table", () => {
    render(<PrioritiesView report={report({ assets: 0, findings: 0, relationships: 0, items: [] })} />);
    expect(screen.getByText(/Your inventory is empty/)).toBeTruthy();
    expect(screen.getByText("N/A")).toBeTruthy();
  });

  it("reports an unconfigured deployment plainly", async () => {
    const api = { priorities: () => Promise.reject(new ApiClientError("x", 409, "RESULT_NOT_AVAILABLE", null)) } as unknown as SimulationApi;
    render(<PrioritiesPage api={api} />);
    await waitFor(() => expect(screen.getByText(/Inventory is not configured/)).toBeTruthy());
  });

  it("renders data loaded from the API", async () => {
    const api = { priorities: () => Promise.resolve(report()), inventoryExposure: () => Promise.resolve({ available: false, reason: "No protected target: flag at least one asset as a crown jewel.", data_source: "tenant-inventory" }) } as unknown as SimulationApi;
    render(<PrioritiesPage api={api} />);
    expect(await screen.findByText("Ranked findings")).toBeTruthy();
  });
});

describe("priority helpers", () => {
  it("clamps bars and bands risk", () => {
    expect(barWidth(150)).toBe("100%");
    expect(barWidth(-5)).toBe("0%");
    expect(barWidth(42)).toBe("42%");
    expect([70, 40, 20, 5].map(riskBand)).toEqual(["critical", "high", "medium", "low"]);
  });

  it("classifies feeds, including a rejected update that keeps serving the previous file", () => {
    const base = { configured: true, loaded: true, entries: 1, published: "2026-11-10", age_days: 0, error: null };
    expect(feedHealth(base)).toBe("fresh");
    expect(feedHealth({ ...base, age_days: 4 })).toBe("stale");
    expect(feedHealth({ ...base, error: "feed rejected: FeedError" })).toBe("error");
    expect(feedHealth({ ...base, loaded: false, error: null })).toBe("not-loaded");
    expect(feedHealth(undefined)).toBe("not-configured");
  });
});

describe("Tenant exposure", () => {
  afterEach(cleanup);

  it("explains why an analysis is unavailable instead of rendering an empty one", () => {
    render(<ExposureResult exposure={{ available: false, reason: "No internet entry point: add an asset of type 'internet'.", data_source: "tenant-inventory" }} />);
    expect(screen.getByRole("status").textContent).toContain("No internet entry point");
  });

  it("shows the plan message when attack-route analysis is not included", async () => {
    const api = { priorities: () => Promise.resolve(report()), inventoryExposure: () => Promise.reject(new ApiClientError("x", 402, "FEATURE_NOT_IN_PLAN", null)) } as unknown as SimulationApi;
    render(<PrioritiesPage api={api} />);
    expect(await screen.findByText(/does not include attack-route analysis/)).toBeTruthy();
  });

  it("does not call a quota exhaustion a missing plan feature", async () => {
    const api = { priorities: () => Promise.resolve(report()), inventoryExposure: () => Promise.reject(new ApiClientError("Quota exhausted", 402, "QUOTA_EXCEEDED", null)) } as unknown as SimulationApi;
    render(<PrioritiesPage api={api} />);
    expect(await screen.findAllByRole("alert")).not.toHaveLength(0);
    expect(screen.queryByText(/does not include attack-route analysis/)).toBeNull();
  });
});
