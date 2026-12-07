import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { ExposureReport } from "../api/types";
import { formatCost } from "../utils/exposure";
import { ExposurePanel } from "./ExposurePanel";

const report: ExposureReport = {
  data_source: "shadow-scenario-fixture",
  graph_version: "v1",
  methodology: "Edge weights are an ordinal ease index (not a probability of compromise).",
  routes_total: 2,
  routes_truncated: false,
  choke_points: [
    {
      rank: 1, kind: "node", label: "api-gateway", routes_total: 2, routes_interrupted: 2,
      risk_reduction: 1, residual_risk: 0, targets_isolated: ["central-db"], targets_still_reachable: [],
      alternative_routes_remaining: 0, betweenness: 0.4, betweenness_rank: 3,
      mitigation: { additional_infra_cost_usd: null, effort_minutes: null, source: "unknown" },
      explanation: "Fixing 'api-gateway' interrupts 2 of 2 attack routes.",
    },
    {
      rank: 2, kind: "edge", label: "app -[TRUSTS]-> db", routes_total: 2, routes_interrupted: 1,
      risk_reduction: 0.5, residual_risk: 0.5, targets_isolated: [], targets_still_reachable: ["central-db"],
      alternative_routes_remaining: 1, betweenness: 0, betweenness_rank: 9,
      mitigation: { additional_infra_cost_usd: "0", effort_minutes: 3, source: "operator-catalog" },
      explanation: "partial",
    },
  ],
  mitigation_plan: [{ label: "api-gateway", cumulative_risk_reduction: 1, routes_remaining: 0 }],
  min_cut: { feasible: true, size: 1, assets: ["api-gateway"] },
  single_points_of_failure: ["api-gateway"],
  unreachable_targets: [],
  dangerous_trusts: [],
  escalation_relationships: [],
  notes: ["No mitigation cost/time catalog supplied: cost and effort are UNKNOWN, not zero."],
};

const apiWith = (exposure: () => Promise<ExposureReport>) => ({ exposure }) as unknown as SimulationApi;

describe("ExposurePanel", () => {
  afterEach(cleanup);

  it("shows ranked choke points, labels the data source and never renders unknown cost as zero", async () => {
    render(<ExposurePanel api={apiWith(() => Promise.resolve(report))} runId="r1" />);
    expect(await screen.findByText("api-gateway", { selector: "strong" })).toBeTruthy();
    expect(screen.getByText(/SHADOW-SCENARIO-FIXTURE · SIMULATION ONLY/)).toBeTruthy();
    expect(screen.getByText(/not a probability of compromise/)).toBeTruthy();
    expect(screen.getByText("not available · not available")).toBeTruthy();
    expect(screen.getByText("$0 USD · 3 min")).toBeTruthy();
    expect(screen.getByText(/UNKNOWN, not zero/)).toBeTruthy();
    expect(screen.getByText("1 alt route(s)", { exact: false })).toBeTruthy();
  });

  it("formats cost honestly", () => {
    expect(formatCost(report.choke_points[0]!)).toBe("not available · not available");
  });

  it("renders a pending/permission error through the shared error state", async () => {
    const failing = () => Promise.reject(new ApiClientError("x", 403, "FORBIDDEN", "req-9"));
    render(<ExposurePanel api={apiWith(failing)} runId="r1" />);
    await waitFor(() => expect(screen.getByText(/do not have permission/)).toBeTruthy());
  });

  it("explains an empty result instead of inventing choke points", async () => {
    const empty = { ...report, routes_total: 0, choke_points: [], mitigation_plan: [], single_points_of_failure: [] };
    render(<ExposurePanel api={apiWith(() => Promise.resolve(empty))} runId="r1" />);
    expect(await screen.findByText(/No choke points/)).toBeTruthy();
  });

  it("says the ranking was skipped instead of claiming there are no choke points", async () => {
    const skipped = { ...report, routes_total: 5, choke_points: [], mitigation_plan: [], skipped: ["ranking"] };
    render(<ExposurePanel api={apiWith(() => Promise.resolve(skipped))} runId="r1" />);
    expect(await screen.findByText("Ranking skipped: graph above the analysis work budget")).toBeTruthy();
    expect(screen.queryByText(/No choke points/)).toBeNull();
    expect(screen.queryByText("no route to a protected target")).toBeNull();
    expect(screen.getByRole("status").textContent).toMatch(/Analyses skipped.*ranking/);
  });

  it("reports exposure as unknown, not all-clear, when the route search bound was hit before any route", async () => {
    const unknown = { ...report, routes_total: 0, routes_truncated: true, choke_points: [], mitigation_plan: [], single_points_of_failure: [], skipped: ["routes"] };
    render(<ExposurePanel api={apiWith(() => Promise.resolve(unknown))} runId="r1" />);
    expect((await screen.findAllByText(/Exposure unknown/)).length).toBeGreaterThan(0);
    expect(screen.queryByText(/no entry point reaches a protected target/)).toBeNull();
    expect(screen.queryByText(/no route to a protected target/)).toBeNull();
  });

  it("shows 'not computed' for skipped single points of failure and a dash for skipped betweenness", async () => {
    const skipped = { ...report, single_points_of_failure: [], skipped: ["betweenness", "single_points_of_failure"] };
    render(<ExposurePanel api={apiWith(() => Promise.resolve(skipped))} runId="r1" />);
    expect(await screen.findByText("not computed")).toBeTruthy();
    expect(screen.queryByText("#3")).toBeNull();
    expect(screen.getByRole("status").textContent).toMatch(/betweenness, single_points_of_failure/);
  });

  it("shows no skipped note and real values when nothing was skipped", async () => {
    render(<ExposurePanel api={apiWith(() => Promise.resolve(report))} runId="r1" />);
    expect(await screen.findByText("#3")).toBeTruthy();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it.each(["run", "api"])("immediately hides the prior report when the %s context changes", async (context) => {
    const pending = new Promise<ExposureReport>(() => {});
    const first = apiWith(vi.fn().mockResolvedValueOnce(report).mockReturnValue(pending));
    const second = apiWith(() => pending);
    const view = render(<ExposurePanel api={first} runId="r1" />);
    await screen.findByText("api-gateway", { selector: "strong" });
    view.rerender(<ExposurePanel api={context === "api" ? second : first} runId={context === "run" ? "r2" : "r1"} />);
    expect(screen.queryByText("api-gateway", { selector: "strong" })).not.toBeInTheDocument();
    view.rerender(<ExposurePanel api={first} runId="r1" />);
    expect(screen.queryByText("api-gateway", { selector: "strong" })).not.toBeInTheDocument();
  });

  it("ignores the previous run's late report after the current run finishes", async () => {
    let finish!: (value: ExposureReport) => void;
    const api = apiWith(vi.fn().mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }))
      .mockResolvedValue({ ...report, methodology: "Current run methodology" }));
    const view = render(<ExposurePanel api={api} runId="r1" />);
    await waitFor(() => expect(api.exposure).toHaveBeenCalledWith("r1"));
    view.rerender(<ExposurePanel api={api} runId="r2" />);
    await screen.findByText("Current run methodology");
    await act(async () => finish(report));
    expect(screen.getByText("Current run methodology")).toBeInTheDocument();
    expect(screen.queryByText(report.methodology)).not.toBeInTheDocument();
  });
});
