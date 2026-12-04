import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import type { Page, SimulationRun, SimulationSummary } from "../api/types";
import { makeRun } from "../test/fixtures";
import { DashboardPage } from "./DashboardPage";

const props = { loading: false, error: null, onSelect: vi.fn(), onViewAll: vi.fn(), onCreate: vi.fn(), canCreate: true };
const id = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
const page = (items: SimulationRun[]): Page<SimulationRun> => ({ items, limit: 20, offset: 40 });
const metric = (label: string) => screen.getByText(label).closest("section") as HTMLElement;

afterEach(cleanup);

describe("DashboardPage", () => {
  const summary: SimulationSummary = {
    data_source: "tenant-simulation-store", generated_at: "2026-12-03T12:00:00Z", total: 150,
    active: 25, waiting_approval: 5, completed: 120, failed: 5, risk_assessed: 130,
    verified_comparisons: 100, average_risk_before: 60, average_risk_after: 20, average_risk_reduction: 40,
    status_counts: { created: 10, running: 10, waiting_approval: 5, resuming: 0, succeeded: 120, completed: 0, failed: 5, rejected: 0, cancelled: 0 },
  };

  it("uses complete tenant totals independently of the loaded page and labels modeled outcomes", async () => {
    const api = { summary: vi.fn().mockResolvedValue(summary) } as unknown as SimulationApi;
    render(<DashboardPage {...props} api={api} page={page([makeRun()])} />);
    await screen.findByText("Organization runs");
    expect(within(metric("Organization runs")).getByText("150")).toBeInTheDocument();
    expect(within(metric("Active")).getByText("25")).toBeInTheDocument();
    expect(screen.getByText("5 waiting for human approval")).toBeInTheDocument();
    expect(within(metric("Average reduction")).getByText("40.0")).toBeInTheDocument();
    expect(screen.getByText(/do not measure production fixes/)).toBeInTheDocument();
  });

  it("keeps unverified risk reduction unknown", async () => {
    const api = { summary: vi.fn().mockResolvedValue({ ...summary, verified_comparisons: 0, average_risk_before: null, average_risk_after: null, average_risk_reduction: null }) } as unknown as SimulationApi;
    render(<DashboardPage {...props} api={api} page={page([])} />);
    expect(await screen.findByText(/Risk reduction is unknown/)).toBeInTheDocument();
    expect(screen.queryByText("Average reduction")).not.toBeInTheDocument();
  });

  it("shows summary failures with an explicitly page-scoped fallback", async () => {
    const api = { summary: vi.fn().mockRejectedValue(new ApiClientError("busy", 503, "DEPENDENCY_UNAVAILABLE", "r1")) } as unknown as SimulationApi;
    render(<DashboardPage {...props} api={api} page={page([makeRun()])} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("r1");
    expect(screen.getByText("Loaded runs")).toBeInTheDocument();
    expect(screen.queryByText("Organization runs")).not.toBeInTheDocument();
  });

  it("computes the headline metrics from the loaded page", () => {
    render(<DashboardPage {...props} page={page([
      makeRun({ run_id: id(1), status: "running", risk_before: 5 }),
      makeRun({ run_id: id(2), status: "waiting_approval", risk_before: null }),
      makeRun({ run_id: id(3), status: "succeeded", risk_before: 2 }),
      makeRun({ run_id: id(4), status: "failed", risk_before: 9 }),
    ])} />);
    expect(within(metric("Loaded runs")).getByText("4")).toBeInTheDocument();
    expect(within(metric("Loaded runs")).getByText(/offset 40/)).toBeInTheDocument();
    expect(within(metric("Active")).getByText("2")).toBeInTheDocument();
    expect(within(metric("Risk assessed")).getByText("3")).toBeInTheDocument();
    expect(within(metric("Completed")).getByText("1")).toBeInTheDocument();
  });

  it("shows at most six recent runs and wires the navigation callbacks", () => {
    const onSelect = vi.fn(); const onViewAll = vi.fn(); const onCreate = vi.fn();
    render(<DashboardPage {...props} onSelect={onSelect} onViewAll={onViewAll} onCreate={onCreate} page={page(Array.from({ length: 8 }, (_, i) => makeRun({ run_id: id(i) })))} />);
    const inspect = screen.getAllByRole("button", { name: /^Inspect run/ });
    expect(inspect).toHaveLength(6);
    fireEvent.click(inspect[0]!);
    expect(onSelect).toHaveBeenCalledWith(id(0));
    fireEvent.click(screen.getByRole("button", { name: /View all simulations/ }));
    expect(onViewAll).toHaveBeenCalledOnce();
    fireEvent.click(screen.getByRole("button", { name: /New simulation/ }));
    expect(onCreate).toHaveBeenCalledOnce();
  });

  it("shows the empty state when no simulation exists", () => {
    render(<DashboardPage {...props} page={page([])} />);
    expect(screen.getByText(/No simulations have been created/)).toBeInTheDocument();
  });

  it("shows loading instead of metrics while loading", () => {
    render(<DashboardPage {...props} loading page={null} />);
    expect(screen.getByRole("status")).toHaveTextContent(/Loading/);
    expect(screen.queryByText("Loaded runs")).not.toBeInTheDocument();
  });

  it("shows a safe error with the request id and no metrics", () => {
    render(<DashboardPage {...props} page={null} error={new ApiClientError("boom", 500, "INTERNAL", "req-123")} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Request ID: req-123");
    expect(screen.queryByText("Loaded runs")).not.toBeInTheDocument();
  });
});
