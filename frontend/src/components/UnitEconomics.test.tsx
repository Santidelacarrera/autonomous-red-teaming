import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SimulationApi } from "../api/simulations";
import type { UnitEconomicsReport } from "../api/types";
import { UnitEconomics } from "./UnitEconomics";

afterEach(cleanup);

const report: UnitEconomicsReport = { currency: "USD", basis: "operator-supplied-scenario", effective_monthly_price: "125.00", variable_cost_per_customer: "25.00", contribution_per_customer: "100.00", contribution_margin_percent: "80.00", break_even_customers: 20, monthly_revenue: "5000.00", monthly_operating_profit: "2000.00", minimum_list_price_for_target_margin: "80.00", cac_payback_months: null, simplified_contribution_ltv: null, ltv_to_cac: null, usage_sensitivity: [], warnings: ["Operator scenario, not measured profitability."] };

describe("Unit economics", () => {
  it("sends decimal strings, keeps optional facts unknown and invalidates results on edit", async () => {
    const unitEconomics = vi.fn().mockResolvedValue({ contribution_per_customer: "100.00", contribution_margin_percent: "80.00", break_even_customers: 20, monthly_revenue: "5000.00", monthly_operating_profit: "2000.00", minimum_list_price_for_target_margin: "80.00", cac_payback_months: null, simplified_contribution_ltv: null, ltv_to_cac: null, usage_sensitivity: [], warnings: ["Operator scenario, not measured profitability."] });
    render(<UnitEconomics api={{ unitEconomics } as unknown as SimulationApi} />);
    fireEvent.click(screen.getByText("Configure a profitability scenario"));
    for (const input of screen.getAllByRole("spinbutton")) {
      if (!input.hasAttribute("required")) continue;
      fireEvent.change(input, { target: { value: input.id.endsWith("monthly_price") ? "500.01" : "1" } });
    }
    fireEvent.click(screen.getByRole("button", { name: "Calculate scenario" }));
    expect(await screen.findByRole("region", { name: "Unit economics results" })).toHaveTextContent("$2000.00");
    expect(unitEconomics).toHaveBeenCalledWith(expect.objectContaining({ monthly_price: "500.01", paying_customers: 1, cost_per_run: "1", monthly_churn_percent: null, acquisition_cost_per_customer: null }));
    fireEvent.change(screen.getByLabelText("Monthly list price (USD)"), { target: { value: "600" } });
    expect(screen.queryByRole("region", { name: "Unit economics results" })).not.toBeInTheDocument();
  });

  it("does not treat an impossible break-even as zero customers", async () => {
    const unitEconomics = vi.fn().mockResolvedValue({ contribution_per_customer: "-1.00", contribution_margin_percent: "-10.00", break_even_customers: null, monthly_revenue: "10.00", monthly_operating_profit: "-50.00", minimum_list_price_for_target_margin: null, cac_payback_months: null, simplified_contribution_ltv: null, ltv_to_cac: null, usage_sensitivity: [], warnings: ["Growth does not cover fixed costs."] });
    render(<UnitEconomics api={{ unitEconomics } as unknown as SimulationApi} />);
    fireEvent.submit(screen.getByRole("button", { name: "Calculate scenario" }).closest("form")!);
    expect(await screen.findByText("Unreachable")).toBeInTheDocument();
    expect(screen.getByText("Growth does not cover fixed costs.")).toBeInTheDocument();
  });

  it("clears private scenario inputs and results when the API context changes", async () => {
    const first = { unitEconomics: vi.fn().mockResolvedValue(report) } as unknown as SimulationApi;
    const second = { unitEconomics: vi.fn() } as unknown as SimulationApi;
    const view = render(<UnitEconomics api={first} />);
    fireEvent.change(screen.getByLabelText("Monthly list price (USD)"), { target: { value: "1234.56" } });
    fireEvent.submit(screen.getByRole("button", { name: "Calculate scenario" }).closest("form")!);
    await screen.findByRole("region", { name: "Unit economics results" });
    view.rerender(<UnitEconomics api={second} />);
    expect(screen.getByLabelText("Monthly list price (USD)")).toHaveValue(null);
    expect(screen.queryByRole("region", { name: "Unit economics results" })).not.toBeInTheDocument();
    view.rerender(<UnitEconomics api={first} />);
    expect(screen.getByLabelText("Monthly list price (USD)")).toHaveValue(null);
    expect(screen.queryByRole("region", { name: "Unit economics results" })).not.toBeInTheDocument();
  });

  it("ignores a late calculation and releases busy state after returning to an earlier API context", async () => {
    let finish!: (value: UnitEconomicsReport) => void;
    const first = { unitEconomics: vi.fn().mockReturnValue(new Promise((resolve) => { finish = resolve; })) } as unknown as SimulationApi;
    const second = { unitEconomics: vi.fn() } as unknown as SimulationApi;
    const view = render(<UnitEconomics api={first} />);
    fireEvent.submit(screen.getByRole("button", { name: "Calculate scenario" }).closest("form")!);
    expect(screen.getByRole("button", { name: "Calculating…" })).toBeDisabled();
    view.rerender(<UnitEconomics api={second} />);
    view.rerender(<UnitEconomics api={first} />);
    expect(screen.getByRole("button", { name: "Calculate scenario" })).toBeEnabled();
    await act(async () => finish(report));
    expect(screen.queryByRole("region", { name: "Unit economics results" })).not.toBeInTheDocument();
  });
});
