import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SimulationApi } from "../api/simulations";
import { UnitEconomics } from "./UnitEconomics";

afterEach(cleanup);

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
});
