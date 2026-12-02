import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeRun } from "../test/fixtures";
import { SimulationTable } from "./SimulationTable";

afterEach(cleanup);

describe("SimulationTable", () => {
  it("renders a row per run with short id, scenario and risk", () => {
    render(<SimulationTable items={[makeRun(), makeRun({ run_id: "99999999-0000-4000-8000-000000000002", scenario_id: "ransomware", risk_before: null })]} onSelect={vi.fn()} />);
    expect(screen.getAllByRole("row")).toHaveLength(3);
    expect(screen.getByText("abcdef12")).toBeInTheDocument();
    expect(screen.getByText("phishing-baseline")).toBeInTheDocument();
    expect(screen.getByText("7.3")).toBeInTheDocument();
    expect(screen.getByText("N/A")).toBeInTheDocument();
  });

  it("opens the run through the accessible Inspect button", () => {
    const onSelect = vi.fn();
    render(<SimulationTable items={[makeRun()]} onSelect={onSelect} />);
    fireEvent.click(screen.getByRole("button", { name: "Inspect run abcdef12" }));
    expect(onSelect).toHaveBeenCalledWith("abcdef12-0000-4000-8000-000000000001");
  });

  it("renders only the header when there are no runs", () => {
    render(<SimulationTable items={[]} onSelect={vi.fn()} />);
    expect(screen.getAllByRole("row")).toHaveLength(1);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
