import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClientError } from "../api/client";
import type { SimulationApi } from "../api/simulations";
import { ResultPanel } from "./ResultPanel";

const apiRejecting = (error: ApiClientError) => ({ result: vi.fn().mockRejectedValue(error) }) as unknown as SimulationApi;

afterEach(cleanup);

describe("ResultPanel", () => {
  it("shows a not-yet-persisted result as pending", async () => {
    render(<ResultPanel api={apiRejecting(new ApiClientError("x", 409, "RESULT_NOT_AVAILABLE", null))} runId="run-1" section="report" />);
    expect(await screen.findByText(/Not available yet/)).toBeInTheDocument();
  });

  it("shows any other 409 as an error", async () => {
    render(<ResultPanel api={apiRejecting(new ApiClientError("x", 409, "RUN_CONFLICT", "req-9"))} runId="run-1" section="report" />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/Request ID: req-9/);
    expect(screen.queryByText(/Not available yet/)).toBeNull();
  });
});
