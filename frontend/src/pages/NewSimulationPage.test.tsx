import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SimulationApi } from "../api/simulations";
import { NewSimulationPage } from "./NewSimulationPage";

afterEach(cleanup);

describe("NewSimulationPage batches", () => {
  it("submits five independently tracked Shadow simulations", async () => {
    const runId = "12345678-1234-4234-9234-123456789abc";
    const api = {
      scenarios: vi.fn().mockResolvedValue({ items: [{ scenario_id: "shadow-demo" }] }),
      createBatch: vi.fn().mockResolvedValue({
        count: 5,
        items: [{ run_id: runId }],
      }),
    };
    const onCreated = vi.fn();
    render(<NewSimulationPage api={api as unknown as SimulationApi} canCreate onCreated={onCreated} />);

    await screen.findByText("shadow-demo");
    fireEvent.click(screen.getByRole("button", { name: "5 simulations" }));
    fireEvent.click(screen.getByRole("button", { name: "Create 5 simulations" }));

    await waitFor(() => expect(api.createBatch).toHaveBeenCalledWith(
      ["shadow-demo"],
      5,
      expect.any(String),
    ));
    expect(onCreated).toHaveBeenCalledWith(runId);
  });

  function setup(createBatch: ReturnType<typeof vi.fn>) {
    const api = { scenarios: vi.fn().mockResolvedValue({ items: [{ scenario_id: "a" }, { scenario_id: "b" }] }), createBatch };
    render(<NewSimulationPage api={api as unknown as SimulationApi} canCreate onCreated={vi.fn()} />);
    return api;
  }

  it("reuses the idempotency key when retrying after a failure, and renews it when the request changes", async () => {
    const createBatch = vi.fn()
      .mockRejectedValueOnce(new Error("timeout")).mockRejectedValueOnce(new Error("timeout"))
      .mockRejectedValueOnce(new Error("timeout"))
      .mockResolvedValueOnce({ count: 1, items: [{ run_id: "r" }] }).mockResolvedValue({ count: 1, items: [] });
    setup(createBatch);
    await screen.findByText("a");
    const submit = () => fireEvent.click(screen.getByRole("button", { name: /^Create \d+ simulation/ }));
    submit();
    await waitFor(() => expect(createBatch).toHaveBeenCalledTimes(1));
    // The error shows next to the button; the scenario grid stays.
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.getByText("a")).toBeInTheDocument();
    submit();
    await waitFor(() => expect(createBatch).toHaveBeenCalledTimes(2));
    expect(createBatch.mock.calls[1][2]).toBe(createBatch.mock.calls[0][2]);
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "5 simulations" }));
    submit();
    await waitFor(() => expect(createBatch).toHaveBeenCalledTimes(3));
    expect(createBatch.mock.calls[2][2]).not.toBe(createBatch.mock.calls[0][2]);
    // Success clears the key, so the next batch is a new request.
    await screen.findByRole("alert");
    submit();
    await waitFor(() => expect(createBatch).toHaveBeenCalledTimes(4));
    expect(createBatch.mock.calls[3][2]).toBe(createBatch.mock.calls[2][2]);
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    submit();
    await waitFor(() => expect(createBatch).toHaveBeenCalledTimes(5));
    expect(createBatch.mock.calls[4][2]).not.toBe(createBatch.mock.calls[3][2]);
  });
});
