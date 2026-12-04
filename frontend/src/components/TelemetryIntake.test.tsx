import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { OperationsApi } from "../api/operations";
import { TelemetryIntake } from "./TelemetryIntake";

const id = "00000000-0000-4000-8000-000000000001";
const receipt = { accepted: 1, duplicates: 0, detections_created: 1, incidents_created: 1 };
function setup() {
  const methods = { ingest: vi.fn().mockResolvedValue(receipt), inventoryAssets: vi.fn().mockResolvedValue({ nodes: [], edges: [], truncated: false, data_source: "inventory" }) };
  const onIngested = vi.fn(); const api = methods as unknown as OperationsApi;
  return { methods, onIngested, api };
}
function fill() {
  fireEvent.change(screen.getByLabelText("Asset UUID"), { target: { value: id } });
  fireEvent.change(screen.getByLabelText("Source alias"), { target: { value: "approved-export" } });
  fireEvent.change(screen.getByLabelText("Evidence references (one per line)"), { target: { value: "audit://record/1" } });
}
afterEach(cleanup);

describe("Guided observation intake", () => {
  it("previews without sending, retries the same event ID after failure, and prevents another submission after success", async () => {
    const { api, methods, onIngested } = setup(); methods.ingest.mockRejectedValueOnce(new Error("Unavailable"));
    render(<TelemetryIntake api={api} onIngested={onIngested} />); fill();
    fireEvent.click(screen.getByRole("button", { name: "Prepare observation preview" }));
    expect(screen.getByRole("region", { name: "Observation preview" })).toHaveTextContent("Nothing has been sent");
    expect(methods.ingest).not.toHaveBeenCalled(); expect(methods.inventoryAssets).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm observation submission" }));
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "Confirm observation submission" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Accepted 1; replayed 0");
    expect(methods.ingest).toHaveBeenCalledTimes(2); expect(methods.ingest.mock.calls[0][0]).toEqual(methods.ingest.mock.calls[1][0]);
    expect(onIngested).toHaveBeenCalledOnce(); expect(screen.getByRole("button", { name: "Confirm observation submission" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Start another observation" }));
    expect(screen.queryByRole("region", { name: "Observation preview" })).not.toBeInTheDocument(); expect(screen.getByLabelText("Asset UUID")).toHaveValue("");
  });

  it("invalidates an edited preview and reveals only the selected target fields", () => {
    const { api, onIngested } = setup(); render(<TelemetryIntake api={api} onIngested={onIngested} />); fill();
    fireEvent.click(screen.getByRole("button", { name: "Prepare observation preview" }));
    fireEvent.change(screen.getByLabelText("Observation category"), { target: { value: "authentication" } });
    expect(screen.queryByRole("region", { name: "Observation preview" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Observed control")).not.toBeInTheDocument(); expect(screen.getByLabelText("Authentication subject (opaque identifier)")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Observation category"), { target: { value: "verification" } });
    fireEvent.change(screen.getByLabelText("Verification target"), { target: { value: "vulnerability" } });
    expect(screen.getByLabelText("Inventory finding UUID")).toBeInTheDocument(); expect(screen.queryByLabelText("Authentication subject (opaque identifier)")).not.toBeInTheDocument();
    expect(screen.getByText(/same authenticated collector/)).toBeInTheDocument();
  });

  it("uses an explicit bounded inventory lookup and guides an empty organization to import", async () => {
    const { api, methods, onIngested } = setup(); render(<TelemetryIntake api={api} onIngested={onIngested} />);
    expect(methods.inventoryAssets).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Choose from inventory" }));
    expect(await screen.findByRole("link", { name: "Import your inventory first." })).toHaveAttribute("href", "#/priorities");
    expect(methods.ingest).not.toHaveBeenCalled();
  });

  it("does not accept invalid guided input or silently fall back to JSON", () => {
    const { api, methods, onIngested } = setup(); render(<TelemetryIntake api={api} onIngested={onIngested} />);
    fireEvent.click(screen.getByRole("button", { name: "Prepare observation preview" }));
    expect(screen.getByRole("alert")).toHaveTextContent("complete UUID"); expect(methods.ingest).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Advanced JSON batch" }));
    fireEvent.change(screen.getByLabelText("Telemetry event batch"), { target: { value: "[1,2]" } });
    fireEvent.click(screen.getByRole("button", { name: "Ingest observations" }));
    expect(screen.getByRole("alert")).toHaveTextContent("JSON event-batch object"); expect(methods.ingest).not.toHaveBeenCalled();
  });

  it("ignores a late submission after API credentials change and releases the new context", async () => {
    const first = setup(); const second = setup(); let finish!: (value: typeof receipt) => void;
    first.methods.ingest.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
    const { rerender } = render(<TelemetryIntake api={first.api} onIngested={first.onIngested} />); fill();
    fireEvent.click(screen.getByRole("button", { name: "Prepare observation preview" })); fireEvent.click(screen.getByRole("button", { name: "Confirm observation submission" }));
    rerender(<TelemetryIntake api={second.api} onIngested={second.onIngested} />); finish(receipt);
    await waitFor(() => expect(screen.getByRole("button", { name: "Guided observation" })).toBeEnabled());
    expect(first.onIngested).not.toHaveBeenCalled(); expect(second.onIngested).not.toHaveBeenCalled(); expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
});
