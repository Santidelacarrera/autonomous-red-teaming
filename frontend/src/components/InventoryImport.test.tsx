import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SimulationApi } from "../api/simulations";
import { InventoryImport } from "./InventoryImport";

const normalized = { assets: [{ asset_id: "stable-id", name: "web" }], relationships: [], findings: [] };
const preview = { normalized_bundle: normalized, assets_added: 1, assets_updated: 0, assets_total_if_unchanged: 1, relationships_submitted: 0, findings_submitted: 0, warnings: ["No relationships."], note: "Preview only. No data was written." };
const receipt = { receipt_id: "receipt-1", assets_added: 1, relationships_added: 0, findings_added: 0, assets_total: 1, relationships_total: 0, findings_total: 0 };

function setup() {
  const validateInventory = vi.fn().mockResolvedValue(preview);
  const importInventory = vi.fn().mockResolvedValue(receipt);
  const onImported = vi.fn();
  render(<InventoryImport api={{ validateInventory, importInventory } as unknown as SimulationApi} onImported={onImported} />);
  return { validateInventory, importInventory, onImported };
}
afterEach(cleanup);

describe("Inventory import", () => {
  it("previews without writing, then commits the exact normalized IDs and shows the receipt", async () => {
    const { validateInventory, importInventory, onImported } = setup();
    fireEvent.change(screen.getByLabelText("Inventory JSON"), { target: { value: '{"assets":[{"name":"web"}]}' } });
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    await screen.findByRole("region", { name: "Import preview" });
    expect(validateInventory).toHaveBeenCalledWith({ assets: [{ name: "web" }] });
    expect(importInventory).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Inventory JSON")).toHaveValue(JSON.stringify(normalized, null, 2));
    fireEvent.click(screen.getByRole("button", { name: "Confirm inventory import" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/Import saved.*receipt-1/);
    expect(importInventory).toHaveBeenCalledExactlyOnceWith(normalized);
    expect(onImported).toHaveBeenCalledOnce();
    expect(screen.queryByRole("button", { name: "Confirm inventory import" })).not.toBeInTheDocument();
  });

  it("invalidates a preview when edited and never imports an unpreviewed change", async () => {
    const { importInventory } = setup();
    fireEvent.click(screen.getByRole("button", { name: "Use fictional example" }));
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    await screen.findByRole("region", { name: "Import preview" });
    fireEvent.change(screen.getByLabelText("Inventory JSON"), { target: { value: "{}" } });
    expect(screen.queryByRole("region", { name: "Import preview" })).not.toBeInTheDocument();
    expect(importInventory).not.toHaveBeenCalled();
  });

  it("rejects malformed input before contacting the API", async () => {
    const { validateInventory } = setup();
    fireEvent.change(screen.getByLabelText("Inventory JSON"), { target: { value: "[1,2]" } });
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Enter a JSON object");
    expect(validateInventory).not.toHaveBeenCalled();
  });

  it("bounds a file before reading and never uploads it automatically", () => {
    const { validateInventory, importInventory } = setup();
    fireEvent.change(screen.getByLabelText("JSON file"), { target: { files: [new File(["x".repeat(65_537)], "large.json")] } });
    expect(screen.getByRole("alert")).toHaveTextContent("exceeds 64 KiB");
    expect(validateInventory).not.toHaveBeenCalled(); expect(importInventory).not.toHaveBeenCalled();
  });

  it("keeps the normalized payload for a safe retry after a commit failure", async () => {
    const { importInventory } = setup();
    importInventory.mockRejectedValueOnce(new Error("unavailable"));
    fireEvent.click(screen.getByRole("button", { name: "Use fictional example" }));
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm inventory import" }));
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "Confirm inventory import" }));
    await waitFor(() => expect(importInventory).toHaveBeenCalledTimes(2));
    expect(importInventory.mock.calls.map(([body]) => body)).toEqual([normalized, normalized]);
  });

  it("ignores a late validation after credentials change without leaving the replacement API busy", async () => {
    let finish!: (value: typeof preview) => void;
    const first = { validateInventory: vi.fn().mockReturnValue(new Promise((resolve) => { finish = resolve; })), importInventory: vi.fn() };
    const second = { validateInventory: vi.fn().mockResolvedValue(preview), importInventory: vi.fn() };
    const onImported = vi.fn();
    const { rerender } = render(<InventoryImport api={first as unknown as SimulationApi} onImported={onImported} />);
    fireEvent.click(screen.getByRole("button", { name: "Use fictional example" }));
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    rerender(<InventoryImport api={second as unknown as SimulationApi} onImported={onImported} />);
    await act(async () => finish(preview));
    expect(screen.getByLabelText("Inventory JSON")).toHaveValue("");
    expect(screen.getByRole("button", { name: "Validate and preview" })).toBeDisabled();
    expect(screen.queryByRole("region", { name: "Import preview" })).not.toBeInTheDocument(); expect(onImported).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Use fictional example" }));
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    expect(await screen.findByRole("region", { name: "Import preview" })).toBeInTheDocument();
    expect(second.validateInventory).toHaveBeenCalledOnce();
  });

  it("requires a fresh preview after credentials change instead of importing the previous context", async () => {
    const first = { validateInventory: vi.fn().mockResolvedValue(preview), importInventory: vi.fn() };
    const second = { validateInventory: vi.fn().mockResolvedValue(preview), importInventory: vi.fn() };
    const onImported = vi.fn();
    const view = render(<InventoryImport api={first as unknown as SimulationApi} onImported={onImported} />);
    fireEvent.click(screen.getByRole("button", { name: "Use fictional example" }));
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    await screen.findByRole("region", { name: "Import preview" });
    view.rerender(<InventoryImport api={second as unknown as SimulationApi} onImported={onImported} />);
    expect(screen.queryByRole("button", { name: "Confirm inventory import" })).not.toBeInTheDocument();
    expect(screen.getByLabelText("Inventory JSON")).toHaveValue("");
    expect(second.importInventory).not.toHaveBeenCalled();
    view.rerender(<InventoryImport api={first as unknown as SimulationApi} onImported={onImported} />);
    expect(screen.queryByRole("region", { name: "Import preview" })).not.toBeInTheDocument();
  });

  it("does not restore a pending import or its receipt when revisiting a previous credential context", async () => {
    let finish!: (value: typeof receipt) => void;
    const first = { validateInventory: vi.fn().mockResolvedValue(preview), importInventory: vi.fn().mockReturnValue(new Promise((resolve) => { finish = resolve; })) };
    const second = { validateInventory: vi.fn(), importInventory: vi.fn() };
    const onImported = vi.fn();
    const view = render(<InventoryImport api={first as unknown as SimulationApi} onImported={onImported} />);
    fireEvent.click(screen.getByRole("button", { name: "Use fictional example" }));
    fireEvent.click(screen.getByRole("button", { name: "Validate and preview" }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm inventory import" }));
    view.rerender(<InventoryImport api={second as unknown as SimulationApi} onImported={onImported} />);
    view.rerender(<InventoryImport api={first as unknown as SimulationApi} onImported={onImported} />);
    expect(screen.getByRole("button", { name: "Use fictional example" })).toBeEnabled();
    await act(async () => finish(receipt));
    expect(screen.queryByText(/Import saved/)).not.toBeInTheDocument();
    expect(onImported).not.toHaveBeenCalled();
  });
});
