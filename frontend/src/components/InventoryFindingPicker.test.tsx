import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { InventoryFinding, OperationsApi, OperationsPageData } from "../api/operations";
import { TelemetryIntake } from "./TelemetryIntake";

const asset = "00000000-0000-4000-8000-000000000001";
const foreignAsset = "00000000-0000-4000-8000-000000000002";
const findingId = "10000000-0000-4000-8000-000000000001";
const otherFindingId = "10000000-0000-4000-8000-000000000002";
const finding = (identifier = findingId, affectedAsset = asset): InventoryFinding => ({ finding_id: identifier,
  vulnerability: { vulnerability_id: identifier, affected_asset_id: affectedAsset, title: "Recorded TLS weakness", severity: "critical", cve_id: "CVE-2026-1000" },
  status: "detected", evidence_refs: ["scanner-export:record-17"] });
const page = (items = [finding()], total = items.length, offset = 0): OperationsPageData<InventoryFinding> => ({ items, total, offset, limit: 50 });

function setup() {
  const methods = { inventoryFindings: vi.fn().mockResolvedValue(page()), inventoryAssets: vi.fn(), ingest: vi.fn().mockResolvedValue({ accepted: 1, duplicates: 0, detections_created: 1, incidents_created: 1 }) };
  const api = methods as unknown as OperationsApi;
  const onIngested = vi.fn();
  return { api, methods, onIngested };
}
function vulnerability() {
  fireEvent.change(screen.getByLabelText("Observation category"), { target: { value: "vulnerability" } });
  fireEvent.change(screen.getByLabelText("Asset UUID"), { target: { value: asset } });
  fireEvent.change(screen.getByLabelText("Source alias"), { target: { value: "approved-source" } });
  fireEvent.change(screen.getByLabelText("Evidence references (one per line)"), { target: { value: "source-observation:own-record" } });
}
async function choose() {
  fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
  await screen.findByLabelText("Inventory finding");
  fireEvent.change(screen.getByLabelText("Inventory finding"), { target: { value: findingId } });
}
afterEach(cleanup);

describe("Finding selection for a source observation", () => {
  it("looks up findings deliberately and previews the exact selected record without copying imported evidence", async () => {
    const state = setup(); render(<TelemetryIntake api={state.api} onIngested={state.onIngested} />); vulnerability();
    expect(state.methods.inventoryFindings).not.toHaveBeenCalled();
    await choose();
    expect(state.methods.inventoryFindings).toHaveBeenCalledWith(asset, "", 0);
    const context = screen.getByRole("region", { name: "Selected finding context" });
    expect(context).toHaveTextContent("Inventory status: detected");
    expect(within(context).getByRole("list", { name: "Inventory finding source references" })).toHaveTextContent("scanner-export:record-17");
    fireEvent.click(screen.getByRole("button", { name: "Prepare observation preview" }));
    const preview = screen.getByRole("region", { name: "Observation preview" });
    expect(preview).toHaveTextContent(findingId); expect(preview).toHaveTextContent(asset);
    expect(preview).not.toHaveTextContent("scanner-export:record-17");
    expect(state.methods.ingest).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm observation submission" }));
    await screen.findByText(/Accepted 1; replayed 0/);
    expect(state.methods.ingest).toHaveBeenCalledWith({ events: [expect.objectContaining({ asset_id: asset, vulnerability_id: findingId, evidence_refs: ["source-observation:own-record"] })] });
  });

  it("pages through bounded matches without silently selecting a result", async () => {
    const state = setup(); state.methods.inventoryFindings.mockResolvedValueOnce(page([finding()], 51)).mockResolvedValueOnce(page([finding(otherFindingId)], 51, 50));
    render(<TelemetryIntake api={state.api} onIngested={state.onIngested} />); vulnerability();
    fireEvent.change(screen.getByLabelText("Findings search"), { target: { value: "TLS_100%" } });
    fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
    expect(await screen.findByText("Showing 1–1 of 51 matching findings.")).toBeInTheDocument();
    expect(screen.getByLabelText("Inventory finding")).toHaveValue("");
    expect(screen.getByRole("button", { name: "Previous findings" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Next findings" }));
    expect(await screen.findByText("Showing 51–51 of 51 matching findings.")).toBeInTheDocument();
    expect(state.methods.inventoryFindings).toHaveBeenLastCalledWith(asset, "TLS_100%", 50);
    expect(screen.getByRole("button", { name: "Next findings" })).toBeDisabled();
    expect(screen.queryByRole("region", { name: "Selected finding context" })).not.toBeInTheDocument();
  });

  it("clears chosen finding and preview when asset, category or search changes", async () => {
    const state = setup(); render(<TelemetryIntake api={state.api} onIngested={state.onIngested} />); vulnerability(); await choose();
    fireEvent.click(screen.getByRole("button", { name: "Prepare observation preview" }));
    fireEvent.change(screen.getByLabelText("Findings search"), { target: { value: "different" } });
    expect(screen.queryByRole("region", { name: "Observation preview" })).not.toBeInTheDocument();
    expect(screen.getByLabelText("Inventory finding UUID")).toHaveValue("");
    await choose();
    fireEvent.change(screen.getByLabelText("Asset UUID"), { target: { value: foreignAsset } });
    expect(screen.getByLabelText("Inventory finding UUID")).toHaveValue("");
    expect(screen.queryByLabelText("Inventory finding")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Inventory finding UUID"), { target: { value: findingId } });
    fireEvent.change(screen.getByLabelText("Observation category"), { target: { value: "configuration" } });
    fireEvent.change(screen.getByLabelText("Observation category"), { target: { value: "vulnerability" } });
    expect(screen.getByLabelText("Inventory finding UUID")).toHaveValue("");
  });

  it("discards findings arriving after changing the asset", async () => {
    const state = setup(); let finish!: (value: OperationsPageData<InventoryFinding>) => void;
    state.methods.inventoryFindings.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
    render(<TelemetryIntake api={state.api} onIngested={state.onIngested} />); vulnerability();
    fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
    fireEvent.change(screen.getByLabelText("Asset UUID"), { target: { value: foreignAsset } });
    await act(async () => finish(page()));
    expect(screen.queryByLabelText("Inventory finding")).not.toBeInTheDocument();
    expect(screen.queryByText(/Recorded TLS weakness/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Load findings for this asset" })).toBeEnabled();
  });

  it("ignores an older query result after a replacement search completes", async () => {
    const state = setup(); let finish!: (value: OperationsPageData<InventoryFinding>) => void;
    state.methods.inventoryFindings.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; })).mockResolvedValueOnce(page([finding(otherFindingId)]));
    render(<TelemetryIntake api={state.api} onIngested={state.onIngested} />); vulnerability();
    fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
    fireEvent.change(screen.getByLabelText("Findings search"), { target: { value: "newer" } });
    fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
    await screen.findByLabelText("Inventory finding");
    await act(async () => finish(page()));
    const select = screen.getByLabelText("Inventory finding");
    expect(within(select).getAllByRole("option").map((item) => item.getAttribute("value"))).toEqual(["", otherFindingId]);
  });

  it("resets the private observation after credential replacement and ignores old lookup completions", async () => {
    const first = setup(); const second = setup(); let finish!: (value: OperationsPageData<InventoryFinding>) => void;
    first.methods.inventoryFindings.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
    const view = render(<TelemetryIntake api={first.api} onIngested={first.onIngested} />); vulnerability();
    fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
    view.rerender(<TelemetryIntake api={second.api} onIngested={second.onIngested} />);
    await act(async () => finish(page()));
    expect(screen.getByLabelText("Asset UUID")).toHaveValue("");
    expect(screen.getByLabelText("Source alias")).toHaveValue("");
    expect(screen.queryByRole("region", { name: "Selected finding context" })).not.toBeInTheDocument();
    expect(first.onIngested).not.toHaveBeenCalled(); expect(second.onIngested).not.toHaveBeenCalled();
  });

  it("refuses an API result bound to a different asset and never enables selection", async () => {
    const state = setup(); state.methods.inventoryFindings.mockResolvedValue(page([finding(findingId, foreignAsset)]));
    render(<TelemetryIntake api={state.api} onIngested={state.onIngested} />); vulnerability();
    fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("did not match this asset");
    expect(screen.queryByLabelText("Inventory finding")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Inventory finding UUID")).toHaveValue("");
  });

  it("provides honest empty results and a deliberate manually checked fallback", async () => {
    const state = setup(); state.methods.inventoryFindings.mockResolvedValue(page([]));
    render(<TelemetryIntake api={state.api} onIngested={state.onIngested} />); vulnerability();
    fireEvent.click(screen.getByRole("button", { name: "Load findings for this asset" }));
    expect(await screen.findByText(/No matching findings are recorded/)).toHaveTextContent("does not establish that the asset is free of vulnerabilities");
    fireEvent.click(screen.getByText("Enter a finding UUID manually"));
    fireEvent.change(screen.getByLabelText("Inventory finding UUID"), { target: { value: findingId } });
    fireEvent.click(screen.getByRole("button", { name: "Prepare observation preview" }));
    expect(screen.getByRole("region", { name: "Observation preview" })).toHaveTextContent(findingId);
    expect(screen.getByText(/server checks that this finding belongs/)).toBeInTheDocument();
    expect(state.methods.ingest).not.toHaveBeenCalled();
  });
});
