import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { IncidentArchive, OperationsApi } from "../api/operations";
import { IncidentExport } from "./IncidentExport";

const { webcrypto } = await vi.importActual<{ webcrypto: Crypto }>("node:crypto");
const id = "00000000-0000-4000-8000-000000000001";
async function archive(incidentId = id): Promise<IncidentArchive> {
  const content = JSON.stringify({ schema_version: "1.0", incident: { incident_id: incidentId }, events: [] });
  const sha256 = Array.from(new Uint8Array(await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(content))), (value) => value.toString(16).padStart(2, "0")).join("");
  return { format: "art-security-incident-v1", encoding: "utf-8", sha256, content };
}
function api(exportIncident: ReturnType<typeof vi.fn>) { return { exportIncident } as unknown as OperationsApi; }
beforeEach(() => {
  vi.stubGlobal("crypto", webcrypto);
  URL.createObjectURL = vi.fn(() => "blob:case-evidence");
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

describe("Incident evidence exports", () => {
  it("verifies real SHA-256 before downloading and releases the object URL", async () => {
    const exportIncident = vi.fn().mockResolvedValue(await archive());
    render(<IncidentExport api={api(exportIncident)} incidentId={id} />);
    fireEvent.click(screen.getByRole("button", { name: "Export verified evidence" }));
    await waitFor(() => expect(URL.createObjectURL).toHaveBeenCalledOnce());
    expect(exportIncident).toHaveBeenCalledExactlyOnceWith(id);
    expect(HTMLAnchorElement.prototype.click).toHaveBeenCalledOnce();
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledExactlyOnceWith("blob:case-evidence"));
  });

  it("refuses a modified archive without creating a download", async () => {
    const original = await archive();
    render(<IncidentExport api={api(vi.fn().mockResolvedValue({ ...original, content: `${original.content} ` }))} incidentId={id} />);
    fireEvent.click(screen.getByRole("button", { name: "Export verified evidence" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("EVIDENCE_INTEGRITY_FAILED");
    expect(URL.createObjectURL).not.toHaveBeenCalled();
  });

  it("refuses a correctly hashed archive for a different incident", async () => {
    render(<IncidentExport api={api(vi.fn().mockResolvedValue(await archive("another-case")))} incidentId={id} />);
    fireEvent.click(screen.getByRole("button", { name: "Export verified evidence" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("EVIDENCE_INTEGRITY_FAILED");
    expect(URL.createObjectURL).not.toHaveBeenCalled();
  });

  it("does not release a late download after the page was closed", async () => {
    const result = await archive();
    let resolve!: (value: IncidentArchive) => void;
    const exportIncident = vi.fn(() => new Promise<IncidentArchive>((done) => { resolve = done; }));
    const page = render(<IncidentExport api={api(exportIncident)} incidentId={id} />);
    fireEvent.click(screen.getByRole("button", { name: "Export verified evidence" }));
    page.unmount();
    await act(async () => { resolve(result); await new Promise<void>((done) => setTimeout(done, 10)); });
    expect(URL.createObjectURL).not.toHaveBeenCalled();
  });

  it("allows a new case export while an old case request remains pending", async () => {
    let complete!: (value: IncidentArchive) => void;
    const oldApi = api(vi.fn(() => new Promise<IncidentArchive>((resolve) => { complete = resolve; })));
    const newId = "00000000-0000-4000-8000-000000000002";
    const newApi = api(vi.fn().mockResolvedValue(await archive(newId)));
    const page = render(<IncidentExport api={oldApi} incidentId={id} />);
    fireEvent.click(screen.getByRole("button", { name: "Export verified evidence" }));
    page.rerender(<IncidentExport api={newApi} incidentId={newId} />);
    expect(screen.getByRole("button", { name: "Export verified evidence" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Export verified evidence" }));
    await waitFor(() => expect(URL.createObjectURL).toHaveBeenCalledOnce());
    await act(async () => { complete(await archive()); await new Promise<void>((resolve) => setTimeout(resolve, 10)); });
    expect(URL.createObjectURL).toHaveBeenCalledOnce();
  });

  it("does not restore an abandoned busy state when returning to the original case", () => {
    const pendingApi = api(vi.fn(() => new Promise<IncidentArchive>(() => undefined)));
    const page = render(<IncidentExport api={pendingApi} incidentId={id} />);
    fireEvent.click(screen.getByRole("button", { name: /Export verified evidence/ }));
    page.rerender(<IncidentExport api={pendingApi} incidentId="00000000-0000-4000-8000-000000000002" />);
    page.rerender(<IncidentExport api={pendingApi} incidentId={id} />);
    expect(screen.getByRole("button", { name: "Export verified evidence" })).toBeEnabled();
  });
});
