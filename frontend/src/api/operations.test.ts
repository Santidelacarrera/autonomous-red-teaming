import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "./client";
import { OperationsApi } from "./operations";

describe("Inventory finding requests", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("encodes a literal query and asset filter without introducing tenant or other query fields", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ items: [], total: 0, limit: 50, offset: 50 })));
    vi.stubGlobal("fetch", fetchMock);
    const api = new OperationsApi(new ApiClient("", () => "development:operator:opaque"));
    await api.inventoryFindings("00000000-0000-4000-8000-000000000001", "  100% &org=foreign_\\ CVE-2026  ", 50);
    const address = new URL(String(fetchMock.mock.calls[0][0]), "https://console.invalid");
    expect(address.pathname).toBe("/api/v1/inventory/findings");
    expect(Object.fromEntries(address.searchParams)).toEqual({ asset_id: "00000000-0000-4000-8000-000000000001", limit: "50", offset: "50", query: "100% &org=foreign_\\ CVE-2026" });
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ credentials: "omit", redirect: "error" });
  });
});

describe("Operations read admission", () => {
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });
  const busy = () => new Response(JSON.stringify({ error: { code: "ANALYSIS_BUSY", message: "Busy" } }), { status: 503, headers: { "Retry-After": "2" } });

  it("waits for one bounded admission hint before retrying the same evidence GET", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockResolvedValueOnce(busy()).mockResolvedValueOnce(new Response(JSON.stringify({ events: [], detections: [], verification_candidates: [] })));
    vi.stubGlobal("fetch", fetchMock);
    const api = new OperationsApi(new ApiClient("", () => "fixture-token"));
    const reading = api.evidence("00000000-0000-4000-8000-000000000001");
    await vi.advanceTimersByTimeAsync(1999);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    await expect(reading).resolves.toMatchObject({ events: [] });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][0]).toBe(fetchMock.mock.calls[1][0]);
    expect(fetchMock.mock.calls[1][1].method).toBeUndefined();
  });

  it("stops after a second refused read instead of hiding persistent overload", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(busy()));
    vi.stubGlobal("fetch", fetchMock);
    const reading = new OperationsApi(new ApiClient("", () => null)).summary();
    const rejected = expect(reading).rejects.toMatchObject({ code: "ANALYSIS_BUSY" });
    await vi.advanceTimersByTimeAsync(2000);
    await rejected;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it.each([[503, "SERVICE_UNAVAILABLE", "2"], [503, "ANALYSIS_BUSY", "60"], [429, "RATE_LIMITED", "2"], [409, "EVIDENCE_CONFLICT", "2"]])("does not repeat unrelated or long-wait read failures (%s %s)", async (status, code, retry) => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { code } }), { status: Number(status), headers: { "Retry-After": String(retry) } }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(new OperationsApi(new ApiClient("", () => null)).summary()).rejects.toMatchObject({ code });
    await vi.advanceTimersByTimeAsync(5000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("never retries a telemetry mutation even when the server reports admission overload", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockResolvedValue(busy());
    vi.stubGlobal("fetch", fetchMock);
    await expect(new OperationsApi(new ApiClient("", () => null)).ingest({ events: [] })).rejects.toMatchObject({ code: "ANALYSIS_BUSY" });
    await vi.advanceTimersByTimeAsync(5000);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][1].method).toBe("POST");
  });
});
