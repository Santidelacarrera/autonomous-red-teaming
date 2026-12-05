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
