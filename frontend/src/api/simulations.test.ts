import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "./client";
import { SimulationApi } from "./simulations";

describe("SimulationApi analysis timeouts", () => {
  it("gives the slow analysis endpoints 30 s, above the 20 s server budget", async () => {
    const request = vi.fn().mockResolvedValue({});
    const api = new SimulationApi({ request } as unknown as ApiClient);
    await api.priorities();
    await api.inventoryExposure();
    expect(request).toHaveBeenNthCalledWith(1, "/api/v1/inventory/priorities?limit=50", {}, "json", 30_000);
    expect(request).toHaveBeenNthCalledWith(2, "/api/v1/inventory/exposure", {}, "json", 30_000);
  });
});
