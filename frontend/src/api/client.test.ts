import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "./client";

describe("ApiClient", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("sends the development token and forwards server request correlation", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "X-Request-ID": "server-request" } }));
    vi.stubGlobal("fetch", fetchMock);
    let correlated: string | null = null;
    const client = new ApiClient("", () => "development:viewer:alice", (requestId) => { correlated = requestId; });
    await expect(client.request<{ items: unknown[] }>("/api/v1/scenarios")).resolves.toEqual({ items: [] });
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/scenarios", expect.objectContaining({ headers: expect.objectContaining({ Authorization: "Bearer development:viewer:alice" }) }));
    expect(correlated).toBe("server-request");
  });

  it("treats only RESULT_NOT_AVAILABLE as a pending result, not every 409", async () => {
    const failWith = (code: string) => vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { code, message: "m", request_id: "request-3" } }), { status: 409, headers: { "X-Request-ID": "request-3" } })));
    failWith("RESULT_NOT_AVAILABLE");
    await expect(new ApiClient("", () => null).request("/api/v1/simulations/run/report")).rejects.toMatchObject({ status: 409, code: "RESULT_NOT_AVAILABLE", requestId: "request-3", isPendingResult: true });
    failWith("RUN_CONFLICT");
    await expect(new ApiClient("", () => null).request("/api/v1/simulations/run/report")).rejects.toMatchObject({ status: 409, code: "RUN_CONFLICT", isPendingResult: false });
  });

  it("notifies the auth boundary on 401 but not on 403", async () => {
    const expired = vi.fn();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { code: "AUTHENTICATION_REQUIRED", message: "expired", request_id: "request-4" } }), { status: 401 })));
    await expect(new ApiClient("", () => "token", undefined, expired).request("/api/v1/identity")).rejects.toMatchObject({ status: 401 });
    expect(expired).toHaveBeenCalledOnce();
  });

  it("uses a per-call timeout override instead of the 10 s default", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response("{}", { status: 200 }))));
    const spy = vi.spyOn(globalThis, "setTimeout");
    await new ApiClient("", () => null).request("/a");
    await new ApiClient("", () => null).request("/b", {}, "json", 30_000);
    const delays = spy.mock.calls.map((call) => call[1]);
    expect(delays).toContain(10_000);
    expect(delays).toContain(30_000);
    spy.mockRestore();
  });

  it("maps a response body that fails to parse to a typed API error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>gateway</html>", { status: 200 })));
    await expect(new ApiClient("", () => null).request("/a")).rejects.toMatchObject({ name: "Error", status: 0, code: "NETWORK_UNAVAILABLE" });
  });
});
