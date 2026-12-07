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
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/scenarios", expect.objectContaining({ headers: expect.any(Headers), credentials: "omit", redirect: "error", cache: "no-store" }));
    expect((fetchMock.mock.calls[0]?.[1] as RequestInit).headers).toBeInstanceOf(Headers);
    expect(new Headers((fetchMock.mock.calls[0]?.[1] as RequestInit).headers).get("Authorization")).toBe("Bearer development:viewer:alice");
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
    await new ApiClient("", () => null).request("/api/v1/a");
    await new ApiClient("", () => null).request("/api/v1/b", {}, "json", 30_000);
    const delays = spy.mock.calls.map((call) => call[1]);
    expect(delays).toContain(10_000);
    expect(delays).toContain(30_000);
    spy.mockRestore();
  });

  it("maps a response body that fails to parse to a typed API error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>gateway</html>", { status: 200 })));
    await expect(new ApiClient("", () => null).request("/api/v1/a")).rejects.toMatchObject({ name: "Error", status: 200, code: "INVALID_API_RESPONSE" });
  });

  it("preserves Headers instances and blocks session credential overrides", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}"));
    vi.stubGlobal("fetch", fetchMock);
    await new ApiClient("", () => "current-session").request("/api/v1/report", { headers: new Headers({ Accept: "application/pdf", Authorization: "Bearer other-session" }) });
    const headers = new Headers((fetchMock.mock.calls[0]?.[1] as RequestInit).headers);
    expect(headers.get("Accept")).toBe("application/pdf");
    expect(headers.get("Authorization")).toBe("Bearer current-session");
  });

  it("never sends a credential to an absolute or protocol-relative request path", async () => {
    const fetchMock = vi.fn(); vi.stubGlobal("fetch", fetchMock);
    for (const path of ["//evil.example/api/v1/x", "https://evil.example/", "/api/v1/\\evil.example"]) {
      await expect(new ApiClient("", () => "secret").request(path)).rejects.toMatchObject({ code: "INVALID_API_PATH" });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("retains bounded Retry-After guidance from overload responses", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { code: "ANALYSIS_BUSY", message: "busy", request_id: "r" } }), { status: 503, headers: { "Retry-After": "2" } })));
    await expect(new ApiClient("", () => null).request("/api/v1/inventory/exposure")).rejects.toMatchObject({ code: "ANALYSIS_BUSY", retryAfterSeconds: 2 });
  });

  it("propagates caller cancellation to fetch", async () => {
    const caller = new AbortController();
    const fetchMock = vi.fn((_url: string, init: RequestInit) => new Promise((_resolve, reject) => {
      init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
    }));
    vi.stubGlobal("fetch", fetchMock);
    const request = new ApiClient("", () => null).request("/api/v1/scenarios", { signal: caller.signal });
    caller.abort();
    await expect(request).rejects.toMatchObject({ code: "REQUEST_CANCELLED" });
  });

  it.each(["/api/v1/../../health", "/api/v1/%2e%2e/identity", "/api/v1/.%2e/admin", "/api/v1/x%2fy", "/api/v1/x%5cy", "/api/v1/x#fragment", "/api/v1/%00", "/api/v1/%invalid"])("rejects ambiguous or normalized path %s before reading credentials", async (path) => {
    const fetchMock = vi.fn(); const token = vi.fn(() => "private");
    vi.stubGlobal("fetch", fetchMock);
    await expect(new ApiClient("", token).request(path)).rejects.toMatchObject({ code: "INVALID_API_PATH" });
    expect(fetchMock).not.toHaveBeenCalled(); expect(token).not.toHaveBeenCalled();
  });

  it("allows properly encoded query data without treating it as a route", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}")); vi.stubGlobal("fetch", fetchMock);
    const path = `/api/v1/inventory/findings?${new URLSearchParams({ query: "../CVE #1 https://example.invalid/a b" })}`;
    await expect(new ApiClient("", () => "private").request(path)).resolves.toEqual({});
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it("expires a 401 session before its error body finishes", async () => {
    let finish!: (value: unknown) => void;
    const pending = new Promise<unknown>((resolve) => { finish = resolve; });
    const expired = vi.fn();
    const correlated = vi.fn();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 401, headers: new Headers({ "X-Request-ID": "header-id" }), json: () => pending }));
    const request = new ApiClient("", () => "private", correlated, expired).request("/api/v1/identity");
    await vi.waitFor(() => expect(expired).toHaveBeenCalledOnce());
    expect(correlated).toHaveBeenCalledExactlyOnceWith("header-id");
    finish({ error: { message: "Expired", code: "AUTHENTICATION_REQUIRED" } });
    await expect(request).rejects.toMatchObject({ status: 401, requestId: "header-id" });
  });

  it("uses safe fallback strings for structurally invalid error fields", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { code: {}, message: [], request_id: 3 } }), { status: 503 })));
    await expect(new ApiClient("", () => null).request("/api/v1/incidents")).rejects.toMatchObject({ status: 503, code: "API_REQUEST_FAILED", message: "The API request could not be completed.", requestId: null });
  });
});
