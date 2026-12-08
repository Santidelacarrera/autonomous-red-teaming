import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "./client";
import { AdministrationApi } from "./administration";

const id = "ABCDEF12-0000-4000-8000-000000000001";
afterEach(() => { vi.unstubAllGlobals(); });

describe("Administration client", () => {
  it("sends CAS data and credentials only to the fixed API paths", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}", { headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdministrationApi(new ApiClient("", () => "fixture-credential"));
    await api.updateMember(id, { expected_version: 3, active: false, role: "viewer" });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`/api/v1/administration/members/${id.toLowerCase()}`);
    expect(init.method).toBe("PATCH"); expect(JSON.parse(String(init.body))).toEqual({ expected_version: 3, active: false, role: "viewer" });
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer fixture-credential");
  });

  it("rejects identifiers before reading session credentials or sending a request", async () => {
    const token = vi.fn(() => "fixture-credential");
    const fetchMock = vi.fn(); vi.stubGlobal("fetch", fetchMock);
    const api = new AdministrationApi(new ApiClient("", token));
    expect(() => api.revokeInvitation("../foreign", 1)).toThrow("Invalid administration identifier");
    expect(token).not.toHaveBeenCalled(); expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends invitation tokens only in a POST body, never a URL", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}", { headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    const api = new AdministrationApi(new ApiClient("", () => "fixture-credential"));
    await api.acceptInvitation("private-one-time-token");
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/v1/administration/invitations/accept");
    expect(init.method).toBe("POST"); expect(JSON.parse(String(init.body))).toEqual({ token: "private-one-time-token" });
  });
});
