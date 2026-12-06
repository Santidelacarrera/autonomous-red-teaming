import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createBrowserOidcAdapter, OidcError, readOidcConfig, type OidcConfig } from "./oidc";

const ISSUER = "https://idp.example.com/realms/art";
const config: OidcConfig = { issuer: ISSUER, clientId: "console", scope: "openid profile email", redirectUri: "https://app.example.com/", stepUpAcr: "mfa" };
const discovery = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/auth`,
  token_endpoint: `${ISSUER}/token`,
  end_session_endpoint: `${ISSUER}/logout`,
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const b64 = (value: unknown) => btoa(JSON.stringify(value)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const idTokenWith = (nonce: string) => `${b64({ alg: "RS256" })}.${b64({ nonce })}.sig`;
const sha256Url = async (value: string) => btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)))))
  .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");

function fetchStub(extra: (url: string, init?: RequestInit) => Response | undefined = () => undefined) {
  return vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const custom = extra(url, init);
    if (custom) return Promise.resolve(custom);
    if (url.endsWith("/.well-known/openid-configuration")) return Promise.resolve(json(discovery));
    return Promise.reject(new Error(`unexpected ${url}`));
  });
}

async function startAuthorization(stepUp = false, cfg: OidcConfig = config) {
  const navigate = vi.fn();
  const adapter = createBrowserOidcAdapter(cfg, navigate);
  void adapter.authorizeWithPkce({ stepUp });
  await vi.waitFor(() => expect(navigate).toHaveBeenCalledOnce());
  const url = new URL(navigate.mock.calls[0][0] as string);
  const key = Object.keys(sessionStorage).find((candidate) => candidate.startsWith("art-sim.oidc."));
  return { adapter, navigate, url, key, entry: key ? JSON.parse(sessionStorage.getItem(key) ?? "null") as { verifier: string; nonce: string; hash: string } : null };
}

beforeEach(() => { sessionStorage.clear(); window.history.replaceState(null, "", "/"); });
afterEach(() => { vi.unstubAllGlobals(); sessionStorage.clear(); localStorage.clear(); });

describe("readOidcConfig", () => {
  it("needs both the issuer and the client id, and applies the documented defaults", () => {
    expect(readOidcConfig({ VITE_OIDC_ISSUER: ISSUER }, "https://app.example.com")).toBeNull();
    expect(readOidcConfig({ VITE_OIDC_CLIENT_ID: "c" }, "https://app.example.com")).toBeNull();
    expect(readOidcConfig({ VITE_OIDC_ISSUER: ISSUER, VITE_OIDC_CLIENT_ID: "c" }, "https://app.example.com"))
      .toEqual({ issuer: ISSUER, clientId: "c", scope: "openid profile email", redirectUri: "https://app.example.com/", stepUpAcr: undefined, audience: undefined });
    expect(readOidcConfig({ VITE_OIDC_ISSUER: ISSUER, VITE_OIDC_CLIENT_ID: "c", VITE_OIDC_SCOPE: "openid", VITE_OIDC_REDIRECT_URI: "https://x/cb", VITE_OIDC_STEP_UP_ACR: "mfa" }, "https://app.example.com"))
      .toMatchObject({ scope: "openid", redirectUri: "https://x/cb", stepUpAcr: "mfa" });
    expect(readOidcConfig({ VITE_OIDC_ISSUER: ISSUER, VITE_OIDC_CLIENT_ID: "c", VITE_OIDC_AUDIENCE: " art-sim " }, "https://app.example.com")?.audience).toBe("art-sim");
  });
});

describe("createBrowserOidcAdapter", () => {
  it("redirects with state, nonce and an S256 challenge, keeping only the verifier/nonce in sessionStorage", async () => {
    vi.stubGlobal("fetch", fetchStub());
    const { url, key, entry } = await startAuthorization();
    expect(url.origin + url.pathname).toBe(`${ISSUER}/auth`);
    expect(Object.fromEntries(url.searchParams)).toMatchObject({ response_type: "code", client_id: "console", redirect_uri: "https://app.example.com/", scope: "openid profile email", code_challenge_method: "S256" });
    expect(key).toBe(`art-sim.oidc.${url.searchParams.get("state")}`);
    expect(entry?.nonce).toBe(url.searchParams.get("nonce"));
    expect(url.searchParams.get("code_challenge")).toBe(await sha256Url(entry?.verifier ?? ""));
    expect(entry?.verifier.length).toBeGreaterThanOrEqual(43);
    expect(url.searchParams.has("max_age")).toBe(false);
    expect(localStorage.length).toBe(0);
  });

  it("sends the API audience on the authorize request only when configured", async () => {
    vi.stubGlobal("fetch", fetchStub());
    expect((await startAuthorization()).url.searchParams.has("audience")).toBe(false);
    sessionStorage.clear();
    expect((await startAuthorization(false, { ...config, audience: "art-sim" })).url.searchParams.get("audience")).toBe("art-sim");
  });

  it("asks for a fresh MFA authentication on step-up", async () => {
    vi.stubGlobal("fetch", fetchStub());
    const { url } = await startAuthorization(true);
    expect(url.searchParams.get("max_age")).toBe("0");
    expect(url.searchParams.get("acr_values")).toBe("mfa");
  });

  it("rejects a discovery document whose issuer differs from the configured one", async () => {
    vi.stubGlobal("fetch", fetchStub((url) => url.endsWith("openid-configuration") ? json({ ...discovery, issuer: "https://evil.example.com" }) : undefined));
    await expect(createBrowserOidcAdapter(config, vi.fn()).authorizeWithPkce()).rejects.toThrow(/issuer does not match/);
  });

  it("rejects plain-HTTP endpoints", async () => {
    vi.stubGlobal("fetch", fetchStub((url) => url.endsWith("openid-configuration") ? json({ ...discovery, token_endpoint: "http://idp.example.com/token" }) : undefined));
    await expect(createBrowserOidcAdapter(config, vi.fn()).authorizeWithPkce()).rejects.toThrow(/HTTPS/);
  });

  it.each(["#/simulations", "#/operations/abcdef12-0000-4000-8000-000000000001"])("exchanges a single-use code and restores the protected route %s", async (hash) => {
    window.history.replaceState(null, "", `/${hash}`);
    const fetchMock = fetchStub();
    vi.stubGlobal("fetch", fetchMock);
    const { adapter, url, key, entry } = await startAuthorization(hash.startsWith("#/operations/"));
    expect(entry?.hash).toBe(hash);
    if (hash.startsWith("#/operations/")) expect(url.searchParams.get("max_age")).toBe("0");
    window.history.replaceState(null, "", `/?code=the-code&state=${url.searchParams.get("state")}&keep=1`);
    fetchMock.mockImplementation((input: RequestInfo | URL) => Promise.resolve(String(input).endsWith("/token")
      ? json({ access_token: "access-1", token_type: "Bearer", id_token: idTokenWith(entry?.nonce ?? "") })
      : json(discovery)));

    await expect(adapter.completeRedirect?.()).resolves.toBe("access-1");

    const tokenCall = fetchMock.mock.calls.find(([input]) => String(input).endsWith("/token"));
    expect(tokenCall?.[1]?.method).toBe("POST");
    expect((tokenCall?.[1]?.headers as Record<string, string>)["Content-Type"]).toBe("application/x-www-form-urlencoded");
    const form = new URLSearchParams(String(tokenCall?.[1]?.body));
    expect(Object.fromEntries(form)).toMatchObject({ grant_type: "authorization_code", code: "the-code", client_id: "console", redirect_uri: "https://app.example.com/", code_verifier: entry?.verifier });
    expect(window.location.search).toBe("?keep=1");
    expect(window.location.hash).toBe(hash);
    expect(sessionStorage.getItem(key ?? "")).toBeNull();
    expect(localStorage.length).toBe(0);
  });

  it("rejects an unknown state without calling the token endpoint, and a second use of the same state", async () => {
    const fetchMock = fetchStub();
    vi.stubGlobal("fetch", fetchMock);
    const adapter = createBrowserOidcAdapter(config, vi.fn());
    window.history.replaceState(null, "", "/?code=c&state=forged");
    await expect(adapter.completeRedirect?.()).rejects.toThrow(OidcError);
    expect(window.location.search).toBe("");
    expect(fetchMock).not.toHaveBeenCalled();
    await expect(adapter.completeRedirect?.()).resolves.toBeNull();
  });

  it("rejects an id_token whose nonce does not match", async () => {
    vi.stubGlobal("fetch", fetchStub());
    const { adapter, url } = await startAuthorization();
    window.history.replaceState(null, "", `/?code=c&state=${url.searchParams.get("state")}`);
    vi.stubGlobal("fetch", fetchStub((target) => target.endsWith("/token") ? json({ access_token: "a", token_type: "Bearer", id_token: idTokenWith("other") }) : undefined));
    await expect(adapter.completeRedirect?.()).rejects.toThrow(/nonce/);
  });

  it("surfaces an IdP error response without leaking arbitrary text", async () => {
    const adapter = createBrowserOidcAdapter(config, vi.fn());
    window.history.replaceState(null, "", "/?error=access_denied&state=x&error_description=<script>");
    await expect(adapter.completeRedirect?.()).rejects.toThrow(/access_denied/);
    expect(window.location.search).toBe("");
  });

  it("does nothing when the URL carries no callback", async () => {
    await expect(createBrowserOidcAdapter(config, vi.fn()).completeRedirect?.()).resolves.toBeNull();
  });

  it("ends the IdP session with the in-memory id_token_hint", async () => {
    vi.stubGlobal("fetch", fetchStub());
    const { adapter, navigate, url, entry } = await startAuthorization();
    window.history.replaceState(null, "", `/?code=c&state=${url.searchParams.get("state")}`);
    const idToken = idTokenWith(entry?.nonce ?? "");
    vi.stubGlobal("fetch", fetchStub((target) => target.endsWith("/token") ? json({ access_token: "a", token_type: "Bearer", id_token: idToken }) : undefined));
    await adapter.completeRedirect?.();
    await adapter.endSession({} as never);
    const logout = new URL(navigate.mock.calls[1][0] as string);
    expect(logout.pathname).toBe("/realms/art/logout");
    expect(logout.searchParams.get("id_token_hint")).toBe(idToken);
    expect(logout.searchParams.get("client_id")).toBe("console");
    expect(logout.searchParams.get("post_logout_redirect_uri")).toBe("https://app.example.com/");
  });
});
