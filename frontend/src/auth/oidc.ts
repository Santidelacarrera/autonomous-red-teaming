import type { Identity } from "../api/types";

export interface OidcSignInOptions {
  /** Force a fresh authentication (max_age=0, plus acr_values when configured) so the IdP re-prompts for MFA. */
  readonly stepUp?: boolean;
}

export interface BrowserOidcAdapter {
  readonly providerName: string;
  /** Redirects the browser to the IdP; the page leaves, so in browsers the promise never settles. */
  authorizeWithPkce(options?: OidcSignInOptions): Promise<string>;
  /** On return from the IdP: exchanges ?code&state for an access token. Resolves null when no redirect is pending. */
  completeRedirect?(): Promise<string | null>;
  endSession(identity: Identity): Promise<void>;
}

/** Carries a message that is safe to show to the user. */
export class OidcError extends Error {}

export interface OidcConfig {
  readonly issuer: string;
  readonly clientId: string;
  readonly scope: string;
  readonly redirectUri: string;
  readonly stepUpAcr?: string;
  /** API audience (ART_OIDC_AUDIENCE). Auth0 only puts it in the access token when asked on the authorize request. */
  readonly audience?: string;
}

/** Returns null unless both the issuer and the client id are configured. */
export function readOidcConfig(env: Readonly<Record<string, string | undefined>>, origin: string): OidcConfig | null {
  const issuer = env.VITE_OIDC_ISSUER?.trim();
  const clientId = env.VITE_OIDC_CLIENT_ID?.trim();
  if (!issuer || !clientId) return null;
  return {
    issuer,
    clientId,
    scope: env.VITE_OIDC_SCOPE?.trim() || "openid profile email",
    redirectUri: env.VITE_OIDC_REDIRECT_URI?.trim() || `${origin}/`,
    stepUpAcr: env.VITE_OIDC_STEP_UP_ACR?.trim() || undefined,
    audience: env.VITE_OIDC_AUDIENCE?.trim() || undefined,
  };
}

interface Discovery { readonly authorization_endpoint: string; readonly token_endpoint: string; readonly end_session_endpoint?: string; }
interface PendingAuthorization { readonly verifier: string; readonly nonce: string; readonly hash: string; }

const STORAGE_PREFIX = "art-sim.oidc.";
const CALLBACK_PARAMS = ["code", "state", "error", "error_description", "error_uri", "iss", "session_state"];

export function createBrowserOidcAdapter(
  config: OidcConfig,
  navigate: (url: string) => void = (url) => window.location.assign(url),
): BrowserOidcAdapter {
  let discovery: Promise<Discovery> | null = null;
  let idToken: string | null = null; // memory only: used as id_token_hint on sign-out
  const discover = (): Promise<Discovery> => {
    discovery ??= loadDiscovery(config.issuer).catch((reason: unknown) => { discovery = null; throw reason; });
    return discovery;
  };

  return {
    providerName: new URL(config.issuer).host,

    async authorizeWithPkce(options: OidcSignInOptions = {}): Promise<string> {
      const endpoints = await discover();
      const state = randomToken(16);
      const nonce = randomToken(16);
      const verifier = randomToken(32);
      for (const key of Object.keys(sessionStorage)) if (key.startsWith(STORAGE_PREFIX)) sessionStorage.removeItem(key);
      const pending: PendingAuthorization = { verifier, nonce, hash: window.location.hash };
      sessionStorage.setItem(STORAGE_PREFIX + state, JSON.stringify(pending));
      const url = new URL(endpoints.authorization_endpoint);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", config.clientId);
      url.searchParams.set("redirect_uri", config.redirectUri);
      url.searchParams.set("scope", config.scope);
      url.searchParams.set("state", state);
      url.searchParams.set("nonce", nonce);
      url.searchParams.set("code_challenge", await challengeFor(verifier));
      url.searchParams.set("code_challenge_method", "S256");
      if (config.audience) url.searchParams.set("audience", config.audience);
      if (options.stepUp) {
        url.searchParams.set("max_age", "0");
        if (config.stepUpAcr) url.searchParams.set("acr_values", config.stepUpAcr);
      }
      navigate(url.toString());
      return new Promise<string>(() => undefined);
    },

    async completeRedirect(): Promise<string | null> {
      const params = new URLSearchParams(window.location.search);
      const code = params.get("code");
      const state = params.get("state");
      const failure = params.get("error");
      if (!code && !failure) return null;
      // Everything below up to the first await is synchronous: the single-use values leave storage and the URL immediately.
      const pending = state ? takePending(state) : null;
      stripCallback(pending?.hash ?? window.location.hash);
      if (failure) throw new OidcError(`The identity provider did not complete the sign-in (${/^[a-z_]{1,40}$/.test(failure) ? failure : "error"}).`);
      if (!code || !state || !pending) throw new OidcError("The sign-in response does not match a request started in this browser session.");

      const endpoints = await discover();
      const response = await fetch(endpoints.token_endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: config.redirectUri,
          client_id: config.clientId,
          code_verifier: pending.verifier,
        }),
      }).catch(() => { throw new OidcError("The identity provider token endpoint could not be reached."); });
      if (!response.ok) throw new OidcError("The identity provider rejected the authorization code.");
      const tokens = await response.json().catch(() => null) as { access_token?: unknown; id_token?: unknown; token_type?: unknown } | null;
      if (!tokens || typeof tokens.access_token !== "string" || !tokens.access_token
        || (typeof tokens.token_type === "string" && tokens.token_type.toLowerCase() !== "bearer")) {
        throw new OidcError("The identity provider returned an unusable token response.");
      }
      // Decode only: the backend validates signature, issuer, audience and expiry via /api/v1/identity.
      if (typeof tokens.id_token !== "string" || decodeNonce(tokens.id_token) !== pending.nonce) {
        throw new OidcError("The identity token nonce does not match this sign-in request.");
      }
      idToken = tokens.id_token;
      return tokens.access_token;
    },

    async endSession(): Promise<void> {
      const endpoints = await discover();
      const hint = idToken;
      idToken = null;
      if (!endpoints.end_session_endpoint) return;
      const url = new URL(endpoints.end_session_endpoint);
      url.searchParams.set("client_id", config.clientId);
      url.searchParams.set("post_logout_redirect_uri", config.redirectUri);
      if (hint) url.searchParams.set("id_token_hint", hint);
      navigate(url.toString());
    },
  };
}

async function loadDiscovery(issuer: string): Promise<Discovery> {
  const response = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`, { headers: { Accept: "application/json" } })
    .catch(() => { throw new OidcError("The identity provider discovery document could not be reached."); });
  if (!response.ok) throw new OidcError("The identity provider discovery document could not be loaded.");
  const document = await response.json().catch(() => null) as Record<string, unknown> | null;
  if (!document || document.issuer !== issuer) throw new OidcError("The identity provider issuer does not match the configured issuer.");
  const authorization = secureEndpoint(document.authorization_endpoint);
  const token = secureEndpoint(document.token_endpoint);
  if (!authorization || !token) throw new OidcError("The identity provider discovery document has no usable HTTPS endpoints.");
  const end = document.end_session_endpoint === undefined ? undefined : secureEndpoint(document.end_session_endpoint);
  if (end === null) throw new OidcError("The identity provider end-session endpoint is not HTTPS.");
  return { authorization_endpoint: authorization, token_endpoint: token, end_session_endpoint: end };
}

/** HTTPS only (plain HTTP just for loopback development IdPs); null when unusable. */
function secureEndpoint(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    return url.protocol === "https:" || (url.protocol === "http:" && loopback) ? url.toString() : null;
  } catch { return null; }
}

function takePending(state: string): PendingAuthorization | null {
  const key = STORAGE_PREFIX + state;
  const raw = sessionStorage.getItem(key);
  sessionStorage.removeItem(key);
  try {
    const value = raw ? JSON.parse(raw) as Partial<PendingAuthorization> : null;
    return value && typeof value.verifier === "string" && typeof value.nonce === "string"
      ? { verifier: value.verifier, nonce: value.nonce, hash: typeof value.hash === "string" ? value.hash : "" }
      : null;
  } catch { return null; }
}

function stripCallback(hash: string): void {
  const url = new URL(window.location.href);
  for (const name of CALLBACK_PARAMS) url.searchParams.delete(name);
  window.history.replaceState(null, "", `${url.pathname}${url.search}${hash}`);
}

function randomToken(bytes: number): string {
  return base64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}

async function challengeFor(verifier: string): Promise<string> {
  return base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decodeNonce(jwt: string): string | null {
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(atob(parts[1].replaceAll("-", "+").replaceAll("_", "/"))) as { nonce?: unknown };
    return typeof payload.nonce === "string" ? payload.nonce : null;
  } catch { return null; }
}
