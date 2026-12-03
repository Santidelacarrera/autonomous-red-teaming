// Strict Content-Security-Policy injected only into the production build so the
// Vite dev server (inline HMR preamble + websocket) keeps working locally.
// Deployments SHOULD prefer serving this as an HTTP response header; the meta tag
// is a defense-in-depth fallback for static hosting.

/** Origin of an absolute http(s) URL; null when the value is empty or relative (same-origin). Throws on a malformed absolute value. */
function originOf(name: string, value: string | undefined): string | null {
  const trimmed = value?.trim();
  if (!trimmed || trimmed.startsWith("/")) return null;
  let url: URL;
  try { url = new URL(trimmed); } catch { throw new Error(`${name} must be an absolute http(s) URL or a same-origin path.`); }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error(`${name} must use http or https.`);
  return url.origin;
}

/** connect-src is 'self' plus the OIDC issuer and API origins when they differ from the page. Token/end-session endpoints on other origins are not allowed. */
export function buildCsp(env: Readonly<Record<string, string | undefined>>): string {
  const connect = new Set(["'self'"]);
  for (const origin of [originOf("VITE_OIDC_ISSUER", env.VITE_OIDC_ISSUER), originOf("VITE_API_BASE_URL", env.VITE_API_BASE_URL)]) {
    if (origin) connect.add(origin);
  }
  return [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src ${[...connect].join(" ")}`,
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "object-src 'none'",
  ].join("; ");
}
