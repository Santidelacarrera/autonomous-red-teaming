/** `exp` (ms epoch) of a JWT access token, decoded without verification: only used to warn the user; the API enforces expiry. Null for opaque/dev tokens. */
export function tokenExpiry(token: string | null): number | null {
  const part = token?.split(".")[1];
  if (!part) return null;
  try {
    const exp = (JSON.parse(atob(part.replaceAll("-", "+").replaceAll("_", "/"))) as { exp?: unknown }).exp;
    return typeof exp === "number" && Number.isFinite(exp) ? exp * 1000 : null;
  } catch { return null; }
}
