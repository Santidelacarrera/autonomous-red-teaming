/** Unverified JWT `exp`, used only to warn or clear local UI; the API remains the authentication authority. Null for opaque/dev tokens. */
export function tokenExpiry(token: string | null): number | null {
  const part = token?.split(".")[1];
  if (!part) return null;
  try {
    const exp = (JSON.parse(atob(part.replaceAll("-", "+").replaceAll("_", "/"))) as { exp?: unknown }).exp;
    const milliseconds = typeof exp === "number" ? exp * 1000 : NaN;
    return Number.isFinite(milliseconds) ? milliseconds : null;
  } catch { return null; }
}
