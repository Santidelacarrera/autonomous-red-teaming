import { useEffect, useState } from "react";
import { tokenExpiry } from "./tokenExpiry";

const WARN_MS = 2 * 60_000;

export function SessionExpiryNotice({ token }: { readonly token: string | null }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = globalThis.setInterval(() => setNow(Date.now()), 15_000);
    return () => globalThis.clearInterval(timer);
  }, []);
  const expiry = tokenExpiry(token);
  if (expiry === null || expiry - now > WARN_MS) return null;
  const minutes = Math.max(1, Math.ceil((expiry - now) / 60_000));
  return <p className="state pending" role="status">Session expires in {minutes} min. Finish what you are doing: you will be asked to sign in again.</p>;
}
