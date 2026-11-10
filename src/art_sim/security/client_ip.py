"""Derive the caller's network address behind a known number of trusted reverse proxies.

Per-address rate limiting is only meaningful when the key is the *client's* address. Behind a
proxy the TCP peer is always the proxy, so every user would share one bucket (one noisy client
could lock everyone out) unless the address is read from ``X-Forwarded-For``. That header is
attacker-controlled on its left-hand side: each proxy *appends* the address it saw, so the only
entries that can be trusted are the last ``trusted_hops`` ones. With N trusted proxies the client
is the N-th entry from the right; anything further left is client-supplied and ignored.

This is sound only when the service is reachable exclusively through those proxies (enforce it
with a NetworkPolicy / private network); a direct connection could forge the whole header.
"""

from __future__ import annotations

from ipaddress import ip_address


def client_address(peer: str | None, forwarded_for: str | None, trusted_hops: int) -> str:
    """Return the client address for rate limiting, falling back to the TCP peer when unsure.

    * ``trusted_hops == 0``: no proxy is trusted, the header is ignored (development default).
    * Fewer header entries than trusted hops, or an entry that is not an IP address, means the
      header is absent or malformed for this topology: use the peer rather than guess.
    """
    fallback = peer or "unknown"
    if trusted_hops <= 0 or not forwarded_for:
        return fallback
    entries = [part.strip() for part in forwarded_for.split(",")]
    if len(entries) < trusted_hops:
        return fallback
    candidate = entries[-trusted_hops]
    try:
        return str(ip_address(candidate))
    except ValueError:
        return fallback
