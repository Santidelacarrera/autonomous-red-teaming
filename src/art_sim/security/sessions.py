"""Session lifecycle abstraction for bearer and future OIDC/BFF deployments."""

from __future__ import annotations

from typing import Protocol

from art_sim.security.identity import Identity
from art_sim.security.revocation import TokenRevocationStore


class SessionLifecycle(Protocol):
    """Invalidate provider-managed session state where supported."""

    async def logout(self, identity: Identity) -> None: ...


class StatelessBearerSession:
    """Bearer lifecycle: clients discard tokens; revocation remains an IdP responsibility."""

    async def logout(self, identity: Identity) -> None:
        """Complete local logout without persisting or logging token material."""
        del identity


class RevokingSession:
    """Logout that invalidates the presented access token on the server.

    The token id is kept for ``ttl_seconds`` (the longest a token can still be accepted:
    max token lifetime plus clock skew). Identities without a token id (development tokens)
    cannot be revoked and are left to expire.
    """

    def __init__(self, store: TokenRevocationStore, ttl_seconds: int) -> None:
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        self._store = store
        self._ttl = ttl_seconds

    async def logout(self, identity: Identity) -> None:
        """Revoke the token behind ``identity``; never logs or stores token material."""
        if identity.token_id:
            await self._store.revoke(identity.token_id, self._ttl)
