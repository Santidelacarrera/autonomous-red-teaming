"""Server-side revocation of access tokens on logout.

An OIDC access token is a signed bearer credential: without a server-side list it stays valid until
``exp`` even after the user logs out. Logout therefore records the token's id (``jti``, or a SHA-256
fingerprint of the token when the IdP issues none) for as long as the token could still be accepted,
and every authenticated request checks that list. The bound is ``max_token_lifetime + clock skew``
because the adapter rejects tokens that live longer than that, so an entry can expire safely.

The store is a port: production needs a *shared* implementation (see ``adapters.redis_token_revocation``)
because a replica that did not see the logout would keep accepting the token.
"""

from __future__ import annotations

from enum import StrEnum
from time import monotonic
from typing import ClassVar, Protocol


class RevocationScope(StrEnum):
    """Whether revocations are visible to every API replica."""

    PROCESS = "process"
    DISTRIBUTED = "distributed"


class TokenRevocationStore(Protocol):
    """Records revoked token ids until they could no longer be accepted anyway."""

    scope: ClassVar[RevocationScope]

    async def revoke(self, token_id: str, ttl_seconds: int) -> None:
        """Remember ``token_id`` as revoked for ``ttl_seconds``."""

    async def is_revoked(self, token_id: str) -> bool:
        """Whether ``token_id`` was revoked and the entry has not yet expired."""

    async def health_check(self) -> None:
        """Raise when the store cannot be reached (readiness)."""

    async def close(self) -> None:
        """Release any connection."""


class InMemoryTokenRevocationStore:
    """Bounded, process-local store for development and tests. Not valid for multiple replicas."""

    scope: ClassVar[RevocationScope] = RevocationScope.PROCESS

    def __init__(self, max_entries: int = 100_000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._max_entries = max_entries
        self._expiry: dict[str, float] = {}

    async def revoke(self, token_id: str, ttl_seconds: int) -> None:
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        now = monotonic()
        if len(self._expiry) >= self._max_entries:
            self._expiry = {k: v for k, v in self._expiry.items() if v > now}
            if len(self._expiry) >= self._max_entries:
                # Evict the entry closest to expiry: it protects the least remaining time.
                del self._expiry[min(self._expiry, key=lambda k: self._expiry[k])]
        self._expiry[token_id] = now + ttl_seconds

    async def health_check(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def is_revoked(self, token_id: str) -> bool:
        deadline = self._expiry.get(token_id)
        if deadline is None:
            return False
        if deadline <= monotonic():
            del self._expiry[token_id]
            return False
        return True
