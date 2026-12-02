"""Redis-backed token revocation store, shared by every API replica.

``SET key 1 EX ttl`` records a revocation and lets Redis expire it when the token could no longer
be accepted anyway; ``EXISTS`` checks it. Only token ids (``jti`` or a SHA-256 fingerprint) are
stored, never a token. If Redis is unreachable the lookup raises ``DependencyUnavailableError`` so
authentication fails closed (HTTP 503) instead of silently accepting a possibly revoked token.

The ``redis`` dependency is optional (``pip install .[redis]``).
"""

from __future__ import annotations

from typing import ClassVar

from redis.asyncio import Redis
from redis.exceptions import RedisError

from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.security.revocation import RevocationScope

# A hung Redis must fail closed (RedisError -> DependencyUnavailableError), not stall requests forever.
_DEFAULT_TIMEOUT_SECONDS = 5.0
_HEALTH_CHECK_INTERVAL_SECONDS = 30


class RedisTokenRevocationStore:
    """Distributed revocation list over a shared Redis instance."""

    scope: ClassVar[RevocationScope] = RevocationScope.DISTRIBUTED

    def __init__(self, client: Redis, key_prefix: str = "art-sim:revoked") -> None:
        self._client = client
        self._prefix = key_prefix

    @classmethod
    def from_url(
        cls,
        url: str,
        key_prefix: str = "art-sim:revoked",
        *,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    ) -> RedisTokenRevocationStore:
        """Build an adapter from a redis(s):// URL owned by the deployment."""
        client = Redis.from_url(
            url,
            decode_responses=False,
            socket_connect_timeout=timeout_seconds,
            socket_timeout=timeout_seconds,
            health_check_interval=_HEALTH_CHECK_INTERVAL_SECONDS,
        )
        return cls(client, key_prefix)

    async def revoke(self, token_id: str, ttl_seconds: int) -> None:
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        try:
            await self._client.set(f"{self._prefix}:{token_id}", b"1", ex=ttl_seconds)
        except RedisError as error:
            raise DependencyUnavailableError("Token revocation store is unavailable") from error

    async def is_revoked(self, token_id: str) -> bool:
        try:
            return bool(await self._client.exists(f"{self._prefix}:{token_id}"))
        except RedisError as error:
            raise DependencyUnavailableError("Token revocation store is unavailable") from error

    async def health_check(self) -> None:
        """Readiness probe."""
        try:
            await self._client.ping()
        except RedisError as error:
            raise DependencyUnavailableError("Token revocation store is unavailable") from error

    async def close(self) -> None:
        """Release the connection pool."""
        await self._client.aclose()
