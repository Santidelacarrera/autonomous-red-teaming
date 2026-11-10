"""Redis token-revocation store: shared visibility between replicas, expiry and fail-closed errors."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator

import pytest
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from art_sim.adapters.redis_token_revocation import RedisTokenRevocationStore
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.security.revocation import RevocationScope


@pytest.fixture
async def store(redis_client: Redis) -> AsyncGenerator[RedisTokenRevocationStore]:
    yield RedisTokenRevocationStore(redis_client, key_prefix="test:revoked")


async def test_declares_distributed_scope() -> None:
    assert RedisTokenRevocationStore.scope is RevocationScope.DISTRIBUTED


async def test_revocation_is_visible_to_every_replica_sharing_the_redis(
    store: RedisTokenRevocationStore, redis_client: Redis
) -> None:
    other_replica = RedisTokenRevocationStore(redis_client, key_prefix="test:revoked")
    assert not await other_replica.is_revoked("jti-1")
    await store.revoke("jti-1", 60)
    assert await other_replica.is_revoked("jti-1")  # a replica that never saw the logout still refuses it
    assert not await other_replica.is_revoked("jti-2")


async def test_only_the_token_id_is_stored_and_it_expires(
    store: RedisTokenRevocationStore, redis_client: Redis
) -> None:
    await store.revoke("sha256:abc", 1)
    keys = [key async for key in redis_client.scan_iter("test:revoked:*")]
    assert keys == [b"test:revoked:sha256:abc"]
    assert 0 < await redis_client.ttl("test:revoked:sha256:abc") <= 1
    await asyncio.sleep(1.2)
    assert not await store.is_revoked("sha256:abc")  # Redis dropped it once the token could not be accepted anyway


async def test_invalid_ttl_is_rejected(store: RedisTokenRevocationStore) -> None:
    with pytest.raises(ValueError, match="ttl_seconds"):
        await store.revoke("x", 0)


class _DownClient:
    async def set(self, *args: object, **kwargs: object) -> None:
        raise RedisConnectionError("down")

    async def exists(self, *args: object, **kwargs: object) -> int:
        raise RedisConnectionError("down")

    async def ping(self) -> None:
        raise RedisConnectionError("down")


async def test_redis_failures_surface_as_dependency_unavailable() -> None:
    broken = RedisTokenRevocationStore(_DownClient())  # type: ignore[arg-type]
    with pytest.raises(DependencyUnavailableError):
        await broken.is_revoked("x")  # fail closed: callers must not treat "unknown" as "not revoked"
    with pytest.raises(DependencyUnavailableError):
        await broken.revoke("x", 5)
    with pytest.raises(DependencyUnavailableError):
        await broken.health_check()
