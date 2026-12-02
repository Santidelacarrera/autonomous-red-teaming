"""Redis adapters must bound every socket operation so a hung Redis fails closed, not forever."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncGenerator
from typing import Any

import pytest

from art_sim.adapters.redis_rate_limiter import RedisRateLimiter
from art_sim.adapters.redis_streams_broker import (
    RedisStreamsBrokerTransport,
    RedisStreamsJobConsumer,
)
from art_sim.adapters.redis_token_revocation import RedisTokenRevocationStore
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.security.rate_limit import RateLimitPolicy


def _kwargs(client: Any) -> dict[str, Any]:
    return dict(client.connection_pool.connection_kwargs)


def test_from_url_sets_socket_timeouts_and_health_check() -> None:
    for adapter in (
        RedisStreamsBrokerTransport.from_url("redis://127.0.0.1:1/0"),
        RedisRateLimiter.from_url("redis://127.0.0.1:1/0"),
        RedisTokenRevocationStore.from_url("redis://127.0.0.1:1/0"),
    ):
        kwargs = _kwargs(adapter._client)
        assert kwargs["socket_timeout"] == 5.0
        assert kwargs["socket_connect_timeout"] == 5.0
        assert kwargs["health_check_interval"] == 30


def test_consumer_socket_timeout_exceeds_the_xreadgroup_block_time() -> None:
    consumer = RedisStreamsJobConsumer.from_url(
        "redis://127.0.0.1:1/0", "w1", timeout_seconds=5.0, max_block_seconds=30.0
    )
    assert _kwargs(consumer._client)["socket_timeout"] == 35.0


@pytest.fixture
async def hung_redis_url() -> AsyncGenerator[str]:
    """A TCP listener that accepts connections and never replies."""

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.read()  # until the client gives up
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield f"redis://127.0.0.1:{port}/0"
    finally:
        server.close()


async def test_rate_limiter_fails_closed_quickly_against_a_hung_redis(hung_redis_url: str) -> None:
    limiter = RedisRateLimiter.from_url(hung_redis_url, timeout_seconds=0.2)
    started = time.monotonic()
    with pytest.raises(DependencyUnavailableError):
        await limiter.consume("1.2.3.4", RateLimitPolicy("login", requests=3, window_seconds=60))
    assert time.monotonic() - started < 5
    await limiter.close()


async def test_token_revocation_fails_closed_quickly_against_a_hung_redis(hung_redis_url: str) -> None:
    store = RedisTokenRevocationStore.from_url(hung_redis_url, timeout_seconds=0.2)
    started = time.monotonic()
    with pytest.raises(DependencyUnavailableError):
        await store.is_revoked("jti-1")
    assert time.monotonic() - started < 5
    await store.close()
