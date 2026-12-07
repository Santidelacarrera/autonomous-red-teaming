"""Collector readiness rejects redirects and errors without consuming response bodies."""
from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from art_sim.adapters.otlp_telemetry import _http_probe
from art_sim.domain.exceptions import DependencyUnavailableError


@pytest.mark.parametrize("status", [200, 204, 302, 503])
async def test_probe_uses_status_without_consuming_body(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    reads: list[bool] = []
    requests: list[httpx.Request] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            reads.append(True)
            yield b"untrusted-health-response"

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status, headers={"Location": "https://foreign.invalid"}, stream=Body())

    original = httpx.AsyncClient

    def client(**kwargs: Any) -> httpx.AsyncClient:
        assert kwargs["trust_env"] is False
        return original(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    if status == 200:
        await _http_probe("https://collector.invalid/health")
    else:
        with pytest.raises(DependencyUnavailableError, match="Telemetry backend is unavailable"):
            await _http_probe("https://collector.invalid/health")
    assert len(requests) == 1
    assert reads == []
