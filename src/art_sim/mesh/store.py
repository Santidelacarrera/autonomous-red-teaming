"""Durable-state contract for the mesh (incidents + audit chain) and the in-memory implementation."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Protocol

from art_sim.mesh.orchestrator import Incident

MAX_INCIDENTS_PER_ORGANIZATION = 5_000


class MeshStoreError(Exception):
    """Storage failed or would break an invariant (sequence gap, size bound); callers fail closed."""


class MeshStore(Protocol):
    """Every call is scoped to one organization; there is no cross-tenant read."""

    @property
    def durable(self) -> bool: ...

    def lock(self, organization_id: str) -> AbstractAsyncContextManager[None]:
        """Serialize mutations of one organization across every replica."""

    async def load(self, organization_id: str) -> tuple[list[Incident], list[dict[str, object]]]:
        """All incidents and the whole audit chain of the organization."""

    async def commit(
        self, organization_id: str, incidents: Sequence[Incident], envelopes: Sequence[dict[str, object]]
    ) -> None:
        """Atomically upsert incidents and append audit envelopes (``seq`` must continue the chain)."""


class InMemoryMeshStore:
    """Process-local store for development and tests. Not shared, not durable."""

    durable = False

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._incidents: dict[str, dict[str, str]] = defaultdict(dict)
        self._audit: dict[str, list[dict[str, object]]] = defaultdict(list)

    @asynccontextmanager
    async def lock(self, organization_id: str) -> AsyncIterator[None]:
        async with self._locks[organization_id]:
            yield

    async def load(self, organization_id: str) -> tuple[list[Incident], list[dict[str, object]]]:
        rows = self._incidents.get(organization_id, {})
        return [Incident.model_validate_json(v) for v in rows.values()], [dict(e) for e in self._audit.get(organization_id, [])]

    async def commit(
        self, organization_id: str, incidents: Sequence[Incident], envelopes: Sequence[dict[str, object]]
    ) -> None:
        chain = self._audit[organization_id]
        if any(e["seq"] != len(chain) + i for i, e in enumerate(envelopes)):
            raise MeshStoreError("audit sequence does not continue the stored chain")
        rows = self._incidents[organization_id]
        if len(rows) + sum(str(i.incident_id) not in rows for i in incidents) > MAX_INCIDENTS_PER_ORGANIZATION:
            raise MeshStoreError("incident bound exceeded")
        for inc in incidents:
            if inc.organization_id != organization_id:
                raise MeshStoreError("incident belongs to another organization")
            rows[str(inc.incident_id)] = inc.model_dump_json()
        chain.extend(dict(e) for e in envelopes)
