"""Bound CPU work even when a caller times out or disconnects.

Cancelling ``asyncio.to_thread`` does not stop its thread. Admission therefore belongs
to the task doing the work, not to the HTTP request waiting for its result. There is
no waiting queue: overload fails quickly and leaves capacity for other API traffic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import TypeVar

from art_sim.domain.exceptions import GraphEngineError

T = TypeVar("T")


class AnalysisBusyError(GraphEngineError):
    """The process or this organization already has its allowed analysis work in flight."""


class AnalysisWorkload:
    """At most two CPU jobs per service instance and one per organization.

    All admission decisions run on the service's event loop without an intervening
    await. A detached task holds its slot until the actual thread finishes. This is
    a per-process bulkhead; replicas must still have orchestrator CPU/memory limits.
    """

    def __init__(self, capacity: int = 2) -> None:
        if type(capacity) is not int or capacity < 1:
            raise ValueError("analysis capacity must be a positive integer")
        self._capacity = capacity
        self._active: dict[str, asyncio.Task[object]] = {}

    async def run(self, organization_id: str, work: Callable[[], T], timeout: float) -> T:
        return await self.run_async(organization_id, lambda: asyncio.to_thread(work), timeout)

    async def run_async(
        self, organization_id: str, work: Callable[[], Awaitable[T]], timeout: float,
    ) -> T:
        """Admit before loading snapshots as well as before scheduling CPU work."""
        if organization_id in self._active or len(self._active) >= self._capacity:
            raise AnalysisBusyError("Analysis capacity is temporarily occupied")

        async def execute() -> T:
            return await work()

        task = asyncio.create_task(execute())
        self._active[organization_id] = task

        def finished(done: asyncio.Task[T]) -> None:
            if self._active.get(organization_id) is done:
                del self._active[organization_id]
            # A disconnected waiter cannot retrieve a later exception. Observe it here
            # as well so asyncio does not leak it into an unhandled-task log.
            if not done.cancelled():
                done.exception()

        task.add_done_callback(finished)
        return await asyncio.wait_for(asyncio.shield(task), timeout)
