"""Timeouts and disconnected requests must not open unlimited background CPU slots."""

import asyncio
import threading

import pytest

from art_sim.inventory.workload import AnalysisBusyError, AnalysisWorkload


async def test_timeout_holds_slot_until_thread_really_finishes() -> None:
    runner = AnalysisWorkload(capacity=1)
    started, release, finished = threading.Event(), threading.Event(), threading.Event()

    def work() -> int:
        started.set()
        try:
            assert release.wait(3)
            return 42
        finally:
            finished.set()

    try:
        with pytest.raises(TimeoutError):
            await runner.run("acme", work, timeout=0.05)
        assert started.is_set()
        for tenant in ("acme", "other"):
            with pytest.raises(AnalysisBusyError):
                await runner.run(tenant, lambda: 0, timeout=1)
    finally:
        release.set()
        assert await asyncio.to_thread(finished.wait, 3)
    # The completion callback runs on the event loop, not on the worker thread.
    for _ in range(20):
        try:
            assert await runner.run("other", lambda: 7, timeout=1) == 7
            break
        except AnalysisBusyError:
            await asyncio.sleep(0.01)
    else:
        pytest.fail("Analysis slot did not reopen after the actual work ended")


async def test_one_tenant_cannot_occupy_all_slots_and_cancellation_keeps_slot() -> None:
    runner = AnalysisWorkload(capacity=2)
    started, release, finished = threading.Event(), threading.Event(), threading.Event()

    def work() -> int:
        started.set()
        try:
            assert release.wait(3)
            return 1
        finally:
            finished.set()

    waiter = asyncio.create_task(runner.run("acme", work, timeout=2))
    assert await asyncio.to_thread(started.wait, 2)
    try:
        with pytest.raises(AnalysisBusyError):
            await runner.run("acme", lambda: 2, timeout=1)
        assert await runner.run("other", lambda: 3, timeout=1) == 3
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        with pytest.raises(AnalysisBusyError):
            await runner.run("acme", lambda: 4, timeout=1)
    finally:
        release.set()
        assert await asyncio.to_thread(finished.wait, 3)


async def test_worker_failure_releases_capacity() -> None:
    runner = AnalysisWorkload(capacity=1)

    def broken() -> int:
        raise ValueError("fixture")

    with pytest.raises(ValueError, match="fixture"):
        await runner.run("acme", broken, timeout=1)
    assert await runner.run("acme", lambda: 9, timeout=1) == 9


async def test_admission_bounds_async_preparation_before_a_snapshot_can_be_loaded() -> None:
    runner = AnalysisWorkload(capacity=1)
    release = asyncio.Event()
    completed = asyncio.Event()
    loads = 0

    async def load_and_analyse() -> int:
        nonlocal loads
        loads += 1
        await release.wait()
        completed.set()
        return 1

    try:
        with pytest.raises(TimeoutError):
            await runner.run_async("acme", load_and_analyse, timeout=0.01)
        for tenant in ("acme", "other"):
            with pytest.raises(AnalysisBusyError):
                await runner.run_async(tenant, load_and_analyse, timeout=1)
        assert loads == 1
    finally:
        release.set()
        await asyncio.wait_for(completed.wait(), timeout=1)
