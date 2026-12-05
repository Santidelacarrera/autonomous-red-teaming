"""Production worker entrypoint: consume the Redis stream and execute approved simulation jobs.

Built from the same environment variables and secret provider as the API
(``art_sim.api.compose``). Run with:

    python -m art_sim.worker.serve

Settlement contract per delivery: terminal / NOT_CLAIMED / INVALID_JOB results are acknowledged;
any failure (dependency outage, transient adapter error, unexpected exception) and LEASE_LOST (the
worker was fenced out after claiming) leave the message pending (``retry_later``) until the
consumer's max delivery attempts; the run is then failed best-effort (MAX_DELIVERY_ATTEMPTS) and
the message dead-lettered. The
operational store (leases + fencing) stays the correctness authority; this loop only activates it.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import socket
from collections.abc import Awaitable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Protocol
from uuid import UUID

from art_sim.platform.models import SimulationRunStatus
from art_sim.platform.ports import OperationalStore, RunReconciliationStore
from art_sim.worker.broker import BrokerSettings
from art_sim.worker.ports import BrokerJobConsumer, BrokerJobDelivery
from art_sim.worker.worker import WorkerRunResult

if TYPE_CHECKING:
    from art_sim.adapters.redis_streams_broker import RedisStreamsSettings

_LOGGER = logging.getLogger(__name__)

_RECEIVE_TIMEOUT_SECONDS = 5.0
_RECEIVE_ERROR_BACKOFF_SECONDS = 1.0
# Where LangGraph checkpoints live. shortcut: node-local SQLite (mount a volume); no server-backed
# saver exists yet, so a run resumed on another node finds no checkpoint and rebuilds the
# deterministic pre-approval state from the store's recorded decision (see DurableSimulationWorkflow).
_DEFAULT_CHECKPOINT_DB = "/app/var/worker/checkpoints.sqlite3"


class _Runner(Protocol):
    """Structural type of the worker the loop drives (lets tests inject a fake)."""

    async def run_serialized(self, payload: bytes | str) -> WorkerRunResult: ...

    async def fail_after_delivery_exhausted(self, payload: bytes | str) -> bool: ...


@dataclass(frozen=True)
class LoopSettings:
    """Delivery policy for :func:`consume_loop`."""

    max_delivery_attempts: int
    extend_visibility_every_seconds: float
    visibility_timeout_seconds: int
    shutdown_grace_seconds: float
    receive_timeout_seconds: float = _RECEIVE_TIMEOUT_SECONDS


async def consume_loop(
    consumer: BrokerJobConsumer,
    worker: _Runner,
    stop: asyncio.Event,
    settings: LoopSettings,
) -> None:
    """Receive and execute jobs one at a time until ``stop`` is set.

    shortcut: concurrency is 1 (one job in flight per process); scale by adding replicas, not threads.
    """
    while not stop.is_set():
        try:
            delivery = await consumer.receive(timeout_seconds=settings.receive_timeout_seconds)
        except Exception:
            _LOGGER.exception("Broker receive failed")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), _RECEIVE_ERROR_BACKOFF_SECONDS)
            continue
        if delivery is None:
            # An idle/paused adapter may complete immediately; always let shutdown and
            # other tasks advance even when its receive method does not suspend.
            await asyncio.sleep(0)
            continue
        job = asyncio.create_task(_handle(delivery, worker, settings), name="simulation-job")
        stopper = asyncio.create_task(stop.wait())
        await asyncio.wait({job, stopper}, return_when=asyncio.FIRST_COMPLETED)
        stopper.cancel()
        if not job.done():
            # Shutdown requested mid-job: finish within the grace period, else leave the message
            # unsettled; the lease expires and Redis redelivers it to another worker.
            _, pending = await asyncio.wait({job}, timeout=settings.shutdown_grace_seconds)
            if pending:
                job.cancel()
                await asyncio.gather(job, return_exceptions=True)
                _LOGGER.warning("Shutdown grace elapsed; in-flight job left for redelivery")
                return
        await asyncio.gather(job, return_exceptions=True)


class _Dispatcher(Protocol):
    async def dispatch(self, run_id: UUID) -> object: ...


_RECONCILE_BATCH = 50
_RECONCILE_PAGE = 200
_RECONCILE_MAX_PAGES = 25  # shortcut: list_runs is newest-first, so scan at most 5000 rows per status per pass


async def reconcile_stuck_runs(
    store: OperationalStore,
    dispatcher: _Dispatcher,
    *,
    older_than: timedelta,
    now: datetime | None = None,
    batch: int = _RECONCILE_BATCH,
) -> int:
    """Re-publish runs stuck CREATED (publish failed after commit), RESUMING (dispatch failed after the decision)
    or RUNNING with a lease that expired more than ``older_than`` ago (the job message was lost: the store was
    down past every delivery attempt). Also closes WAITING_APPROVAL runs past their review window.

    A RUNNING run with a live lease is never re-dispatched; the job's message id is stable per (run, attempt),
    so the broker's dedup key swallows a job that is merely still queued, and lease fencing in
    ``acquire_execution`` makes any residual duplicate a harmless NOT_CLAIMED.
    """
    cutoff = (now or datetime.now(UTC)) - older_than
    redispatched = 0
    reconcilable = store if isinstance(store, RunReconciliationStore) else None
    if reconcilable is not None:
        try:
            if expired := await reconcilable.expire_pending_approvals(limit=batch):
                _LOGGER.info("Closed %d approval request(s) past their review window", expired)
        except Exception:
            _LOGGER.warning("Could not expire pending approvals", exc_info=True)
    for status in (SimulationRunStatus.CREATED, SimulationRunStatus.RESUMING):
        for page in range(_RECONCILE_MAX_PAGES):
            runs = await store.list_runs(limit=_RECONCILE_PAGE, offset=page * _RECONCILE_PAGE, status=status)
            for run in runs:
                updated = run.updated_at if run.updated_at.tzinfo else run.updated_at.replace(tzinfo=UTC)
                if updated > cutoff:
                    continue
                if redispatched >= batch:
                    return redispatched
                try:
                    await dispatcher.dispatch(run.run_id)
                    redispatched += 1
                except Exception:
                    _LOGGER.warning("Could not re-dispatch stuck run %s", run.run_id, exc_info=True)
            if len(runs) < _RECONCILE_PAGE:
                break
    if reconcilable is not None and redispatched < batch:
        for run in await reconcilable.list_orphaned_runs(lease_expired_before=cutoff, limit=batch - redispatched):
            try:
                await dispatcher.dispatch(run.run_id)
                redispatched += 1
            except Exception:
                _LOGGER.warning("Could not re-dispatch orphaned run %s", run.run_id, exc_info=True)
    return redispatched


async def reconcile_loop(
    store: OperationalStore,
    dispatcher: _Dispatcher,
    stop: asyncio.Event,
    *,
    older_than: timedelta,
    interval_seconds: float,
) -> None:
    """Run :func:`reconcile_stuck_runs` periodically until ``stop`` is set; a failed pass never ends the loop."""
    while not stop.is_set():
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), interval_seconds)
        if stop.is_set():
            return
        try:
            count = await reconcile_stuck_runs(store, dispatcher, older_than=older_than)
            if count:
                _LOGGER.info("Re-dispatched %d stuck run(s)", count)
        except Exception:
            _LOGGER.exception("Run reconciliation pass failed")


async def _handle(item: BrokerJobDelivery, worker: _Runner, settings: LoopSettings) -> None:
    extender = asyncio.create_task(_extend_visibility(item, settings))
    try:
        result = await worker.run_serialized(item.payload)
    except Exception as error:  # noqa: BLE001 - dependency outage, transient error or bug: never lose the job
        _LOGGER.warning(
            "Job failed (%s) on delivery %s; dependency_category=%s",
            type(error).__name__, item.delivery_attempt, _dependency_category(error),
        )
        await _retry_or_dead_letter(item, worker, settings)
    else:
        _LOGGER.info("Job settled: %s", result.value)
        if result is WorkerRunResult.LEASE_LOST:
            await _retry_or_dead_letter(item, worker, settings)
        else:
            await _settle(item.acknowledge())
    finally:
        extender.cancel()
        await asyncio.gather(extender, return_exceptions=True)


def _dependency_category(error: BaseException) -> str:
    """Classify a bounded cause chain without logging database messages or identifiers."""
    categories = {
        "42501": "permission",
        "23503": "integrity", "23505": "integrity", "23514": "integrity",
        "42P01": "schema", "42703": "schema",
        "08006": "connectivity", "08003": "connectivity", "57P01": "connectivity",
    }
    cause: BaseException | None = error
    for _ in range(4):
        if cause is None:
            break
        state = getattr(cause, "sqlstate", None)
        if isinstance(state, str) and state in categories:
            return categories[state]
        cause = cause.__cause__
    return "unavailable"


async def _retry_or_dead_letter(
    item: BrokerJobDelivery, worker: _Runner, settings: LoopSettings
) -> None:
    if item.delivery_attempt < settings.max_delivery_attempts:
        await _settle(item.retry_later())
        return
    # Last delivery: end the run FAILED instead of leaving it RUNNING forever behind a dead letter.
    try:
        await worker.fail_after_delivery_exhausted(item.payload)
    except Exception:
        _LOGGER.exception("Could not fail run after delivery attempts were exhausted")
    await _settle(item.dead_letter("MAX_DELIVERY_ATTEMPTS"))


def _streams_settings(broker: BrokerSettings) -> RedisStreamsSettings:
    """Namespace Redis keys by the configured queue so environments sharing a Redis stay apart.

    ``queue_name`` is deliberately not sanitised: a value outside the key-prefix pattern (``/`` or
    longer than 64 characters) fails validation at startup instead of silently sharing keys.
    """
    from art_sim.adapters.redis_streams_broker import RedisStreamsSettings

    return RedisStreamsSettings(
        key_prefix=broker.queue_name, visibility_timeout_seconds=broker.visibility_timeout_seconds
    )


async def _settle(operation: Awaitable[None]) -> None:
    """A settlement failure leaves the message pending; redelivering a settled run is NOT_CLAIMED."""
    try:
        await operation
    except Exception:
        _LOGGER.exception("Could not settle broker delivery")


async def _extend_visibility(delivery: BrokerJobDelivery, settings: LoopSettings) -> None:
    """Keep the message invisible to other consumers while the job (and its lease heartbeat) runs."""
    while True:
        await asyncio.sleep(settings.extend_visibility_every_seconds)
        with contextlib.suppress(Exception):
            await delivery.extend_visibility(settings.visibility_timeout_seconds)


async def _serve() -> None:
    # Imported here so the consume loop (and its tests) does not pull in the whole API composition.
    from art_sim.adapters.otlp_telemetry import OtlpTelemetrySink
    from art_sim.adapters.postgres_store import PostgresOperationalStore, create_coordinator_pool
    from art_sim.adapters.redis_streams_broker import (
        RedisStreamsBrokerTransport,
        RedisStreamsJobConsumer,
    )
    from art_sim.adapters.secret_provider_factory import secret_provider_from_environment
    from art_sim.api.compose import (
        DEFAULT_PRODUCTION_APPROVAL_TTL_SECONDS,
        _require_honoured_providers,
        _required_env,
    )
    from art_sim.api.services import ScenarioCatalog
    from art_sim.platform.checkpoint import sqlite_langgraph_checkpointer
    from art_sim.platform.config import (
        OperationalSettings,
        RuntimeEnvironment,
        approval_ttl_from_environment,
    )
    from art_sim.platform.production_config import ProductionDependencySettings
    from art_sim.worker.dispatcher import BrokerSimulationDispatcher
    from art_sim.worker.fixtures import shadow_scenario_catalog
    from art_sim.worker.shadow import InMemoryScenarioRepository
    from art_sim.worker.worker import SimulationWorker, WorkerSettings
    from art_sim.worker.workflow import DurableSimulationWorkflow

    dependency_settings = ProductionDependencySettings.from_environment()
    _require_honoured_providers(dependency_settings)
    operational_settings = OperationalSettings(
        environment=RuntimeEnvironment.PRODUCTION,
        approval_secret_name=dependency_settings.secrets.approval_hmac_secret_name,
    )
    broker = dependency_settings.broker
    secret_provider = secret_provider_from_environment(dependency_settings.secrets.provider.value)

    async with AsyncExitStack() as stack:
        stack.push_async_callback(secret_provider.close)
        database_dsn = (
            await secret_provider.get_secret(dependency_settings.secrets.database_secret_name)
        ).get_secret_value()
        broker_url = (
            await secret_provider.get_secret(dependency_settings.secrets.broker_secret_name)
        ).get_secret_value()
        approval_secret = await operational_settings.approval_secret_async(secret_provider)

        pool = await create_coordinator_pool(
            database_dsn,
            min_size=dependency_settings.database.pool_min_size,
            max_size=dependency_settings.database.pool_max_size,
        )
        store = PostgresOperationalStore(
            pool, approval_ttl=approval_ttl_from_environment(DEFAULT_PRODUCTION_APPROVAL_TTL_SECONDS)
        )
        stack.push_async_callback(store.close)
        await store.initialize()

        identity = f"{socket.gethostname()}-{os.getpid()}"[:80]
        consumer = RedisStreamsJobConsumer.from_url(
            broker_url,
            identity,
            _streams_settings(broker),
        )
        stack.push_async_callback(consumer.close)
        telemetry = OtlpTelemetrySink.from_endpoint(
            _required_env("ART_OTLP_ENDPOINT"), health_url=os.getenv("ART_OTLP_HEALTH_URL") or None
        )
        stack.push_async_callback(telemetry.close)

        scenarios = shadow_scenario_catalog()
        checkpoint_db = Path(os.getenv("ART_WORKER_CHECKPOINT_DB", _DEFAULT_CHECKPOINT_DB))
        checkpointer = await stack.enter_async_context(sqlite_langgraph_checkpointer(checkpoint_db))
        # The lease must expire before Redis may redeliver the message, or a redelivery of a job
        # whose owner just died would find a live lease, be acknowledged as NOT_CLAIMED and be lost.
        lease_seconds = min(300, max(1, broker.visibility_timeout_seconds * 2 // 3))
        worker = SimulationWorker(
            store,
            ScenarioCatalog(tuple(item.scenario_id for item in scenarios)),
            InMemoryScenarioRepository(scenarios),
            DurableSimulationWorkflow(checkpointer, approval_secret),
            owner_id=f"worker-{identity}",
            telemetry=telemetry,
            settings=WorkerSettings(lease_seconds=lease_seconds),
        )

        stop = asyncio.Event()
        _install_signal_handlers(stop)
        publisher = RedisStreamsBrokerTransport.from_url(broker_url, _streams_settings(broker))
        stack.push_async_callback(publisher.close)
        reconciler = asyncio.create_task(
            reconcile_loop(
                store,
                BrokerSimulationDispatcher(store, publisher),
                stop,
                older_than=timedelta(seconds=broker.visibility_timeout_seconds),
                interval_seconds=max(10.0, broker.visibility_timeout_seconds / 2),
            ),
            name="run-reconciler",
        )
        _LOGGER.info("Simulation worker consuming as %s", identity)
        try:
            await consume_loop(
                consumer,
                worker,
                stop,
                LoopSettings(
                    max_delivery_attempts=broker.max_delivery_attempts,
                    extend_visibility_every_seconds=max(1.0, lease_seconds / 3),
                    visibility_timeout_seconds=broker.visibility_timeout_seconds,
                    shutdown_grace_seconds=broker.shutdown_grace_seconds,
                ),
            )
        finally:
            stop.set()
            await asyncio.gather(reconciler, return_exceptions=True)
        _LOGGER.info("Simulation worker stopped")


def _install_signal_handlers(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows event loops
            signal.signal(sig, lambda *_: loop.call_soon_threadsafe(stop.set))


def main() -> None:
    """Synchronous console entrypoint used by the container command."""
    logging.basicConfig(level=os.getenv("ART_LOG_LEVEL", "INFO"))
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
