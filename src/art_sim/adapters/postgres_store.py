"""PostgreSQL operational store — the server-grade production persistence adapter.

Implements the full ``OperationalStore`` / ``ServerOperationalStore`` contract on PostgreSQL
with asyncpg, mirroring the logic of the SQLite development store. It is the coordination
authority for distributed workers: one live owner per run, expiring leases, monotonic
fencing tokens, idempotent API creation, approval compare-and-set, immutable results/reviews,
and an append-only audit trail.

Concurrency: each read-modify-write operation opens a transaction and takes a row lock on the
run (``SELECT ... FOR UPDATE``), which is the PostgreSQL equivalent of the SQLite store's
``BEGIN IMMEDIATE`` write serialization. Timestamps are stored as ``timestamptz`` and compared
by the database, not as strings.

``asyncpg`` is an opt-in extra (``pip install .[postgres]``). Core code never imports it.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import inspect
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, TypeVar
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import asyncpg

from art_sim.domain.exceptions import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    ConfigurationError,
    DependencyUnavailableError,
)
from art_sim.platform.lifecycle import SimulationRunStateMachine
from art_sim.platform.models import (
    AuditEvent,
    ExecutionClaim,
    SimulationRun,
    SimulationRunStatus,
    WorkflowCheckpoint,
)
from art_sim.platform.ports import OperationalStoreCapability
from art_sim.platform.sqlite import CheckpointCorruptionError, LeaseLostError, OperationalStoreError
from art_sim.platform.summary import POSTGRES_SUMMARY, SimulationSummary, summarize
from art_sim.remediation.models import ApprovalDecision, ApprovalStatus
from art_sim.worker.models import SimulationArtifacts, SimulationReview

# Runs deleted per retention transaction (bounded lock/WAL footprint on a large backlog).
_PURGE_BATCH_SIZE = 1000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS simulation_runs (
  run_id UUID PRIMARY KEY, payload TEXT NOT NULL, status TEXT NOT NULL,
  approval_status TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS workflow_checkpoints (
  run_id UUID PRIMARY KEY REFERENCES simulation_runs(run_id), payload TEXT NOT NULL,
  checksum TEXT NOT NULL, checkpoint_version INTEGER NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  sequence BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, event_id UUID UNIQUE NOT NULL,
  run_id UUID NOT NULL REFERENCES simulation_runs(run_id), payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_idempotency (
  idempotency_key TEXT PRIMARY KEY, run_id UUID NOT NULL, scenario_id TEXT NOT NULL
);
ALTER TABLE api_idempotency DROP CONSTRAINT IF EXISTS api_idempotency_run_id_fkey;
ALTER TABLE simulation_runs ADD COLUMN IF NOT EXISTS organization_id TEXT
  GENERATED ALWAYS AS (COALESCE((payload::jsonb)->>'organization_id', 'default')) STORED;
CREATE INDEX IF NOT EXISTS ix_simulation_runs_organization_updated_at
  ON simulation_runs (organization_id, updated_at DESC);
CREATE TABLE IF NOT EXISTS worker_leases (
  run_id UUID PRIMARY KEY REFERENCES simulation_runs(run_id), owner_id TEXT NOT NULL,
  attempt INTEGER NOT NULL, fencing_token BIGINT NOT NULL, acquired_at TIMESTAMPTZ NOT NULL,
  lease_expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS simulation_results (
  run_id UUID PRIMARY KEY REFERENCES simulation_runs(run_id), workflow_version TEXT NOT NULL,
  payload TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS simulation_reviews (
  run_id UUID PRIMARY KEY REFERENCES simulation_runs(run_id), workflow_version TEXT NOT NULL,
  payload TEXT NOT NULL, checksum TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
"""

# Row-level security (migration 0003) hides every row from a connection that does not declare a
# scope. The trusted coordinator declares it in the connection *startup packet* and, because
# poolers (Supavisor, PgBouncer, RDS Proxy) drop custom startup parameters, also with a session
# ``SET`` on connect and inside the reset query asyncpg already runs on release (after its
# ``RESET ALL``), so it costs no extra round trip. See docs/operational-store.md.
COORDINATOR_SERVER_SETTINGS: dict[str, str] = {"app.scope": "coordinator"}
_DECLARE_SCOPE = "SET app.scope = 'coordinator';"


async def _declare_scope(conn: asyncpg.Connection) -> None:
    await conn.execute(_DECLARE_SCOPE)


async def _reset_keeping_scope(conn: asyncpg.Connection) -> None:
    # The pool has already rolled back any open transaction; this is asyncpg's own reset + the scope.
    await conn.execute(f"{conn.get_reset_query()}\n{_DECLARE_SCOPE}")


# Everything a database that is down, saturated or restarting can raise: a refused/reset socket
# (OSError, incl. TimeoutError from the acquire/command timeouts), a closed connection or pool
# (InterfaceError) and server-side errors (PostgresError). Adapters map these to a store error the
# API answers as 503 instead of an unhandled 500.
DB_ERRORS: tuple[type[BaseException], ...] = (asyncpg.PostgresError, asyncpg.InterfaceError, OSError)


class _BoundedPool(asyncpg.Pool):  # type: ignore[misc]
    """asyncpg pool whose ``acquire()`` never waits forever (pool exhaustion must not hang a request)."""

    acquire_timeout: float = 10.0

    def acquire(self, *, timeout: float | None = None) -> Any:
        return super().acquire(timeout=self.acquire_timeout if timeout is None else timeout)


def _refuse_transaction_pooler(dsn: str) -> None:
    """Fail closed on a transaction-mode pooler: the store relies on session SET and prepared statements."""
    try:
        parts = urlsplit(dsn)
        port, flags = parts.port, parse_qs(parts.query).get("pgbouncer", [])
    except ValueError:  # not a URL DSN (key=value form) or a malformed port: nothing to inspect here
        return
    if port == 6543 or any(v.lower() == "true" for v in flags):
        raise ConfigurationError(
            "The database DSN points at a transaction-mode pooler (port 6543 / pgbouncer=true), which breaks "
            "session settings and prepared statements; use the session pooler (port 5432) or a direct connection."
        )


async def create_coordinator_pool(
    dsn: str,
    *,
    min_size: int = 2,
    max_size: int = 20,
    connect_timeout: float = 10.0,
    acquire_timeout: float = 10.0,
    command_timeout: float = 30.0,
) -> asyncpg.Pool:
    """Create an asyncpg pool whose connections carry the coordinator scope.

    Every pool handed to :class:`PostgresOperationalStore` must come from here: with row-level
    security on, a pool without the scope sees zero rows (and every health check fails closed).
    Behind a pooler use *session* mode: transaction pooling cannot keep session state.

    Timeouts bound every wait: opening a connection, waiting for a free one and each statement.
    """
    _refuse_transaction_pooler(dsn)
    pool = _BoundedPool(
        dsn, min_size=min_size, max_size=max_size, max_queries=50000, max_inactive_connection_lifetime=300.0,
        loop=None, connection_class=asyncpg.Connection, record_class=asyncpg.Record,
        server_settings=COORDINATOR_SERVER_SETTINGS, init=_declare_scope, reset=_reset_keeping_scope,
        timeout=connect_timeout, command_timeout=command_timeout,
    )
    pool.acquire_timeout = acquire_timeout
    await pool
    return pool


_T = TypeVar("_T")


def _unavailable_on_db_error(cls: type[_T]) -> type[_T]:
    """Make every public coroutine of the store raise a mapped 503 error when the database fails."""

    def guard(method: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(method)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return await method(*args, **kwargs)
            except DB_ERRORS as exc:
                raise DependencyUnavailableError("Operational store is unavailable") from exc

        return wrapper

    for name, member in list(vars(cls).items()):
        if not name.startswith("_") and inspect.iscoroutinefunction(member):
            setattr(cls, name, guard(member))
    return cls


_TABLE_NAMES = (
    "simulation_runs",
    "workflow_checkpoints",
    "audit_events",
    "api_idempotency",
    "worker_leases",
    "simulation_results",
    "simulation_reviews",
)

# Ends a lease. The fencing token is bumped so a heartbeat renew that was already in flight (it read its
# clock before the release committed, so ``lease_expires_at > now`` would still hold) cannot revive it.
_END_LEASE = "UPDATE worker_leases SET lease_expires_at=$1, fencing_token=fencing_token+1 WHERE run_id=$2"

_EXECUTABLE = frozenset(
    {SimulationRunStatus.CREATED, SimulationRunStatus.RUNNING, SimulationRunStatus.RESUMING}
)


@_unavailable_on_db_error
class PostgresOperationalStore:
    """Server-grade asyncpg operational store implementing the full coordination contract."""

    deployment_capability: ClassVar[OperationalStoreCapability] = (
        OperationalStoreCapability.SERVER_GRADE
    )

    def __init__(
        self,
        pool: asyncpg.Pool,
        *,
        clock: Callable[[], datetime] | None = None,
        approval_ttl: timedelta | None = None,
    ) -> None:
        """Inject a configured asyncpg pool; the deployment owns its lifecycle and DSN.

        ``approval_ttl`` closes the human review window: a decision recorded later than
        this long after the run entered ``WAITING_APPROVAL`` is refused inside the same
        row-locked transaction as the compare-and-set (``None`` keeps the window open).
        """
        if approval_ttl is not None and approval_ttl <= timedelta(0):
            raise ConfigurationError("Approval TTL must be positive")
        self._pool = pool
        self._clock = clock or (lambda: datetime.now(UTC))
        self._approval_ttl = approval_ttl

    @classmethod
    async def from_dsn(cls, dsn: str, *, min_size: int = 2, max_size: int = 20) -> PostgresOperationalStore:
        """Build a store over a new connection pool for the given DSN."""
        return cls(await create_coordinator_pool(dsn, min_size=min_size, max_size=max_size))

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            raise ConfigurationError("Operational store clock must be timezone-aware")
        return now

    async def initialize(self) -> None:
        """Create the schema idempotently before accepting any work.

        When migrations already created every table (the production path) this issues no DDL,
        so the application can run as an unprivileged role that holds no ``CREATE`` right --
        a precondition for row-level security to mean anything (superusers bypass it).
        """
        async with self._pool.acquire() as conn:
            present = await conn.fetchval(
                "SELECT count(*) FROM unnest($1::text[]) AS t(name) WHERE to_regclass(t.name) IS NOT NULL",
                list(_TABLE_NAMES),
            )
            # The tenant column comes from migration 0003; a development database built by an older
            # _SCHEMA lacks it, and list_runs filters on it.
            has_tenant_column = await conn.fetchval(
                "SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('simulation_runs') "
                "AND attname = 'organization_id' AND NOT attisdropped)"
            )
            if present != len(_TABLE_NAMES) or not has_tenant_column:
                await conn.execute(_SCHEMA)

    # ---- checkpoints -------------------------------------------------------------------

    async def save_checkpoint(self, checkpoint: WorkflowCheckpoint) -> None:
        payload = checkpoint.model_dump_json()
        checksum = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        async with self._pool.acquire() as conn, conn.transaction():
            exists = await conn.fetchval(
                "SELECT 1 FROM simulation_runs WHERE run_id=$1", checkpoint.run_id
            )
            if exists is None:
                raise OperationalStoreError("Cannot checkpoint an unknown simulation run")
            await conn.execute(
                """INSERT INTO workflow_checkpoints(run_id,payload,checksum,checkpoint_version,created_at)
                   VALUES($1,$2,$3,$4,$5)
                   ON CONFLICT(run_id) DO UPDATE SET payload=excluded.payload,
                     checksum=excluded.checksum,checkpoint_version=excluded.checkpoint_version,
                     created_at=excluded.created_at""",
                checkpoint.run_id, payload, checksum, checkpoint.checkpoint_version, checkpoint.created_at,
            )

    async def load_checkpoint(self, run_id: UUID) -> WorkflowCheckpoint:
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT payload,checksum FROM workflow_checkpoints WHERE run_id=$1", run_id
            )
        if row is None:
            raise OperationalStoreError("Checkpoint does not exist")
        payload = str(row["payload"])
        if not hmac.compare_digest(hashlib.sha256(payload.encode("utf-8")).hexdigest(), str(row["checksum"])):
            raise CheckpointCorruptionError("Checkpoint integrity verification failed")
        try:
            return WorkflowCheckpoint.model_validate_json(payload)
        except ValueError as error:
            raise CheckpointCorruptionError("Checkpoint schema validation failed") from error

    # ---- run creation / reads ----------------------------------------------------------

    async def create_run(self, run: SimulationRun) -> None:
        async with self._pool.acquire() as conn, conn.transaction():
            try:
                await conn.execute(
                    "INSERT INTO simulation_runs(run_id,payload,status,approval_status,updated_at) VALUES($1,$2,$3,$4,$5)",
                    run.run_id, run.model_dump_json(), run.status.value, run.approval_status.value, run.updated_at,
                )
            except asyncpg.UniqueViolationError as error:
                raise OperationalStoreError("Simulation run already exists") from error
            await self._append_event(conn, AuditEvent(run_id=run.run_id, event_type="simulation.created", actor=run.created_by, status="pending"))

    async def create_run_idempotent(self, run: SimulationRun, idempotency_key: str) -> tuple[SimulationRun, bool]:
        if not 8 <= len(idempotency_key) <= 128 or not idempotency_key.replace("-", "").replace("_", "").isalnum():
            raise ValueError("Idempotency key is invalid")
        async with self._pool.acquire() as conn, conn.transaction():
            # Serialize concurrent requests with the same key: the loser blocks here until the winner
            # commits, then replays its run instead of racing the INSERT (FOR UPDATE locks no absent row).
            await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"idempotency:{idempotency_key}")
            existing = await conn.fetchrow(
                "SELECT run_id,scenario_id FROM api_idempotency WHERE idempotency_key=$1 FOR UPDATE", idempotency_key
            )
            if existing is not None:
                if existing["scenario_id"] != run.scenario_id:
                    raise OperationalStoreError("Idempotency key was already used for another scenario")
                payload = await conn.fetchval("SELECT payload FROM simulation_runs WHERE run_id=$1", existing["run_id"])
                if payload is None:
                    raise OperationalStoreError(
                        "Idempotency key was already used by a run that retention has since purged"
                    )
                return SimulationRun.model_validate_json(str(payload)), False
            try:
                await conn.execute(
                    "INSERT INTO simulation_runs(run_id,payload,status,approval_status,updated_at) VALUES($1,$2,$3,$4,$5)",
                    run.run_id, run.model_dump_json(), run.status.value, run.approval_status.value, run.updated_at,
                )
                await conn.execute(
                    "INSERT INTO api_idempotency(idempotency_key,run_id,scenario_id) VALUES($1,$2,$3)",
                    idempotency_key, run.run_id, run.scenario_id,
                )
            except asyncpg.UniqueViolationError as error:
                raise OperationalStoreError("Simulation run could not be created") from error
            await self._append_event(conn, AuditEvent(run_id=run.run_id, event_type="simulation.created", actor=run.created_by, status="pending"))
            return run, True

    async def get_run(self, run_id: UUID) -> SimulationRun:
        async with self._pool.acquire() as conn:
            payload = await conn.fetchval("SELECT payload FROM simulation_runs WHERE run_id=$1", run_id)
        if payload is None:
            raise OperationalStoreError("Simulation run does not exist")
        return SimulationRun.model_validate_json(str(payload))

    async def list_runs(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: SimulationRunStatus | None = None,
        organization_id: str | None = None,
    ) -> tuple[SimulationRun, ...]:
        if not 1 <= limit <= 200 or offset < 0:
            raise ValueError("limit must be 1..200 and offset must not be negative")
        clauses: list[str] = []
        parameters: list[object] = []
        if status is not None:
            parameters.append(status.value)
            clauses.append(f"status=${len(parameters)}")
        if organization_id is not None:
            # The generated column (migration 0003) is COALESCE(payload->>'organization_id','default'), so rows
            # written before tenancy existed still belong to "default"; filtering on it uses its index.
            parameters.append(organization_id)
            clauses.append(f"organization_id=${len(parameters)}")
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        parameters.extend((limit, offset))
        # `where` is assembled only from the constant fragments above plus `$n` placeholders;
        # every caller-supplied value travels in `parameters`, never in the SQL text.
        query = (
            f"SELECT payload FROM simulation_runs {where}"  # nosec B608
            f"ORDER BY updated_at DESC, run_id DESC LIMIT ${len(parameters) - 1} OFFSET ${len(parameters)}"
        )
        async with self._pool.acquire() as conn, conn.transaction():
            if organization_id is not None:
                # Tenant-facing listing: narrow this transaction (and only this one) from the
                # coordinator scope to a single tenant, so the *database* refuses to return any
                # other tenant's row even if the WHERE clause above were ever lost.
                await conn.execute(
                    "SELECT set_config('app.scope','tenant',true), "
                    "set_config('app.organization_id',$1,true)",
                    organization_id,
                )
            rows = await conn.fetch(query, *parameters)
        return tuple(SimulationRun.model_validate_json(str(row["payload"])) for row in rows)

    async def simulation_summary(self, organization_id: str) -> SimulationSummary:
        """One tenant-scoped snapshot; RLS also mediates the aggregate query."""
        async with self._pool.acquire() as conn, conn.transaction():
            await conn.execute(
                "SELECT set_config('app.scope','tenant',true), "
                "set_config('app.organization_id',$1,true)", organization_id,
            )
            rows = await conn.fetch(POSTGRES_SUMMARY, organization_id)
        return summarize(dict(row) for row in rows)

    async def update_status(self, run_id: UUID, status: SimulationRunStatus) -> SimulationRun:
        async with self._pool.acquire() as conn, conn.transaction():
            run = await self._locked_run(conn, run_id)
            if run.status in SimulationRunStateMachine.TERMINAL:
                raise OperationalStoreError("Terminal simulation runs cannot be updated")
            SimulationRunStateMachine.require(run.status, status)
            updated = run.model_copy(update={"status": status, "updated_at": self._now()})
            await self._write_run(conn, updated)
            return updated

    # ---- audit -------------------------------------------------------------------------

    async def append_event(self, event: AuditEvent) -> None:
        async with self._pool.acquire() as conn:
            await self._append_event(conn, event)

    async def append_worker_event(self, event: AuditEvent, owner_id: str, fencing_token: int) -> None:
        async with self._pool.acquire() as conn, conn.transaction():
            await self._owned_run(conn, event.run_id, owner_id, fencing_token)
            await self._append_event(conn, event)

    async def list_events(self, run_id: UUID) -> tuple[AuditEvent, ...]:
        async with self._pool.acquire() as conn:
            rows = await conn.fetch("SELECT payload FROM audit_events WHERE run_id=$1 ORDER BY sequence", run_id)
        return tuple(AuditEvent.model_validate_json(str(row["payload"])) for row in rows)

    # ---- approval CAS ------------------------------------------------------------------

    async def decide(self, run_id: UUID, decision: ApprovalDecision, actor: str, reason: str = "Reviewed through a trusted internal coordinator.") -> SimulationRun:
        if not actor.strip():
            raise ApprovalRequiredError("Approval actor is required")
        if not 10 <= len(reason.strip()) <= 512:
            raise ApprovalRequiredError("Approval reason must contain 10 to 512 characters")
        reason = reason.strip()
        async with self._pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                "SELECT payload,status,approval_status FROM simulation_runs WHERE run_id=$1 FOR UPDATE", run_id
            )
            if row is None:
                raise OperationalStoreError("Simulation run does not exist")
            if row["status"] != SimulationRunStatus.WAITING_APPROVAL.value or row["approval_status"] != ApprovalStatus.PENDING.value:
                raise ApprovalRequiredError("Only a pending waiting run can receive a decision")
            run = SimulationRun.model_validate_json(str(row["payload"]))
            now = self._now()
            expired = self._approval_ttl is not None and now - (run.approval_requested_at or run.updated_at) > self._approval_ttl
            if expired and decision is ApprovalDecision.APPROVED:
                # A human may always reject, but a late approval is refused: close the run so it is purged, not stranded.
                await self._close_expired_approval(conn, run, now)
            else:
                approval_status = ApprovalStatus.APPROVED if decision is ApprovalDecision.APPROVED else ApprovalStatus.REJECTED
                SimulationRunStateMachine.require(run.status, SimulationRunStatus.RESUMING)
                updated = run.model_copy(update={
                    "approval_status": approval_status, "approval_timestamp": now, "approval_actor": actor,
                    "approval_reason": reason, "status": SimulationRunStatus.RESUMING, "updated_at": now,
                })
                await self._write_run(conn, updated)
                await self._append_event(conn, AuditEvent(
                    run_id=run_id, event_type=f"simulation.{decision.value}", actor=actor,
                    status="succeeded" if decision is ApprovalDecision.APPROVED else "rejected",
                ))
                return updated
        # Raised after the transaction committed the terminal REJECTED state.
        raise ApprovalExpiredError("The review window for this simulation has closed")

    async def _close_expired_approval(self, conn: Any, run: SimulationRun, now: datetime) -> None:
        SimulationRunStateMachine.require(run.status, SimulationRunStatus.REJECTED)
        await self._write_run(conn, run.model_copy(update={
            "approval_status": ApprovalStatus.REJECTED, "status": SimulationRunStatus.REJECTED,
            "error_code": "APPROVAL_EXPIRED", "updated_at": now,
        }))
        await self._append_event(conn, AuditEvent(
            run_id=run.run_id, event_type="simulation.approval_expired", actor="system:approval-expiry",
            status="rejected", metadata={"error_code": "APPROVAL_EXPIRED"},
        ))

    async def expire_pending_approvals(self, *, limit: int = 50) -> int:
        """Close up to ``limit`` ``WAITING_APPROVAL`` runs whose review window has passed (REJECTED / APPROVAL_EXPIRED).

        The same transition ``decide`` applies to a late approval, so nobody has to decide for a stranded run
        to become purgeable. Rows are claimed with SKIP LOCKED and re-checked under the lock.
        """
        if self._approval_ttl is None:
            return 0
        now = self._now()
        closed = 0
        async with self._pool.acquire() as conn, conn.transaction():
            # updated_at equals approval_requested_at while a run waits; the payload anchor is re-checked below.
            rows = await conn.fetch(
                "SELECT payload FROM simulation_runs WHERE status=$1 AND approval_status=$2 AND updated_at < $3 "
                "ORDER BY updated_at LIMIT $4 FOR UPDATE SKIP LOCKED",
                SimulationRunStatus.WAITING_APPROVAL.value, ApprovalStatus.PENDING.value,
                now - self._approval_ttl, limit,
            )
            for row in rows:
                run = SimulationRun.model_validate_json(str(row["payload"]))
                if now - (run.approval_requested_at or run.updated_at) > self._approval_ttl:
                    await self._close_expired_approval(conn, run, now)
                    closed += 1
        return closed

    async def list_orphaned_runs(self, *, lease_expired_before: datetime, limit: int = 50) -> tuple[SimulationRun, ...]:
        """``RUNNING`` runs whose worker lease expired before ``lease_expired_before`` (oldest lease first).

        A live lease is never listed: re-dispatching it would only be NOT_CLAIMED. Runs listed here lost
        their job message (broker outage past every delivery attempt) and nothing else will pick them up.
        """
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT r.payload FROM simulation_runs r JOIN worker_leases l ON l.run_id = r.run_id "
                "WHERE r.status=$1 AND l.lease_expires_at < $2 ORDER BY l.lease_expires_at LIMIT $3",
                SimulationRunStatus.RUNNING.value, lease_expired_before, limit,
            )
        return tuple(SimulationRun.model_validate_json(str(row["payload"])) for row in rows)

    # ---- execution ownership / lease / fencing ----------------------------------------

    async def acquire_execution(self, run_id: UUID, owner_id: str, trace_id: UUID, *, lease_seconds: int = 300, expected_attempt: int | None = None) -> ExecutionClaim | None:
        if not owner_id or len(owner_id) > 128 or lease_seconds < 1:
            raise ValueError("Worker ownership parameters are invalid")
        now = self._now()
        async with self._pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT payload FROM simulation_runs WHERE run_id=$1 FOR UPDATE", run_id)
            if row is None:
                raise OperationalStoreError("Simulation run does not exist")
            run = SimulationRun.model_validate_json(str(row["payload"]))
            if run.status not in _EXECUTABLE:
                return None
            lease = await conn.fetchrow("SELECT attempt,fencing_token,lease_expires_at FROM worker_leases WHERE run_id=$1", run_id)
            if lease is not None and lease["lease_expires_at"] > now:
                return None
            attempt = int(lease["attempt"]) + 1 if lease is not None else 1
            # Refuse only jobs ahead of the durable counter: after a worker dies the broker
            # redelivers the same attempt-N job while the next attempt is N+1 (lease recovery).
            if expected_attempt is not None and expected_attempt > attempt:
                return None
            fencing_token = int(lease["fencing_token"]) + 1 if lease is not None else 1
            original_status = run.status
            if run.status is not SimulationRunStatus.RUNNING:
                SimulationRunStateMachine.require(run.status, SimulationRunStatus.RUNNING)
            updated = run.model_copy(update={"status": SimulationRunStatus.RUNNING, "trace_id": trace_id, "updated_at": now})
            expires_at = now + timedelta(seconds=lease_seconds)
            await conn.execute(
                """INSERT INTO worker_leases(run_id,owner_id,attempt,fencing_token,acquired_at,lease_expires_at)
                   VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(run_id) DO UPDATE SET
                     owner_id=excluded.owner_id,attempt=excluded.attempt,fencing_token=excluded.fencing_token,
                     acquired_at=excluded.acquired_at,lease_expires_at=excluded.lease_expires_at""",
                run_id, owner_id, attempt, fencing_token, now, expires_at,
            )
            await self._write_run(conn, updated)
            await self._append_event(conn, AuditEvent(
                run_id=run_id,
                event_type="simulation.started" if original_status is SimulationRunStatus.CREATED else "simulation.resumed",
                actor=f"worker:{owner_id}", status="succeeded",
                metadata={"trace_id": str(trace_id), "attempt": str(attempt), "fencing_token": str(fencing_token)},
            ))
            return ExecutionClaim(run=updated, owner_id=owner_id, attempt=attempt, fencing_token=fencing_token, lease_expires_at=expires_at)

    async def next_execution_attempt(self, run_id: UUID) -> int:
        """Reuse a live generation; allocate its successor only after the lease ends."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT r.status,l.attempt,l.lease_expires_at FROM simulation_runs r "
                "LEFT JOIN worker_leases l ON l.run_id=r.run_id WHERE r.run_id=$1", run_id,
            )
            if row is None:
                raise OperationalStoreError("Simulation run does not exist")
            if SimulationRunStatus(str(row["status"])) not in _EXECUTABLE:
                raise OperationalStoreError("Simulation run is not executable")
        if row["attempt"] is None:
            return 1
        attempt = int(row["attempt"])
        return attempt if row["lease_expires_at"] > self._now() else attempt + 1

    async def renew_execution(self, run_id: UUID, owner_id: str, fencing_token: int, *, lease_seconds: int = 300) -> bool:
        if lease_seconds < 1:
            raise ValueError("Lease duration must be positive")
        now = self._now()
        expires_at = now + timedelta(seconds=lease_seconds)
        async with self._pool.acquire() as conn, conn.transaction():
            updated = await conn.fetchval(
                """UPDATE worker_leases SET lease_expires_at=$1
                   WHERE run_id=$2 AND owner_id=$3 AND fencing_token=$4 AND lease_expires_at>$5
                   RETURNING run_id""",
                expires_at, run_id, owner_id, fencing_token, now,
            )
            return updated is not None

    async def release_execution(self, run_id: UUID, owner_id: str, fencing_token: int) -> None:
        now = self._now()
        async with self._pool.acquire() as conn, conn.transaction():
            await self._owned_run(conn, run_id, owner_id, fencing_token)
            await conn.execute(
                f"{_END_LEASE} AND owner_id=$3 AND fencing_token=$4", now, run_id, owner_id, fencing_token,
            )
            await self._append_event(conn, AuditEvent(
                run_id=run_id, event_type="simulation.lease_released", actor=f"worker:{owner_id}",
                status="pending", metadata={"fencing_token": str(fencing_token)},
            ))

    async def mark_waiting_approval(self, run_id: UUID, owner_id: str, fencing_token: int, review: SimulationReview | None = None) -> SimulationRun:
        async with self._pool.acquire() as conn, conn.transaction():
            run = await self._owned_run(conn, run_id, owner_id, fencing_token)
            now = self._now()
            target = SimulationRunStatus.CANCELLED if run.cancellation_requested else SimulationRunStatus.WAITING_APPROVAL
            SimulationRunStateMachine.require(run.status, target)
            if review is not None:
                if review.run_id != run_id or review.scenario_id != run.scenario_id or review.workflow_version != run.workflow_version:
                    raise OperationalStoreError("Security review does not match its simulation run")
                review_payload = review.model_dump_json()
                await conn.execute(
                    "INSERT INTO simulation_reviews(run_id,workflow_version,payload,checksum,created_at) VALUES($1,$2,$3,$4,$5)",
                    run_id, review.workflow_version, review_payload,
                    hashlib.sha256(review_payload.encode("utf-8")).hexdigest(), review.generated_at,
                )
            attempt = await conn.fetchval("SELECT attempt FROM worker_leases WHERE run_id=$1", run_id)
            # Recovery budget restarts for the post-approval phase; attempts stay monotonic.
            updated = run.model_copy(update={"status": target, "review_ready": review is not None, "approval_requested_at": now, "updated_at": now, "attempt_base": int(attempt) if attempt is not None else 0})
            await self._write_run(conn, updated)
            await conn.execute(_END_LEASE, now, run_id)
            await self._append_event(conn, AuditEvent(
                run_id=run_id,
                event_type="simulation.cancelled" if target is SimulationRunStatus.CANCELLED else "simulation.waiting_approval",
                actor=f"worker:{owner_id}", status="cancelled" if target is SimulationRunStatus.CANCELLED else "pending",
            ))
            return updated

    async def complete_execution(self, artifacts: SimulationArtifacts, owner_id: str, fencing_token: int) -> SimulationRun:
        async with self._pool.acquire() as conn, conn.transaction():
            run = await self._owned_run(conn, artifacts.run_id, owner_id, fencing_token)
            SimulationRunStateMachine.require(run.status, SimulationRunStatus.SUCCEEDED)
            if run.cancellation_requested:
                raise OperationalStoreError("Cancellation prevents result publication")
            if run.workflow_version != artifacts.workflow_version or run.scenario_id != artifacts.scenario_id:
                raise OperationalStoreError("Result artifact does not match its simulation run")
            try:
                await conn.execute(
                    "INSERT INTO simulation_results(run_id,workflow_version,payload,created_at) VALUES($1,$2,$3,$4)",
                    artifacts.run_id, artifacts.workflow_version, artifacts.model_dump_json(), artifacts.generated_at,
                )
            except asyncpg.UniqueViolationError as error:
                raise OperationalStoreError("Simulation result already exists") from error
            now = self._now()
            updated = run.model_copy(update={
                "status": SimulationRunStatus.SUCCEEDED, "graph_version": artifacts.graph_version,
                "risk_before": artifacts.risk.score, "risk_after": artifacts.verification.risk_after,
                "blast_radius_before": artifacts.blast_radius.blast_radius_percentage,
                "blast_radius_after": artifacts.verification.blast_radius_after.blast_radius_percentage,
                "verification_status": artifacts.verification.status,
                "artifacts": tuple(a.file_path for a in artifacts.remediation_artifacts) + ("report.md",),
                "updated_at": now,
            })
            await self._write_run(conn, updated)
            await conn.execute(_END_LEASE, now, artifacts.run_id)
            await self._append_event(conn, AuditEvent(
                run_id=artifacts.run_id, event_type="simulation.completed", actor=f"worker:{owner_id}",
                status="succeeded", metadata={"trace_id": str(artifacts.trace_id)},
            ))
            return updated

    async def reject_execution(self, run_id: UUID, owner_id: str, fencing_token: int) -> SimulationRun:
        return await self._finish_without_result(run_id, owner_id, fencing_token, rejected=True)

    async def fail_execution(self, run_id: UUID, owner_id: str, fencing_token: int, error_code: str) -> SimulationRun:
        if not error_code or len(error_code) > 64 or not error_code.replace("_", "").isalnum():
            raise ValueError("Worker error code is invalid")
        return await self._finish_without_result(run_id, owner_id, fencing_token, rejected=False, error_code=error_code)

    async def _finish_without_result(self, run_id: UUID, owner_id: str, fencing_token: int, *, rejected: bool, error_code: str = "SIMULATION_REJECTED") -> SimulationRun:
        async with self._pool.acquire() as conn, conn.transaction():
            run = await self._owned_run(conn, run_id, owner_id, fencing_token)
            target = (
                SimulationRunStatus.CANCELLED if run.cancellation_requested
                else SimulationRunStatus.REJECTED if rejected
                else SimulationRunStatus.FAILED
            )
            SimulationRunStateMachine.require(run.status, target)
            now = self._now()
            updated = run.model_copy(update={
                "status": target,
                "error_code": None if rejected or target is SimulationRunStatus.CANCELLED else error_code,
                "updated_at": now,
            })
            await self._write_run(conn, updated)
            await conn.execute(_END_LEASE, now, run_id)
            await self._append_event(conn, AuditEvent(
                run_id=run_id,
                event_type=(
                    "simulation.cancelled" if target is SimulationRunStatus.CANCELLED
                    else "simulation.rejected" if rejected
                    else "simulation.poisoned" if error_code == "MAX_ATTEMPTS_EXCEEDED"
                    else "simulation.failed"
                ),
                actor=f"worker:{owner_id}",
                status="cancelled" if target is SimulationRunStatus.CANCELLED else "rejected" if rejected else "failed",
                metadata={} if rejected or target is SimulationRunStatus.CANCELLED else {"error_code": error_code},
            ))
            return updated

    async def request_cancellation(self, run_id: UUID, actor: str) -> SimulationRun:
        if not actor.strip() or len(actor) > 128:
            raise ValueError("Cancellation actor is invalid")
        now = self._now()
        async with self._pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT payload FROM simulation_runs WHERE run_id=$1 FOR UPDATE", run_id)
            if row is None:
                raise OperationalStoreError("Simulation run does not exist")
            run = SimulationRun.model_validate_json(str(row["payload"]))
            if run.status is SimulationRunStatus.CANCELLED:
                return run
            if run.status in SimulationRunStateMachine.TERMINAL:
                raise OperationalStoreError("Terminal simulation run cannot be cancelled")
            status: SimulationRunStatus = run.status
            if status in {SimulationRunStatus.CREATED, SimulationRunStatus.WAITING_APPROVAL}:
                SimulationRunStateMachine.require(status, SimulationRunStatus.CANCELLED)
                status = SimulationRunStatus.CANCELLED
            updated = run.model_copy(update={
                "status": status, "cancellation_requested": True, "cancellation_requested_at": now,
                "cancellation_actor": actor, "updated_at": now,
            })
            await self._write_run(conn, updated)
            await self._append_event(conn, AuditEvent(
                run_id=run_id,
                event_type="simulation.cancelled" if status is SimulationRunStatus.CANCELLED else "simulation.cancel_requested",
                actor=actor, status="cancelled" if status is SimulationRunStatus.CANCELLED else "pending",
            ))
            return updated

    async def cancel_execution(self, run_id: UUID, owner_id: str, fencing_token: int) -> SimulationRun:
        now = self._now()
        async with self._pool.acquire() as conn, conn.transaction():
            run = await self._owned_run(conn, run_id, owner_id, fencing_token)
            if not run.cancellation_requested:
                raise OperationalStoreError("Simulation cancellation was not requested")
            SimulationRunStateMachine.require(run.status, SimulationRunStatus.CANCELLED)
            updated = run.model_copy(update={"status": SimulationRunStatus.CANCELLED, "updated_at": now})
            await self._write_run(conn, updated)
            await conn.execute(_END_LEASE, now, run_id)
            await self._append_event(conn, AuditEvent(
                run_id=run_id, event_type="simulation.cancelled", actor=f"worker:{owner_id}",
                status="cancelled", metadata={"fencing_token": str(fencing_token)},
            ))
            return updated

    # ---- immutable artifacts -----------------------------------------------------------

    async def get_result(self, run_id: UUID) -> SimulationArtifacts:
        async with self._pool.acquire() as conn:
            payload = await conn.fetchval("SELECT payload FROM simulation_results WHERE run_id=$1", run_id)
        if payload is None:
            raise OperationalStoreError("Simulation result does not exist")
        return SimulationArtifacts.model_validate_json(str(payload))

    async def get_review(self, run_id: UUID) -> SimulationReview:
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow("SELECT payload,checksum FROM simulation_reviews WHERE run_id=$1", run_id)
        if row is None:
            raise OperationalStoreError("Simulation review does not exist")
        payload = str(row["payload"])
        if not hmac.compare_digest(hashlib.sha256(payload.encode("utf-8")).hexdigest(), str(row["checksum"])):
            raise OperationalStoreError("Simulation review integrity check failed")
        return SimulationReview.model_validate_json(payload)

    # ---- retention purge (RetentionPurgeStore; see art_sim.retention.job) --------------

    async def _purge_batched(
        self,
        *,
        source: str,
        where: str,
        alias: str,
        deletes: tuple[str, ...],
        older_than: datetime,
        dry_run: bool,
    ) -> int:
        """Purge terminal-run rows in short transactions of ``_PURGE_BATCH_SIZE`` runs each.

        One giant DELETE would hold row locks and WAL for the whole backlog; batching keeps each
        transaction short. SKIP LOCKED leaves rows another worker holds for the next run.
        """
        terminal = [status.value for status in SimulationRunStateMachine.TERMINAL]
        if dry_run:
            async with self._pool.acquire() as conn:
                return int(
                    await conn.fetchval(
                        f"SELECT count(*) FROM {source} WHERE {where}",  # nosec B608 - module constants
                        terminal, older_than,
                    )
                )
        total = 0
        while True:
            async with self._pool.acquire() as conn, conn.transaction():
                rows = await conn.fetch(
                    f"SELECT {alias}.run_id FROM {source} WHERE {where} "  # nosec B608 - module constants
                    f"LIMIT $3 FOR UPDATE OF {alias} SKIP LOCKED",
                    terminal, older_than, _PURGE_BATCH_SIZE,
                )
                run_ids = [row["run_id"] for row in rows]
                for table in deletes:
                    # `table` comes from the constant tuples at the call sites; run IDs are bound.
                    await conn.execute(
                        f"DELETE FROM {table} WHERE run_id = ANY($1::uuid[])",  # nosec B608
                        run_ids,
                    )
            total += len(run_ids)
            if len(run_ids) < _PURGE_BATCH_SIZE:
                return total

    async def purge_expired_runs(self, *, older_than: datetime, dry_run: bool) -> int:
        """Delete terminal runs (and every dependent row) last updated before ``older_than``.

        ``api_idempotency`` rows stay as tombstones (no foreign key since migration 0009): the usage ledger
        outlives the run, so a replayed key must keep answering a conflict instead of creating a free run.
        """
        return await self._purge_batched(
            source="simulation_runs sr",
            where="sr.status = ANY($1::text[]) AND sr.updated_at < $2",
            alias="sr",
            deletes=(
                "simulation_reviews",
                "simulation_results",
                "workflow_checkpoints",
                "worker_leases",
                "audit_events",
                "simulation_runs",
            ),
            older_than=older_than,
            dry_run=dry_run,
        )

    async def purge_expired_checkpoints(self, *, older_than: datetime, dry_run: bool) -> int:
        """Delete checkpoints of terminal runs created before ``older_than``."""
        return await self._purge_batched(
            source="workflow_checkpoints wc JOIN simulation_runs sr ON sr.run_id = wc.run_id",
            where="sr.status = ANY($1::text[]) AND wc.created_at < $2",
            alias="wc",
            deletes=("workflow_checkpoints",),
            older_than=older_than,
            dry_run=dry_run,
        )

    async def purge_expired_results(self, *, older_than: datetime, dry_run: bool) -> int:
        """Delete result artifacts of terminal runs created before ``older_than``."""
        return await self._purge_batched(
            source="simulation_results res JOIN simulation_runs sr ON sr.run_id = res.run_id",
            where="sr.status = ANY($1::text[]) AND res.created_at < $2",
            alias="res",
            deletes=("simulation_results",),
            older_than=older_than,
            dry_run=dry_run,
        )

    # ---- lifecycle ---------------------------------------------------------------------

    async def health_check(self) -> None:
        async with self._pool.acquire() as conn:
            scope = await conn.fetchval("SELECT current_setting('app.scope', true)")
        if scope != COORDINATOR_SERVER_SETTINGS["app.scope"]:
            # Fail closed and loudly: under row-level security this pool would silently see no
            # rows. Build it with create_coordinator_pool().
            raise OperationalStoreError("Connection pool does not carry the coordinator scope")

    async def close(self) -> None:
        await self._pool.close()

    # ---- helpers -----------------------------------------------------------------------

    async def _locked_run(self, conn: Any, run_id: UUID) -> SimulationRun:
        payload = await conn.fetchval("SELECT payload FROM simulation_runs WHERE run_id=$1 FOR UPDATE", run_id)
        if payload is None:
            raise OperationalStoreError("Simulation run does not exist")
        return SimulationRun.model_validate_json(str(payload))

    async def _owned_run(self, conn: Any, run_id: UUID, owner_id: str, fencing_token: int) -> SimulationRun:
        row = await conn.fetchrow(
            """SELECT r.payload,l.owner_id,l.fencing_token,l.lease_expires_at
               FROM simulation_runs r JOIN worker_leases l ON l.run_id=r.run_id
               WHERE r.run_id=$1 FOR UPDATE OF r""",
            run_id,
        )
        now = self._now()
        if (
            row is None
            or row["owner_id"] != owner_id
            or int(row["fencing_token"]) != fencing_token
            or row["lease_expires_at"] <= now
        ):
            raise LeaseLostError("Worker does not own this simulation run")
        return SimulationRun.model_validate_json(str(row["payload"]))

    @staticmethod
    async def _write_run(conn: Any, run: SimulationRun) -> None:
        await conn.execute(
            "UPDATE simulation_runs SET payload=$1,status=$2,approval_status=$3,updated_at=$4 WHERE run_id=$5",
            run.model_dump_json(), run.status.value, run.approval_status.value, run.updated_at, run.run_id,
        )

    @staticmethod
    async def _append_event(conn: Any, event: AuditEvent) -> None:
        await conn.execute(
            "INSERT INTO audit_events(event_id,run_id,payload) VALUES($1,$2,$3)",
            event.event_id, event.run_id, event.model_dump_json(),
        )
