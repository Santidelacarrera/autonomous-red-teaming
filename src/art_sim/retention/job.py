"""Automated data-retention purge job — the executable counterpart to the policy table in
``docs/data-retention.md``, which previously documented retention windows
(``ART_*_RETENTION_DAYS``) that nothing actually enforced.

``RetentionJob`` applies ``DataRetentionSettings`` (the same non-secret settings object the
production composition root already validates at startup, see
``platform.production_config``) against whichever ports are injected, and reports exactly
what it deleted — or would delete, under ``dry_run=True`` — as one typed report. It never
invents a retention window: every cutoff comes from the organization's own configured
``*_RETENTION_DAYS`` value, exactly as ``docs/data-retention.md`` requires ("Retention
values are explicit deployment configuration; the repository does not infer a
jurisdiction, legal hold, privacy regime or compliance schedule").

Every run — successful or not, real or dry — is written to the security audit sink as a
``SecurityEventType.DATA_RETENTION_PURGED`` event, because a job that silently deletes
historical data without leaving its own evidence of having run would defeat the audit trail
the rest of this codebase is built around.

Telemetry retention (``ART_TELEMETRY_RETENTION_DAYS``) is deliberately not purged here: it
is backend TTL/delete-owned (the OTLP/Prometheus backend), as ``docs/data-retention.md``
already documents, and this job does not reach into that backend.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, ConfigDict, Field

from art_sim.platform.production_config import DataRetentionSettings
from art_sim.platform.retention import RetentionPurgeBroker, RetentionPurgeStore
from art_sim.security.audit import SecurityAuditEvent, SecurityAuditSink, SecurityEventType


class RetentionRunReport(BaseModel):
    """What one retention job run deleted (or would delete, under ``dry_run``)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    executed_at: datetime
    dry_run: bool
    runs_purged: int = Field(ge=0)
    checkpoints_purged: int = Field(ge=0)
    results_purged: int = Field(ge=0)
    dead_letter_purged: int = Field(ge=0)

    @property
    def total_purged(self) -> int:
        return self.runs_purged + self.checkpoints_purged + self.results_purged + self.dead_letter_purged


class RetentionJob:
    """Apply ``DataRetentionSettings`` against the injected store/broker ports."""

    def __init__(
        self,
        store: RetentionPurgeStore,
        settings: DataRetentionSettings,
        *,
        broker: RetentionPurgeBroker | None = None,
        audit_sink: SecurityAuditSink | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._broker = broker
        self._settings = settings
        self._audit_sink = audit_sink
        self._clock = clock or (lambda: datetime.now(UTC))

    def _cutoff(self, days: int) -> datetime:
        return self._clock() - timedelta(days=days)

    async def run(self, *, dry_run: bool = True) -> RetentionRunReport:
        """Purge (or, under ``dry_run``, count) every expired record class.

        Narrow checkpoint/result purges run first, then the run purge, so a
        dry run counts exactly what an execute run deletes (a run purge first would make the
        narrower purges report 0 under execute but not under dry-run). The broker dead-letter
        purge runs after all database purges so a broker failure cannot block them (it is still
        audited as ``failed`` and re-raised).

        A run is purged only once *every* dependent window has elapsed: ``purge_expired_runs``
        deletes the run and all its dependent rows together, so its cutoff is the oldest of the
        simulation, result-artifact and checkpoint cutoffs. Otherwise ``simulation_days=90``
        would delete results that ``result_artifact_days=365`` still requires.

        The audit event is emitted in every outcome: ``succeeded`` with the per-category counts,
        or ``failed`` with whatever was already deleted before the error (which is re-raised),
        because committed deletes without evidence would defeat the audit trail.
        """
        now = self._clock()
        counts = {"runs": 0, "checkpoints": 0, "results": 0, "dead_letter": 0}
        try:
            counts["checkpoints"] = await self._store.purge_expired_checkpoints(
                older_than=self._cutoff(self._settings.checkpoint_days), dry_run=dry_run
            )
            counts["results"] = await self._store.purge_expired_results(
                older_than=self._cutoff(self._settings.result_artifact_days), dry_run=dry_run
            )
            run_days = max(
                self._settings.simulation_days,
                self._settings.result_artifact_days,
                self._settings.checkpoint_days,
            )
            counts["runs"] = await self._store.purge_expired_runs(
                older_than=self._cutoff(run_days), dry_run=dry_run
            )
            # Last: a broker outage must not block the (already committed) database purges.
            if self._broker is not None:
                counts["dead_letter"] = await self._broker.purge_dead_letter(
                    older_than=self._cutoff(self._settings.dead_letter_days), dry_run=dry_run
                )
        except Exception:
            # Best effort: never let an audit failure mask the purge error being re-raised.
            with contextlib.suppress(Exception):
                await self._audit(now, "failed", counts, dry_run)
            raise

        report = RetentionRunReport(
            executed_at=now,
            dry_run=dry_run,
            runs_purged=counts["runs"],
            checkpoints_purged=counts["checkpoints"],
            results_purged=counts["results"],
            dead_letter_purged=counts["dead_letter"],
        )
        await self._audit(now, "succeeded", counts, dry_run)
        return report

    async def _audit(self, executed_at: datetime, result: str, counts: dict[str, int], dry_run: bool) -> None:
        if self._audit_sink is None:
            return
        summary = " ".join(f"{name}={count}" for name, count in counts.items())
        await self._audit_sink.append(
            SecurityAuditEvent(
                event_type=SecurityEventType.DATA_RETENTION_PURGED,
                request_id=f"retention-{executed_at.timestamp():.0f}",
                subject=f"{'dry_run' if dry_run else 'execute'} {summary}",
                source="retention_job",
                result=result,
            )
        )
