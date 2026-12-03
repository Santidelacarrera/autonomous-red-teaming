"""Run the automated data-retention purge job (``art_sim.retention.job.RetentionJob``).

Usage:

    python scripts/run_retention_job.py --dry-run     # report only, deletes nothing
    python scripts/run_retention_job.py --execute     # deletes expired records for real

This is the executable enforcement of the policy table in docs/data-retention.md: it reads
the same ``ART_*_RETENTION_DAYS`` values the production composition root validates at
startup (``ProductionDependencySettings.retention``), builds the real PostgreSQL store and
(if configured) Redis broker adapters, and runs ``RetentionJob``. Every run — dry or real —
is written to the configured durable audit sink.

Intended to run as the Helm CronJob (`deploy/helm/art-sim/templates/retention-cronjob.yaml`,
disabled by default — an operator must confirm the configured windows match policy first)
or manually via `make retention-job-dry-run` / `make retention-job`.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from art_sim.adapters.jsonl_audit_sink import JsonlDurableSecurityAuditSink
from art_sim.adapters.postgres_store import PostgresOperationalStore, create_coordinator_pool
from art_sim.adapters.secret_provider_factory import secret_provider_from_environment
from art_sim.platform.production_config import DataRetentionSettings
from art_sim.retention.job import RetentionJob
from art_sim.security.audit import AuditRetentionPolicy


async def _resolve_secret(pre_resolved_env: str, secret_name_env: str) -> str:
    """Value from ``pre_resolved_env`` if set, else the secret named by ``secret_name_env``."""
    pre_resolved = os.environ.get(pre_resolved_env)
    if pre_resolved:
        return pre_resolved
    provider_name = os.environ.get("ART_SECRET_PROVIDER")
    secret_name = os.environ.get(secret_name_env)
    if not provider_name or not secret_name:
        raise RuntimeError(
            f"Set {pre_resolved_env} directly, or ART_SECRET_PROVIDER + "
            f"{secret_name_env} so this script can resolve it"
        )
    provider = secret_provider_from_environment(provider_name, default_secrets_dir="/run/secrets")
    try:
        return (await provider.get_secret(secret_name)).get_secret_value()
    finally:
        await provider.close()


async def _resolve_dsn() -> str:
    return await _resolve_secret("ART_DATABASE_DSN", "ART_DATABASE_DSN_SECRET_NAME")


def _retention_settings_from_environment() -> DataRetentionSettings:
    def _required_int(name: str) -> int:
        value = os.environ.get(name)
        if not value:
            raise RuntimeError(f"Required retention setting {name!r} is absent")
        return int(value)

    return DataRetentionSettings(
        simulation_days=_required_int("ART_SIMULATION_RETENTION_DAYS"),
        result_artifact_days=_required_int("ART_RESULT_RETENTION_DAYS"),
        checkpoint_days=_required_int("ART_CHECKPOINT_RETENTION_DAYS"),
        dead_letter_days=_required_int("ART_DEAD_LETTER_RETENTION_DAYS"),
        telemetry_days=_required_int("ART_TELEMETRY_RETENTION_DAYS"),
    )


async def _build_audit_sink() -> JsonlDurableSecurityAuditSink | None:
    """Durable audit sink from ``ART_AUDIT_PATH``, or ``None`` when unconfigured (see ``_run``)."""
    audit_path = os.environ.get("ART_AUDIT_PATH")
    if not audit_path:
        return None
    retention_days = int(os.environ.get("ART_AUDIT_RETENTION_DAYS", "365"))
    return JsonlDurableSecurityAuditSink(
        Path(audit_path), AuditRetentionPolicy(retention_days=retention_days)
    )


async def _run(dry_run: bool) -> int:
    audit_sink = await _build_audit_sink()
    if audit_sink is None and not dry_run:
        # Fail closed: a purge that deletes data must leave audit evidence of having run.
        print(
            "Refusing --execute: ART_AUDIT_PATH is not set, so the purge would leave no audit "
            "evidence. Configure the durable audit sink or use --dry-run.",
            file=sys.stderr,
        )
        return 2
    dsn = await _resolve_dsn()
    settings = _retention_settings_from_environment()
    pool = await create_coordinator_pool(dsn, min_size=1, max_size=4)
    store = PostgresOperationalStore(pool)

    broker = None
    # Same secret the API/worker use (credentials + db index); the plain ART_BROKER_ENDPOINT carries neither.
    if os.environ.get("ART_BROKER_CREDENTIAL_SECRET_NAME"):
        broker_url = await _resolve_secret("ART_BROKER_URL", "ART_BROKER_CREDENTIAL_SECRET_NAME")
        if broker_url.startswith(("redis://", "rediss://")):
            from art_sim.adapters.redis_streams_broker import (
                RedisStreamsBrokerTransport,
                RedisStreamsSettings,
            )

            # Streams are namespaced by ART_BROKER_QUEUE exactly like the API/worker; the default
            # prefix would purge an empty, wrong DLQ. The settings model validates the name.
            queue = os.environ.get("ART_BROKER_QUEUE", "")
            if not queue:
                print("ART_BROKER_QUEUE is required to locate the dead-letter stream.", file=sys.stderr)
                return 2
            broker = RedisStreamsBrokerTransport.from_url(
                broker_url, RedisStreamsSettings(key_prefix=queue)
            )

    job = RetentionJob(store, settings, broker=broker, audit_sink=audit_sink)
    try:
        report = await job.run(dry_run=dry_run)
    finally:
        await store.close()
        if broker is not None:
            await broker.close()
        if audit_sink is not None:
            await audit_sink.close()

    mode = "DRY-RUN (nothing deleted)" if report.dry_run else "EXECUTED"
    print(
        f"Retention job {mode} at {report.executed_at.isoformat()}: "
        f"runs={report.runs_purged} checkpoints={report.checkpoints_purged} "
        f"results={report.results_purged} dead_letter={report.dead_letter_purged} "
        f"total={report.total_purged}"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dry-run", action="store_true", help="report what would be deleted")
    group.add_argument("--execute", action="store_true", help="actually delete expired records")
    args = parser.parse_args(argv)
    return asyncio.run(_run(dry_run=not args.execute))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
