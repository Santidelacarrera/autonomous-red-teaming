"""Plan, archive/prune, or restore tenant security evidence using a dedicated DB identity.

Default is a read-only plan. No archive file or database change occurs without --apply.
Credentials are accepted only through ART_SECURITY_MAINTENANCE_DSN, never CLI arguments.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Never

from art_sim.adapters.postgres_store import create_coordinator_pool
from art_sim.detection.archival import MIN_RETENTION_DAYS, build_archive, decode_archive
from art_sim.detection.archive_files import read_archive_file, write_archive_file
from art_sim.security.identity import ORGANIZATION_ID_PATTERN

if TYPE_CHECKING:
    import asyncpg

    from art_sim.adapters.postgres_detection_maintenance import PostgresDetectionMaintenanceStore


class _SafeParser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        # argparse normally echoes rejected argument values, which can contain secrets.
        self.exit(2, "Invalid retention arguments; use --help for accepted options.\n")


async def _build_store() -> tuple[PostgresDetectionMaintenanceStore, asyncpg.Pool]:
    from art_sim.adapters.postgres_detection_maintenance import PostgresDetectionMaintenanceStore

    dsn = os.getenv("ART_SECURITY_MAINTENANCE_DSN")
    if not dsn or not dsn.strip():
        raise ValueError("Dedicated maintenance DSN is required")
    pool = await create_coordinator_pool(dsn, min_size=1, max_size=1)
    try:
        store = PostgresDetectionMaintenanceStore(pool)
        await store.health_check()
        return store, pool
    except BaseException:
        await pool.close()
        raise


async def _run(arguments: argparse.Namespace) -> dict[str, object]:
    now = datetime.now(UTC)
    organization = arguments.organization
    if re.fullmatch(ORGANIZATION_ID_PATTERN, organization) is None:
        raise ValueError("Invalid organization")
    if not MIN_RETENTION_DAYS <= arguments.retention_days <= 3650:
        raise ValueError("Invalid retention window")
    if arguments.action == "plan" and arguments.apply:
        raise ValueError("Plan cannot mutate storage")
    if arguments.action != "plan" and arguments.archive is None:
        raise ValueError("An explicit archive path is required")
    archive_path = Path(arguments.archive) if arguments.archive is not None else None
    existing = None
    if arguments.action in {"prune", "restore"}:
        if archive_path is None:
            raise ValueError("An existing archive path is required")
        existing = await asyncio.to_thread(read_archive_file, archive_path, organization)
    store, pool = await _build_store()
    try:
        async with store.lock(organization):
            if existing is None:
                snapshot = await store.snapshot(organization)
                envelope = build_archive(snapshot, organization, now - timedelta(days=arguments.retention_days), now)
                _, archive = decode_archive(envelope.model_dump_json().encode("utf-8"), organization)
            else:
                envelope, archive = existing
            result: dict[str, object] = {
                "action": arguments.action, "applied": bool(arguments.apply),
                "organization_id": organization, "archive_sha256": envelope.sha256,
                "cutoff": archive.cutoff.isoformat(), "selection": archive.selection.counts,
                "qualification": archive.qualification,
            }
            if not arguments.apply:
                result["mode"] = "dry-run"
                result["eligibility"] = "Application eligibility and current snapshot are revalidated only on apply."
                return result
            if arguments.action == "archive":
                if archive_path is None:
                    raise ValueError("A new archive path is required")
                envelope, archive = await asyncio.to_thread(write_archive_file, archive_path, envelope, organization)
            if arguments.action in {"archive", "prune"}:
                receipt = await store.prune(organization, envelope, archive, now)
            else:
                receipt = await store.restore(organization, envelope, archive, now)
            result["receipt"] = receipt.model_dump(mode="json")
        # Leave the caller-held transaction before reporting success: commit may fail.
        return result
    finally:
        await pool.close()


def main(argv: list[str] | None = None) -> int:
    parser = _SafeParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=["plan", "archive", "prune", "restore"], default="plan")
    parser.add_argument("--organization", required=True, help="Exact tenant organization identifier")
    parser.add_argument("--retention-days", type=int, default=90, help="Plan/archive window, 8..3650 days (default 90)")
    parser.add_argument("--archive", help="New archive output for archive; existing input for prune/restore")
    parser.add_argument("--apply", action="store_true", help="Explicitly allow file/database mutation")
    arguments = parser.parse_args(argv)
    try:
        result = asyncio.run(_run(arguments))
    # Deliberate CLI boundary: database and validation errors may contain credentials/evidence.
    except Exception:  # noqa: BLE001
        print("Security retention failed; no success is confirmed. Check configuration, archive integrity, "
              "permissions and transaction state using protected operator tools.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
