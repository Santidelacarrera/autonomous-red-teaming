"""Tenant-filtered durable jobs; claim/update/fencing are transactional across replicas."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

import asyncpg

from art_sim.adapters.postgres_store import DB_ERRORS
from art_sim.automation.models import Claim, Job, parse_job
from art_sim.automation.store import (
    AutomationConflict,
    AutomationStoreError,
    claimed_job,
    same_creation,
)

_SCOPE = "SELECT set_config('app.scope','tenant',true),set_config('app.organization_id',$1,true)"


class PostgresAutomationStore:
    durable = True

    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool

    async def get(self, org: str, job_id: UUID) -> Job | None:
        try:
            async with self.pool.acquire() as conn, conn.transaction(readonly=True):
                await conn.execute(_SCOPE, org)
                raw = await conn.fetchval("SELECT body FROM automation_jobs WHERE organization_id=$1 AND job_id=$2", org, job_id)
                return parse_job(raw) if raw is not None else None
        except DB_ERRORS as error:
            raise AutomationStoreError("Automation storage is unavailable") from error

    async def put(self, org: str, job: Job, *, expected_version: int | None, now: datetime) -> Job:
        try:
            async with self.pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, org)
                await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "automation:" + org)
                old = await conn.fetchrow("SELECT body,version,lease_until FROM automation_jobs WHERE organization_id=$1 AND job_id=$2 FOR UPDATE", org, job.job_id)
                if expected_version is None:
                    if old is not None:
                        existing = parse_job(old["body"])
                        if same_creation(existing, job):
                            return existing
                        raise AutomationConflict("Automation identifier conflicts")
                    count = await conn.fetchval("SELECT count(*) FROM automation_jobs WHERE organization_id=$1", org)
                    if count >= 10000:
                        raise AutomationStoreError("Automation capacity reached")
                    await conn.execute("INSERT INTO automation_jobs(organization_id,job_id,kind,due,enabled,version,body) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb)",
                                       org, job.job_id, job.kind, job.next_due, job.enabled, job.version, job.model_dump_json())
                else:
                    if old is None or old["version"] != expected_version or old["lease_until"] is not None and old["lease_until"] > now:
                        raise AutomationConflict("Automation version or lease conflicts")
                    await conn.execute("UPDATE automation_jobs SET due=$3,enabled=$4,version=$5,body=$6::jsonb WHERE organization_id=$1 AND job_id=$2",
                                       org, job.job_id, job.next_due, job.enabled, job.version, job.model_dump_json())
                return job
        except DB_ERRORS as error:
            raise AutomationStoreError("Automation storage is unavailable") from error

    async def list_jobs(self, org: str, kind: Literal["schedule", "notification"], *, limit: int = 100) -> list[Job]:
        if not 1 <= limit <= 100:
            raise ValueError("Automation read limit must be 1..100")
        try:
            async with self.pool.acquire() as conn, conn.transaction(readonly=True):
                await conn.execute(_SCOPE, org)
                rows = await conn.fetch("SELECT body FROM automation_jobs WHERE organization_id=$1 AND kind=$2 ORDER BY due DESC,job_id DESC LIMIT $3", org, kind, limit)
                return [parse_job(row["body"]) for row in rows]
        except DB_ERRORS as error:
            raise AutomationStoreError("Automation storage is unavailable") from error

    async def claim(self, org: str, kind: Literal["schedule", "notification"], *, now: datetime, limit: int = 10) -> list[Claim]:
        if not 1 <= limit <= 20:
            raise ValueError("Automation claim limit must be 1..20")
        try:
            async with self.pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, org)
                rows = await conn.fetch("SELECT job_id,body FROM automation_jobs WHERE organization_id=$1 AND kind=$2 AND enabled AND due<=$3 "
                                        "AND (lease_until IS NULL OR lease_until<=$3) ORDER BY due,job_id FOR UPDATE SKIP LOCKED LIMIT $4", org, kind, now, limit)
                claims = []
                for row in rows:
                    job, token = claimed_job(parse_job(row["body"])), uuid4()
                    await conn.execute("UPDATE automation_jobs SET lease_token=$3,lease_until=$4,body=$5::jsonb WHERE organization_id=$1 AND job_id=$2",
                                       org, job.job_id, token, now + timedelta(seconds=90), job.model_dump_json())
                    claims.append(Claim(job=job, token=token))
                return claims
        except DB_ERRORS as error:
            raise AutomationStoreError("Automation storage is unavailable") from error

    async def finish(self, org: str, claim: Claim, job: Job, *, now: datetime) -> bool:
        try:
            async with self.pool.acquire() as conn, conn.transaction():
                await conn.execute(_SCOPE, org)
                value = await conn.fetchval("UPDATE automation_jobs SET due=$4,enabled=$5,version=$6,body=$7::jsonb,lease_token=NULL,lease_until=NULL "
                                            "WHERE organization_id=$1 AND job_id=$2 AND lease_token=$3 AND lease_until>$8 RETURNING 1",
                                            org, job.job_id, claim.token, job.next_due, job.enabled, job.version, job.model_dump_json(), now)
                return value is not None
        except DB_ERRORS as error:
            raise AutomationStoreError("Automation storage is unavailable") from error

    async def health_check(self) -> None:
        try:
            async with self.pool.acquire() as conn:
                if not await conn.fetchval("SELECT to_regclass('public.automation_jobs') IS NOT NULL"):
                    raise AutomationStoreError("Automation schema is unavailable")
        except DB_ERRORS as error:
            raise AutomationStoreError("Automation storage is unavailable") from error
