"""Small storage contract; leases fence obsolete completions on every replica."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Literal, Protocol
from uuid import UUID, uuid4, uuid5

from art_sim.automation.models import Claim, Delivery, Job, Schedule


class AutomationConflict(Exception):
    pass


class AutomationStoreError(Exception):
    pass


def same_creation(old: Job, new: Job) -> bool:
    return old == new or isinstance(old, Delivery) and isinstance(new, Delivery) and old.notification == new.notification


def claimed_job(job: Job) -> Job:
    values: dict[str, object] = {"attempts": min(6, job.attempts + 1)}
    if isinstance(job, Schedule) and job.occurrence_id is None:
        values.update(occurrence_id=uuid5(job.job_id, job.next_due.isoformat()), occurrence_due=job.next_due)
    return job.model_copy(update=values)


class AutomationStore(Protocol):
    durable: bool
    async def get(self, org: str, job_id: UUID) -> Job | None: ...
    async def put(self, org: str, job: Job, *, expected_version: int | None, now: datetime) -> Job: ...
    async def list_jobs(self, org: str, kind: Literal["schedule", "notification"], *, limit: int = 100) -> list[Job]: ...
    async def claim(self, org: str, kind: Literal["schedule", "notification"], *, now: datetime, limit: int = 10) -> list[Claim]: ...
    async def finish(self, org: str, claim: Claim, job: Job, *, now: datetime) -> bool: ...
    async def health_check(self) -> None: ...


class InMemoryAutomationStore:
    durable = False

    def __init__(self) -> None:
        self.jobs: dict[tuple[str, UUID], Job] = {}
        self.leases: dict[tuple[str, UUID], tuple[UUID, datetime]] = {}
        self.lock = asyncio.Lock()

    async def get(self, org: str, job_id: UUID) -> Job | None:
        async with self.lock:
            return self.jobs.get((org, job_id))

    async def put(self, org: str, job: Job, *, expected_version: int | None, now: datetime) -> Job:
        async with self.lock:
            key = (org, job.job_id)
            old = self.jobs.get(key)
            if expected_version is None:
                if old is not None:
                    if same_creation(old, job):
                        return old
                    raise AutomationConflict("Automation identifier conflicts")
            elif old is None or old.version != expected_version or self.leases.get(key, (None, now))[1] > now:
                raise AutomationConflict("Automation version or lease conflicts")
            if old is None and sum(k[0] == org for k in self.jobs) >= 10000:
                raise AutomationStoreError("Automation capacity reached")
            self.jobs[key] = job
            return job

    async def list_jobs(self, org: str, kind: Literal["schedule", "notification"], *, limit: int = 100) -> list[Job]:
        async with self.lock:
            return sorted((j for (tenant, _), j in self.jobs.items() if tenant == org and j.kind == kind), key=lambda j: (j.next_due, str(j.job_id)), reverse=True)[:limit]

    async def claim(self, org: str, kind: Literal["schedule", "notification"], *, now: datetime, limit: int = 10) -> list[Claim]:
        async with self.lock:
            selected = sorted((j for (tenant, key), j in self.jobs.items() if tenant == org and j.kind == kind and j.enabled
                               and j.next_due <= now and self.leases.get((tenant, key), (None, now))[1] <= now),
                              key=lambda j: (j.next_due, str(j.job_id)))[:limit]
            result = []
            for job in selected:
                job = claimed_job(job)
                self.jobs[(org, job.job_id)] = job
                token = uuid4()
                self.leases[(org, job.job_id)] = (token, now + timedelta(seconds=90))
                result.append(Claim(job=job, token=token))
            return result

    async def finish(self, org: str, claim: Claim, job: Job, *, now: datetime) -> bool:
        async with self.lock:
            key = (org, job.job_id)
            lease = self.leases.get(key)
            if lease is None or lease[0] != claim.token or lease[1] <= now:
                return False
            self.jobs[key] = job
            del self.leases[key]
            return True

    async def health_check(self) -> None:
        return None
