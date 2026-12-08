"""Persist intent before dispatch and retry only stable, fenced logical operations."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import Awaitable, Callable, Iterable
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import httpx

from art_sim.automation.models import (
    Delivery,
    Destination,
    NotificationCreate,
    Schedule,
    ScheduleCreate,
    ScheduleUpdate,
)
from art_sim.automation.store import AutomationConflict, AutomationStore

Dispatch = Callable[[str, str, str], Awaitable[object]]
Sender = Callable[[Destination, bytes, UUID], Awaitable[bool]]
ReferenceCheck = Callable[[str, str, UUID, str], Awaitable[bool]]


class PermanentDeliveryError(Exception):
    pass


async def send_notification(destination: Destination, body: bytes, event_id: UUID) -> bool:
    """Only server-owned destinations are used; tenants cannot supply a URL or header."""
    stamp = str(int(datetime.now(UTC).timestamp()))
    signature = hmac.new(destination.signing_secret.get_secret_value().encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    try:
        async with (asyncio.timeout(15), httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as client,
                    client.stream("POST", destination.url.get_secret_value(), content=body,
                                     headers={"Content-Type": "application/json", "Idempotency-Key": str(event_id),
                                              "X-ART-Event-ID": str(event_id), "X-ART-Signature": f"t={stamp},v1={signature}"}) as response):
            if 200 <= response.status_code < 300:
                return True
            if response.status_code == 429 or response.status_code >= 500:
                return False
            raise PermanentDeliveryError("Notification destination rejected the event")
    except (httpx.HTTPError, TimeoutError):
        return False


class AutomationService:
    def __init__(self, store: AutomationStore, dispatch: Dispatch, *,
                 scenarios: Iterable[str] = ("shadow-demo",), destinations: Iterable[Destination] = (),
                 sender: Sender = send_notification, clock: Callable[[], datetime] = lambda: datetime.now(UTC),
                 reference_check: ReferenceCheck | None = None) -> None:
        self.store, self.dispatch, self.sender, self.clock = store, dispatch, sender, clock
        self.scenarios = frozenset(scenarios)
        values = tuple(destinations)
        if len({x.destination_id for x in values}) != len(values):
            raise ValueError("Duplicate configured notification destination")
        self.destinations = {x.destination_id: x for x in values}
        self.reference_check = reference_check

    @property
    def durable(self) -> bool:
        return self.store.durable

    async def health_check(self) -> None:
        await self.store.health_check()

    async def schedules(self, org: str) -> list[Schedule]:
        return [job for job in await self.store.list_jobs(org, "schedule") if isinstance(job, Schedule)]

    async def create_schedule(self, org: str, request: ScheduleCreate) -> Schedule:
        if request.scenario_id not in self.scenarios:
            raise ValueError("Scenario is not configured for scheduling")
        job = Schedule(job_id=uuid4(), **request.model_dump())
        await self.store.put(org, job, expected_version=None, now=self.clock())
        return job

    async def update_schedule(self, org: str, job_id: UUID, request: ScheduleUpdate) -> Schedule:
        old = await self.store.get(org, job_id)
        if not isinstance(old, Schedule):
            raise AutomationConflict("Schedule is unavailable")
        changed = old.model_copy(update={"enabled": request.enabled, "interval_minutes": request.interval_minutes or old.interval_minutes,
                                         "version": old.version + 1,
                                         "attempts": 0 if request.enabled and not old.enabled else old.attempts})
        await self.store.put(org, changed, expected_version=request.expected_version, now=self.clock())
        return changed

    def destinations_public(self, org: str) -> list[dict[str, str]]:
        return [{"destination_id": x.destination_id} for x in self.destinations.values() if org in x.organizations]

    async def deliveries(self, org: str) -> list[Delivery]:
        return [job for job in await self.store.list_jobs(org, "notification") if isinstance(job, Delivery)]

    async def enqueue(self, org: str, request: NotificationCreate) -> Delivery:
        dest = self.destinations.get(request.destination_id)
        if dest is None or org not in dest.organizations:
            raise ValueError("Notification destination is unavailable")
        if request.kind != "test" and (self.reference_check is None or not await self.reference_check(org, request.kind, request.reference_id, request.status)):
            raise ValueError("Notification reference is unavailable")
        now = self.clock()
        job = Delivery(job_id=request.event_id, notification=request, created_at=now, next_due=now)
        saved = await self.store.put(org, job, expected_version=None, now=now)
        if not isinstance(saved, Delivery):
            raise AutomationConflict("Notification identifier conflicts")
        return saved

    async def tick(self, org: str, *, limit: int = 10) -> dict[str, int]:
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("Automation batch limit must be 1..20")
        counts = {"claimed": 0, "dispatched": 0, "retrying": 0, "disabled": 0, "fenced": 0}
        for _ in range(limit):
            claims = await self.store.claim(org, "schedule", now=self.clock(), limit=1)
            if not claims:
                break
            claim = claims[0]
            job = claim.job
            if not isinstance(job, Schedule) or job.occurrence_id is None or job.occurrence_due is None:
                raise AutomationConflict("Invalid schedule claim")
            counts["claimed"] += 1
            try:
                if job.attempts > 5:
                    raise AutomationConflict("Schedule attempts exhausted")
                await asyncio.wait_for(self.dispatch(org, job.scenario_id, f"schedule:{job.job_id}:{job.occurrence_id}"), timeout=30)
                now = self.clock()
                interval = timedelta(minutes=job.interval_minutes)
                jumps = max(1, int((now - job.occurrence_due) // interval) + 1)
                changed = job.model_copy(update={"next_due": job.occurrence_due + interval * jumps, "occurrence_id": None,
                                                 "occurrence_due": None, "attempts": 0, "last_error": None, "version": job.version + 1})
                outcome = "dispatched"
            except Exception:  # noqa: BLE001 - persist a fixed diagnostic, never provider/credential text
                now = self.clock()
                changed = job.model_copy(update={"next_due": now + timedelta(seconds=min(3600, 5 * 2 ** min(job.attempts, 10))),
                                                 "enabled": job.attempts < 5, "last_error": "dispatch-failed", "version": job.version + 1})
                outcome = "retrying" if changed.enabled else "disabled"
            if await self.store.finish(org, claim, changed, now=now):
                counts[outcome] += 1
            else:
                counts["fenced"] += 1
        return counts

    async def deliver(self, org: str, *, limit: int = 10) -> dict[str, int]:
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("Automation batch limit must be 1..20")
        counts = {"claimed": 0, "delivered": 0, "retrying": 0, "failed": 0, "fenced": 0}
        for _ in range(limit):
            claims = await self.store.claim(org, "notification", now=self.clock(), limit=1)
            if not claims:
                break
            claim = claims[0]
            job = claim.job
            if not isinstance(job, Delivery):
                raise AutomationConflict("Invalid notification claim")
            counts["claimed"] += 1
            destination = self.destinations.get(job.notification.destination_id)
            permanent = destination is None or org not in destination.organizations or job.attempts > 5
            delivered = False
            error = "destination-unavailable" if permanent else "delivery-failed"
            if destination is not None and not permanent:
                body = json.dumps({"format": "art-notification-v1", "event_id": str(job.job_id), "organization_id": org,
                                   "kind": job.notification.kind, "reference_id": str(job.notification.reference_id),
                                   "status": job.notification.status, "created_at": job.created_at.isoformat()},
                                  sort_keys=True, separators=(",", ":")).encode()
                try:
                    delivered = await asyncio.wait_for(self.sender(destination, body, job.job_id), timeout=20)
                except PermanentDeliveryError:
                    permanent, error = True, "delivery-rejected"
                except Exception:  # noqa: BLE001 - don't persist response bodies or endpoint values
                    delivered = False
            now = self.clock()
            failed = permanent or job.attempts >= 5
            values: dict[str, object] = {"version": job.version + 1}
            if delivered:
                values.update(state="delivered", enabled=False, last_error=None)
                outcome = "delivered"
            elif failed:
                values.update(state="failed", enabled=False, last_error=error if permanent else "attempts-exhausted")
                outcome = "failed"
            else:
                values.update(next_due=now + timedelta(seconds=min(3600, 5 * 2 ** min(job.attempts, 10))), last_error=error)
                outcome = "retrying"
            changed = job.model_copy(update=values)
            if await self.store.finish(org, claim, changed, now=now):
                counts[outcome] += 1
            else:
                counts["fenced"] += 1
        return counts
