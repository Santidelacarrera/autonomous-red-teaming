"""Durable, tenant-bound billing reconciliation; signed events never directly grant access."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Literal, Never, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from art_sim.billing.models import BillingInterval, Plan, Subscription, SubscriptionStatus
from art_sim.domain.exceptions import DependencyUnavailableError
from art_sim.security.identity import ORGANIZATION_ID_PATTERN

MAX_EVENT_BYTES = 65_536
VERIFICATION_TTL = timedelta(minutes=30)


class BillingInvalid(ValueError):
    pass


class BillingConflict(ValueError):
    pass


class BillingUnavailable(DependencyUnavailableError):
    pass


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    @field_validator("paid_until", "verified_at", check_fields=False)
    @classmethod
    def aware_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("Billing timestamps require a timezone")
        return value


class BillingBinding(_Model):
    customer_id: str = Field(pattern=r"^cus_[A-Za-z0-9]{1,128}$")
    subscription_id: str = Field(pattern=r"^sub_[A-Za-z0-9]{1,128}$")
    price_id: str = Field(pattern=r"^price_[A-Za-z0-9]{1,128}$")
    plan_id: str = Field(min_length=1, max_length=128)
    period_anchor: datetime
    interval: BillingInterval = BillingInterval.MONTHLY

    @field_validator("period_anchor")
    @classmethod
    def anchor(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None or value.day > 28:
            raise ValueError("Use an aware anchor on day 1 through 28")
        return value


class BindingChange(BillingBinding):
    expected_version: int = Field(strict=True, ge=0)


class ReconcileRequest(_Model):
    clear_hold: bool = Field(default=False, strict=True)
    expected_version: int = Field(strict=True, ge=1)


class BillingState(_Model):
    binding: BillingBinding
    livemode: bool = Field(default=False, strict=True)
    version: int = Field(strict=True, ge=1)
    status: Literal["active", "suspended", "cancelled"] = "suspended"
    reason: str = Field(default="binding-awaits-verification", pattern=r"^[a-z-]{1,64}$")
    paid_until: datetime | None = None
    verified_at: datetime | None = None
    hold: bool = Field(default=False, strict=True)
    last_charge_id: str | None = Field(default=None, pattern=r"^ch_[A-Za-z0-9]{1,128}$")


class Assessment(_Model):
    status: Literal["active", "suspended", "cancelled"]
    reason: str = Field(pattern=r"^[a-z-]{1,64}$")
    paid_until: datetime | None = None
    hold: bool = Field(default=False, strict=True)
    charge_id: str | None = Field(default=None, pattern=r"^ch_[A-Za-z0-9]{1,128}$")
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")


class BillingProvider(Protocol):
    async def validate_binding(self, organization: str, binding: BillingBinding, *, livemode: bool) -> None: ...
    async def assess(self, binding: BillingBinding, *, livemode: bool, now: datetime) -> Assessment: ...


class BillingTransaction(Protocol):
    async def state(self) -> BillingState | None: ...
    async def save(self, state: BillingState) -> None: ...
    async def event_hash(self, event_id: str) -> str | None: ...
    async def record_event(self, event_id: str, content_hash: str, event_type: str, at: datetime) -> None: ...


class BillingStore(Protocol):
    durable: bool
    def locked(self, organization: str) -> AbstractAsyncContextManager[BillingTransaction]: ...
    async def read(self, organization: str) -> BillingState | None: ...
    async def health_check(self) -> None: ...


class _MemoryTransaction:
    def __init__(self, states: dict[str, BillingState], events: dict[tuple[str, str], str], org: str) -> None:
        self.states, self.events, self.org = states, events, org

    async def state(self) -> BillingState | None:
        return self.states.get(self.org)

    async def save(self, state: BillingState) -> None:
        self.states[self.org] = state

    async def event_hash(self, event_id: str) -> str | None:
        return self.events.get((self.org, event_id))

    async def record_event(self, event_id: str, content_hash: str, event_type: str, at: datetime) -> None:
        if sum(org == self.org for org, _ in self.events) >= 50_000:
            raise BillingUnavailable("Billing event capacity reached")
        self.events[self.org, event_id] = content_hash


class InMemoryBillingStore:
    """Development adapter only; production composition must require durable=True."""
    durable = False

    def __init__(self) -> None:
        self.states: dict[str, BillingState] = {}
        self.events: dict[tuple[str, str], str] = {}
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def locked(self, organization: str) -> AsyncIterator[BillingTransaction]:
        async with self._lock:
            before_states, before_events = self.states.copy(), self.events.copy()
            try:
                yield _MemoryTransaction(self.states, self.events, organization)
            except BaseException:
                self.states, self.events = before_states, before_events
                raise

    async def read(self, organization: str) -> BillingState | None:
        async with self._lock:
            return self.states.get(organization)

    async def health_check(self) -> None:
        pass


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            raise BillingInvalid("Invalid billing JSON")
        result[name] = value
    return result


def _constant(_: str) -> Never:
    raise BillingInvalid("Invalid billing JSON")


def _finite(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise BillingInvalid("Invalid billing JSON")
    return parsed


def strict_json(raw: bytes) -> dict[str, object]:
    try:
        if not raw or len(raw) > MAX_EVENT_BYTES:
            raise BillingInvalid("Invalid billing JSON")
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant, parse_float=_finite)
        if not isinstance(result, dict):
            raise BillingInvalid("Invalid billing JSON")
        return result
    except (ValueError, UnicodeError, RecursionError) as error:
        raise BillingInvalid("Invalid billing JSON") from error


def authenticate_event(raw: bytes, signature: str, secret: str, *, livemode: bool, now: float | None = None) -> dict[str, object]:
    if (len(raw) > MAX_EVENT_BYTES or len(signature) > 8192
        or re.fullmatch(r"whsec_[A-Za-z0-9]{8,256}", secret) is None):
        raise BillingInvalid("Invalid webhook authentication")
    stamps, signatures = [], []
    for item in signature.split(","):
        name, separator, value = item.partition("=")
        if not separator:
            raise BillingInvalid("Invalid webhook authentication")
        if name == "t":
            stamps.append(value)
        elif name == "v1":
            signatures.append(value)
    current = time.time() if now is None else now
    if (not math.isfinite(current) or len(stamps) != 1
        or re.fullmatch(r"[0-9]{1,12}", stamps[0]) is None or abs(current - int(stamps[0])) > 300):
        raise BillingInvalid("Invalid webhook authentication")
    expected = hmac.new(secret.encode(), stamps[0].encode() + b"." + raw, hashlib.sha256).hexdigest()
    if not any(re.fullmatch(r"[a-f0-9]{64}", value) and hmac.compare_digest(value, expected) for value in signatures):
        raise BillingInvalid("Invalid webhook authentication")
    event = strict_json(raw)
    if (event.get("object") != "event" or event.get("livemode") is not livemode
        or not isinstance(event.get("id"), str) or re.fullmatch(r"evt_[A-Za-z0-9]{1,128}", str(event["id"])) is None
        or not isinstance(event.get("type"), str) or re.fullmatch(r"[a-z_.]{1,128}", str(event["type"])) is None
        or not isinstance(event.get("data"), dict)):
        raise BillingInvalid("Invalid webhook event")
    return event


class BillingService:
    def __init__(self, store: BillingStore, provider: BillingProvider, plans: Iterable[Plan], webhook_secret: str,
                 *, price_plans: Mapping[str, str] | None = None, livemode: bool = False,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        if type(livemode) is not bool or re.fullmatch(r"whsec_[A-Za-z0-9]{8,256}", webhook_secret) is None:
            raise BillingInvalid("Invalid billing configuration")
        self.store, self.provider, self.livemode, self.clock = store, provider, livemode, clock
        self._plans = {p.plan_id: p for p in plans}
        self._price_plans = dict(price_plans or {})
        if (not self._price_plans or len(self._price_plans) > 1000
            or any(not isinstance(key, str) or not isinstance(value, str)
                   or re.fullmatch(r"price_[A-Za-z0-9]{1,128}", key) is None or value not in self._plans
                   for key, value in self._price_plans.items())):
            raise BillingInvalid("Operator price-to-plan mapping is required")
        self._secret = webhook_secret

    @property
    def durable(self) -> bool:
        return self.store.durable

    async def state(self, organization: str) -> dict[str, object]:
        self._organization(organization)
        state = await self.store.read(organization)
        return {"configured": True, "livemode": self.livemode, "state": state.model_dump(mode="json") if state else None}

    @staticmethod
    def _organization(organization: str) -> None:
        if re.fullmatch(ORGANIZATION_ID_PATTERN, organization) is None:
            raise BillingInvalid("Invalid billing organization")

    async def bind(self, organization: str, change: BindingChange) -> dict[str, object]:
        self._organization(organization)
        if change.plan_id not in self._plans or self._price_plans.get(change.price_id) != change.plan_id:
            raise BillingInvalid("Unknown billing plan")
        binding = BillingBinding.model_validate(change.model_dump(exclude={"expected_version"}))
        async with asyncio.timeout(25):
            await self.provider.validate_binding(organization, binding, livemode=self.livemode)
        async with self.store.locked(organization) as tx:
            current = await tx.state()
            version = current.version if current else 0
            if version != change.expected_version:
                raise BillingConflict("Billing version changed")
            await tx.save(BillingState(binding=binding, livemode=self.livemode, version=version + 1))
        return await self.state(organization)

    async def _refresh(self, tx: BillingTransaction, current: BillingState, *, organization: str, hold: bool) -> tuple[BillingState, bool]:
        now = self.clock()
        unavailable = False
        try:
            async with asyncio.timeout(25):
                if self._price_plans.get(current.binding.price_id) != current.binding.plan_id:
                    raise BillingUnavailable("Billing mapping is no longer configured")
                await self.provider.validate_binding(organization, current.binding, livemode=self.livemode)
                assessment = await self.provider.assess(current.binding, livemode=self.livemode, now=now)
            if current.binding.plan_id not in self._plans:
                assessment = Assessment(status="suspended", reason="unknown-plan")
            elif assessment.status == "active" and assessment.currency != self._plans[current.binding.plan_id].currency:
                assessment = Assessment(status="suspended", reason="currency-mismatch")
        except Exception:  # noqa: BLE001 - provider failures may contain keys or financial records
            assessment = Assessment(status="suspended", reason="provider-unavailable")
            unavailable = True
        hold = hold or assessment.hold
        updated = BillingState(binding=current.binding, livemode=self.livemode, version=current.version + 1,
            status="suspended" if hold else assessment.status, reason="review-hold" if hold else assessment.reason,
            paid_until=assessment.paid_until, verified_at=now, hold=hold,
            last_charge_id=assessment.charge_id or current.last_charge_id)
        await tx.save(updated)
        return updated, unavailable

    async def reconcile(self, organization: str, request: ReconcileRequest) -> dict[str, object]:
        self._organization(organization)
        async with self.store.locked(organization) as tx:
            current = await tx.state()
            if current is None or current.version != request.expected_version or current.livemode is not self.livemode:
                raise BillingConflict("Billing version changed")
            _, unavailable = await self._refresh(tx, current, organization=organization, hold=current.hold and not request.clear_hold)
        if unavailable:
            raise BillingUnavailable("Billing provider is temporarily unavailable")
        return await self.state(organization)

    async def webhook(self, organization: str, raw: bytes, signature: str) -> dict[str, object]:
        self._organization(organization)
        event = self.authenticate(raw, signature)
        digest = hashlib.sha256(raw).hexdigest()
        event_id, event_type = str(event["id"]), str(event["type"])
        data = event["data"]
        obj = data.get("object") if isinstance(data, dict) else None
        if not isinstance(obj, dict):
            raise BillingInvalid("Invalid webhook event")
        async with self.store.locked(organization) as tx:
            current = await tx.state()
            if current is None or current.livemode is not self.livemode:
                raise BillingInvalid("Webhook does not match the configured customer")
            customer_matches = obj.get("customer") == current.binding.customer_id
            dispute_matches = (event_type.startswith("charge.dispute.") and current.last_charge_id is not None
                               and obj.get("charge") == current.last_charge_id)
            if not customer_matches and not dispute_matches:
                raise BillingInvalid("Webhook does not match the configured customer")
            previous = await tx.event_hash(event_id)
            if previous is not None:
                if not hmac.compare_digest(previous, digest):
                    raise BillingConflict("Webhook event conflicts with retained content")
                return {"received": True, "duplicate": True}
            relevant = event_type.startswith(("invoice.", "customer.subscription.", "charge."))
            if event_type.startswith("customer.subscription.") and obj.get("id") != current.binding.subscription_id:
                relevant = False
            unavailable = False
            if relevant:
                refund_hold = event_type in {"charge.refunded", "charge.dispute.created"}
                _, unavailable = await self._refresh(tx, current, organization=organization, hold=current.hold or refund_hold)
            if not unavailable:
                await tx.record_event(event_id, digest, event_type, self.clock())
        if unavailable:
            # Denial committed, but no processed receipt: Stripe can retry safely.
            raise BillingUnavailable("Billing provider is temporarily unavailable")
        return {"received": True, "duplicate": False, "ignored": not relevant}

    def authenticate(self, raw: bytes, signature: str) -> dict[str, object]:
        return authenticate_event(raw, signature, self._secret, livemode=self.livemode, now=self.clock().timestamp())

    async def subscription_loader(self, organization: str) -> Subscription | None:
        self._organization(organization)
        state = await self.store.read(organization)
        now = self.clock()
        if state is None:
            return None
        active = (state.livemode is self.livemode and state.status == "active" and not state.hold and state.paid_until is not None
                  and state.paid_until > now and state.verified_at is not None
                  and timedelta(0) <= now - state.verified_at <= VERIFICATION_TTL)
        return Subscription(organization, state.binding.plan_id, state.binding.period_anchor,
                            status=SubscriptionStatus.ACTIVE if active else SubscriptionStatus.SUSPENDED,
                            interval=state.binding.interval)
