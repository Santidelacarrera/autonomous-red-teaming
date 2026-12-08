"""Entitlement checks and metering over a pluggable, asynchronous usage ledger."""

from __future__ import annotations

import asyncio
import calendar
from collections.abc import Awaitable, Callable, Iterable, Sequence
from datetime import UTC, datetime
from typing import Protocol

from art_sim.billing.models import (
    DecisionReason,
    EntitlementDecision,
    FeatureNotInPlanError,
    InvoicePreview,
    Metric,
    Plan,
    QuotaExceededError,
    RecordOutcome,
    Subscription,
    SubscriptionStatus,
    UsageEvent,
)
from art_sim.billing.pricing import compute_invoice_preview


class UsageLedger(Protocol):
    """Append-only usage store. A production ledger must be durable and transactional."""

    async def record(self, event: UsageEvent) -> bool:
        """Store the event; return False (and change nothing) if its id was already recorded."""

    async def contains(self, organization_id: str, event_id: str) -> bool:
        """Whether this organization already recorded ``event_id``."""

    async def total(self, organization_id: str, metric: Metric, start: datetime, end: datetime) -> int:
        """Sum quantities with ``start <= occurred_at < end`` for one organization."""

    async def record_within(
        self, event: UsageEvent, *, limit: int | None, start: datetime, end: datetime
    ) -> RecordOutcome:
        """Atomically record ``event`` unless doing so would exceed ``limit`` in ``[start, end)``.

        Concurrent callers (other tasks, other replicas) must be serialized per organization and
        metric so the cap can never be overshot. A replayed ``event_id`` is ``DUPLICATE`` and is
        answered even when the cap is already exhausted.
        """


class InMemoryUsageLedger:
    """Process-local ledger for development and tests. Not durable: usage is lost on restart."""

    durable = False

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], UsageEvent] = {}
        self._lock = asyncio.Lock()

    async def record(self, event: UsageEvent) -> bool:
        key = (event.organization_id, event.event_id)  # ids are scoped per tenant
        async with self._lock:
            if key in self._events:
                return False
            self._events[key] = event
            return True

    async def contains(self, organization_id: str, event_id: str) -> bool:
        async with self._lock:
            return (organization_id, event_id) in self._events

    async def total(self, organization_id: str, metric: Metric, start: datetime, end: datetime) -> int:
        async with self._lock:
            return self._total(organization_id, metric, start, end)

    def _total(self, organization_id: str, metric: Metric, start: datetime, end: datetime) -> int:
        return sum(
            e.quantity
            for e in self._events.values()
            if e.organization_id == organization_id and e.metric is metric and start <= e.occurred_at < end
        )

    async def record_within(
        self, event: UsageEvent, *, limit: int | None, start: datetime, end: datetime
    ) -> RecordOutcome:
        key = (event.organization_id, event.event_id)
        async with self._lock:
            if key in self._events:
                return RecordOutcome.DUPLICATE
            if limit is not None and self._total(event.organization_id, event.metric, start, end) + event.quantity > limit:
                return RecordOutcome.OVER_LIMIT
            self._events[key] = event
            return RecordOutcome.RECORDED


class SubscriptionRegistry:
    """Organization → subscription. There is no implicit default unless one is configured.

    ``development_default_plan_id`` exists only for the local composition root; production must
    leave it unset so an organization without a subscription is denied (fail closed).
    """

    def __init__(
        self,
        subscriptions: Iterable[Subscription] = (),
        *,
        development_default_plan_id: str | None = None,
        development_anchor: datetime | None = None,
    ) -> None:
        self._by_org = {s.organization_id: s for s in subscriptions}
        self._default_plan = development_default_plan_id
        self._anchor = development_anchor or datetime(2026, 1, 1, tzinfo=UTC)

    def get(self, organization_id: str) -> Subscription | None:
        found = self._by_org.get(organization_id)
        if found is not None or self._default_plan is None:
            return found
        return Subscription(organization_id, self._default_plan, self._anchor)


def billing_period(anchor: datetime, now: datetime) -> tuple[datetime, datetime]:
    """Monthly period ``[start, end)`` containing ``now``, anchored on ``anchor``'s day and time."""
    if now < anchor:
        raise ValueError("now precedes the subscription anchor")
    if anchor.tzinfo is not None:
        now = now.astimezone(anchor.tzinfo)  # count months on the anchor's calendar, not UTC's
    months = (now.year - anchor.year) * 12 + (now.month - anchor.month)
    start = _add_months(anchor, months)
    if start > now:
        months -= 1
        start = _add_months(anchor, months)
    return start, _add_months(anchor, months + 1)


def _add_months(moment: datetime, months: int) -> datetime:
    index = moment.year * 12 + (moment.month - 1) + months
    year, month = index // 12, index % 12 + 1
    day = min(moment.day, calendar.monthrange(year, month)[1])  # a 31st anchor must not crash in February
    return moment.replace(year=year, month=month, day=day)


class _Gate:
    """Result of the ledger-free part of a decision: either a denial or the plan window and cap."""

    __slots__ = ("deny", "limit", "window")

    def __init__(
        self,
        deny: EntitlementDecision | None = None,
        window: tuple[datetime, datetime] | None = None,
        limit: int | None = None,
    ) -> None:
        self.deny = deny
        self.window = window
        self.limit = limit

    def period(self) -> tuple[datetime, datetime]:
        """The billing window of an allowing gate (an explicit error, not an ``assert`` that -O strips)."""
        if self.window is None:
            raise RuntimeError("an allowing entitlement gate always carries its billing window")
        return self.window


class EntitlementService:
    """Decide whether an organization may act, and record what it did."""

    def __init__(
        self,
        plans: Iterable[Plan],
        subscriptions: SubscriptionRegistry,
        ledger: UsageLedger,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        *, subscription_loader: Callable[[str], Awaitable[Subscription | None]] | None = None,
    ) -> None:
        self._subscription_loader = subscription_loader
        self._plans = {p.plan_id: p for p in plans}
        self._subscriptions = subscriptions
        self._ledger = ledger
        self._clock = clock
        self._asset_counter: Callable[[str], Awaitable[int]] | None = None

    @property
    def ledger_durable(self) -> bool:
        return bool(getattr(self._ledger, "durable", False))

    # ------------------------------------------------------------------ decisions
    def _gate(self, organization_id: str, metric: Metric, quantity: int) -> _Gate:
        """Everything that does not need the ledger: subscription, plan, period and cap."""
        sub = self._subscriptions.get(organization_id) if self._subscription_loader is None else None
        return self._gate_for_subscription(organization_id, metric, quantity, sub)

    async def _current_subscription(self, organization_id: str) -> Subscription | None:
        return (await self._subscription_loader(organization_id) if self._subscription_loader is not None
                else self._subscriptions.get(organization_id))

    async def _current_gate(self, organization_id: str, metric: Metric, quantity: int) -> _Gate:
        return self._gate_for_subscription(organization_id, metric, quantity, await self._current_subscription(organization_id))

    def _gate_for_subscription(self, organization_id: str, metric: Metric, quantity: int, sub: Subscription | None) -> _Gate:
        def deny(reason: DecisionReason, window: tuple[datetime, datetime] | None = None) -> _Gate:
            return _Gate(
                deny=EntitlementDecision(
                    False, reason, metric, 0, 0, quantity,
                    window[0] if window else None, window[1] if window else None,
                )
            )

        if sub is None:
            return deny(DecisionReason.NO_SUBSCRIPTION)
        plan = self._plans.get(sub.plan_id)
        if plan is None or sub.status is not SubscriptionStatus.ACTIVE:
            return deny(DecisionReason.SUBSCRIPTION_INACTIVE)
        now = self._clock()
        if now < sub.period_anchor:
            return deny(DecisionReason.SUBSCRIPTION_INACTIVE)
        window = billing_period(sub.period_anchor, now)
        if metric not in plan.limits:
            return deny(DecisionReason.NOT_IN_PLAN, window)
        return _Gate(window=window, limit=plan.limits[metric])

    async def check(self, organization_id: str, metric: Metric, quantity: int = 1) -> EntitlementDecision:
        """Return the decision without recording anything. Unknown or inactive → denied."""
        if quantity <= 0:
            raise ValueError("quantity must be positive")
        gate = await self._current_gate(organization_id, metric, quantity)
        if gate.deny is not None:
            return gate.deny
        window = gate.period()
        used = await self._ledger.total(organization_id, metric, *window)
        if gate.limit is not None and used + quantity > gate.limit:
            return EntitlementDecision(False, DecisionReason.QUOTA_EXCEEDED, metric, used, gate.limit, quantity, *window)
        return EntitlementDecision(True, DecisionReason.ALLOWED, metric, used, gate.limit, quantity, *window)

    async def require(self, organization_id: str, metric: Metric, quantity: int = 1) -> EntitlementDecision:
        """Raise :class:`QuotaExceededError` unless the action is permitted."""
        decision = await self.check(organization_id, metric, quantity)
        if not decision.allowed:
            raise QuotaExceededError(decision)
        return decision

    def feature_enabled(self, organization_id: str, feature: str) -> bool:
        sub = self._subscriptions.get(organization_id) if self._subscription_loader is None else None
        return self._feature_for_subscription(sub, feature)

    def _feature_for_subscription(self, sub: Subscription | None, feature: str) -> bool:
        plan = self._plans.get(sub.plan_id) if sub else None
        return bool(
            sub and plan and sub.status is SubscriptionStatus.ACTIVE
            and self._clock() >= sub.period_anchor and feature in plan.features
        )

    def require_feature(self, organization_id: str, feature: str) -> None:
        """Raise :class:`FeatureNotInPlanError` unless an active plan includes ``feature``."""
        if not self.feature_enabled(organization_id, feature):
            raise FeatureNotInPlanError(feature)

    async def feature_enabled_current(self, organization_id: str, feature: str) -> bool:
        return self._feature_for_subscription(await self._current_subscription(organization_id), feature)

    async def require_feature_current(self, organization_id: str, feature: str) -> None:
        if not await self.feature_enabled_current(organization_id, feature):
            raise FeatureNotInPlanError(feature)

    # ------------------------------------------------------------------ assets gauge
    def bind_asset_counter(self, counter: Callable[[str], Awaitable[int]]) -> None:
        """Measure assets from the shared inventory store, so every replica reports the same count."""
        self._asset_counter = counter

    async def assets_monitored(self, organization_id: str) -> int | None:
        """Current asset count, or ``None`` when no inventory is bound (unknown, not 0)."""
        return None if self._asset_counter is None else await self._asset_counter(organization_id)

    async def check_assets(self, organization_id: str) -> EntitlementDecision | None:
        """Compare the measured asset count with the plan cap; ``None`` when it is not measured."""
        count = await self.assets_monitored(organization_id)
        return None if count is None else await self._decide_assets_current(organization_id, count)

    def require_asset_count(self, organization_id: str, count: int) -> EntitlementDecision:
        """Raise :class:`QuotaExceededError` unless holding ``count`` assets fits the plan."""
        if count < 0:
            raise ValueError("asset count must not be negative")
        decision = self._decide_assets(organization_id, count)
        if not decision.allowed:
            raise QuotaExceededError(decision)
        return decision

    async def require_asset_count_current(self, organization_id: str, count: int) -> EntitlementDecision:
        if count < 0:
            raise ValueError("asset count must not be negative")
        decision = await self._decide_assets_current(organization_id, count)
        if not decision.allowed:
            raise QuotaExceededError(decision)
        return decision

    async def _decide_assets_current(self, organization_id: str, count: int) -> EntitlementDecision:
        return self._assets_decision(count, await self._current_gate(organization_id, Metric.ASSETS_MONITORED, 1))

    def _decide_assets(self, organization_id: str, count: int) -> EntitlementDecision:
        return self._assets_decision(count, self._gate(organization_id, Metric.ASSETS_MONITORED, 1))

    def _assets_decision(self, count: int, gate: _Gate) -> EntitlementDecision:
        if gate.deny is not None:
            return gate.deny
        window = gate.period()
        allowed = gate.limit is None or count <= gate.limit
        return EntitlementDecision(
            allowed, DecisionReason.ALLOWED if allowed else DecisionReason.QUOTA_EXCEEDED,
            Metric.ASSETS_MONITORED, count, gate.limit, 0, *window,
        )

    # ------------------------------------------------------------------ metering
    async def record(self, organization_id: str, metric: Metric, event_id: str, quantity: int = 1) -> bool:
        """Record usage idempotently. Returns False when ``event_id`` was already counted."""
        return await self._ledger.record(UsageEvent(event_id, organization_id, metric, quantity, self._clock()))

    async def consume(self, organization_id: str, metric: Metric, event_id: str, quantity: int = 1) -> bool:
        """Check and record as one atomic step; a replayed ``event_id`` is neither charged nor refused."""
        if quantity <= 0:
            raise ValueError("quantity must be positive")
        gate = await self._current_gate(organization_id, metric, quantity)
        if self._subscription_loader is not None and gate.deny is not None:
            raise QuotaExceededError(gate.deny)
        if await self._ledger.contains(organization_id, event_id):
            return False  # idempotent replay, answered even if the quota is now exhausted
        if gate.deny is not None:
            raise QuotaExceededError(gate.deny)
        window = gate.period()
        outcome = await self._ledger.record_within(
            UsageEvent(event_id, organization_id, metric, quantity, self._clock()),
            limit=gate.limit,
            start=window[0],
            end=window[1],
        )
        if outcome is RecordOutcome.DUPLICATE:
            return False
        if outcome is RecordOutcome.OVER_LIMIT:
            used = await self._ledger.total(organization_id, metric, *window)
            raise QuotaExceededError(
                EntitlementDecision(False, DecisionReason.QUOTA_EXCEEDED, metric, used, gate.limit, quantity, *window)
            )
        return True

    async def consume_many(self, organization_id: str, metric: Metric, event_ids: Sequence[str]) -> int:
        """Admit one request's events: replays are free, new ones are pre-flighted as a block, then consumed atomically.

        Returns how many were newly charged. The block pre-flight means a batch that cannot fit burns
        nothing; each ``consume`` stays atomic, so concurrent requests can never over-admit.
        """
        if self._subscription_loader is not None:
            gate = await self._current_gate(organization_id, metric, 1)
            if gate.deny is not None:
                raise QuotaExceededError(gate.deny)
        fresh = [e for e in dict.fromkeys(event_ids) if not await self._ledger.contains(organization_id, e)]
        if fresh:
            await self.require(organization_id, metric, len(fresh))
        # shortcut: under a race a batch can be admitted partly (conservative, never over quota) and there is
        # no refund API; upgrade to a multi-event ledger transaction if partial admission ever matters.
        return sum([await self.consume(organization_id, metric, e) for e in fresh])

    def _period(self, organization_id: str) -> tuple[datetime, datetime] | None:
        sub = self._subscriptions.get(organization_id)
        if sub is None or self._clock() < sub.period_anchor:
            return None
        return billing_period(sub.period_anchor, self._clock())

    # ------------------------------------------------------------------ reporting
    async def summary(self, organization_id: str) -> dict[str, object]:
        """Usage, limits and a non-binding invoice preview for the current period."""
        sub = await self._current_subscription(organization_id)
        if sub is None:
            return {"organization_id": organization_id, "subscription": None,
                    "note": "No subscription: every metered action is denied."}
        plan = self._plans.get(sub.plan_id)
        window = None if self._clock() < sub.period_anchor else billing_period(sub.period_anchor, self._clock())
        assets = await self.assets_monitored(organization_id)
        usage: dict[str, dict[str, int | None]] = {}  # used is None for an unmeasured gauge
        if plan and window:
            for metric, limit in plan.limits.items():
                used = (
                    assets
                    if metric is Metric.ASSETS_MONITORED
                    else await self._ledger.total(organization_id, metric, *window)
                )
                usage[metric.value] = {
                    "used": used,
                    "limit": limit,
                    "remaining": None if limit is None or used is None else max(limit - used, 0),
                }
        if sub.status is not SubscriptionStatus.ACTIVE:  # every metered action is denied: nothing accrues
            preview = InvoicePreview(
                None, plan.currency if plan else "USD",
                basis=(f"subscription {sub.status.value}: nothing would be billed",),
            )
        elif plan:
            preview = compute_invoice_preview(plan, sub, assets)
        else:
            preview = InvoicePreview(None, "USD", basis=("subscription references an unknown plan",))
        return {
            "organization_id": organization_id,
            "subscription": {"plan_id": sub.plan_id, "status": sub.status.value},
            "period": {"start": window[0].isoformat(), "end": window[1].isoformat()} if window else None,
            "usage": usage,
            "features": sorted(plan.features) if plan else [],
            "assets_monitored": assets,
            "invoice_preview": {
                "amount": None if preview.amount is None else str(preview.amount),
                "currency": preview.currency,
                "interval": preview.interval.value,
                "basis": list(preview.basis),
                "note": preview.note,
            },
            "ledger_durable": self.ledger_durable,
        }
