"""Provider truth, replay identity, tenant binding and shared entitlement freshness."""
from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from art_sim.billing import (
    EntitlementService,
    InMemoryUsageLedger,
    Metric,
    Plan,
    QuotaExceededError,
    SubscriptionRegistry,
)
from art_sim.billing.reconciliation import (
    Assessment,
    BillingBinding,
    BillingConflict,
    BillingInvalid,
    BillingService,
    BillingUnavailable,
    BindingChange,
    InMemoryBillingStore,
    ReconcileRequest,
    authenticate_event,
)
from art_sim.billing.stripe_provider import StripeBillingProvider

# Deliberately assembled, public test fixtures; no provider credential is stored here.
TEST_API_KEY = "sk_test_" + "fixtureonly123456"
LIVE_API_KEY = "sk_live_" + "fixtureonly123456"
NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)
SECRET = "whsec_fixtureonly123456789"
PLAN = Plan("paid", "Fixture", {Metric.SIMULATION_RUN: 2, Metric.ASSETS_MONITORED: 3}, features=frozenset({"choke_points"}))
BINDING = BillingBinding(customer_id="cus_a", subscription_id="sub_a", price_id="price_a", plan_id="paid", period_anchor=datetime(2026, 12, 1, tzinfo=UTC))


class Provider:
    def __init__(self) -> None:
        self.calls = 0
        self.failure = False
        self.assessment = Assessment(status="active", reason="paid-and-verified", paid_until=NOW+timedelta(days=1), charge_id="ch_a", currency="USD")

    async def validate_binding(self, organization: str, binding: BillingBinding, *, livemode: bool) -> None:
        pass

    async def assess(self, binding: BillingBinding, *, livemode: bool, now: datetime) -> Assessment:
        self.calls += 1
        if self.failure:
            raise RuntimeError("PRIVATE-provider-credential")
        return self.assessment


def service(provider: Provider | None = None, store: InMemoryBillingStore | None = None) -> BillingService:
    return BillingService(store or InMemoryBillingStore(), provider or Provider(), [PLAN], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)


async def bind(svc: BillingService) -> None:
    await svc.bind("acme", BindingChange(**BINDING.model_dump(), expected_version=0))


def event(event_id: str = "evt_a", kind: str = "invoice.paid", customer: str = "cus_a", **extra: object) -> tuple[bytes, str]:
    obj = {"customer": customer, **extra}
    raw = json.dumps({"id": event_id, "object": "event", "livemode": False, "type": kind, "data": {"object": obj}}).encode()
    stamp = str(int(NOW.timestamp()))
    digest = hmac.new(SECRET.encode(), stamp.encode()+b"."+raw, hashlib.sha256).hexdigest()
    return raw, f"t={stamp},v1={digest}"


async def test_binding_cannot_activate_and_registry_reads_shared_reconciled_state() -> None:
    svc = service()
    await bind(svc)
    peer = BillingService(svc.store, svc.provider, [PLAN], SECRET, price_plans={"price_a": "paid"}, clock=lambda: NOW)
    gate = EntitlementService([PLAN], SubscriptionRegistry(), InMemoryUsageLedger(), lambda: NOW, subscription_loader=peer.subscription_loader)
    assert not (await gate.check("acme", Metric.SIMULATION_RUN)).allowed
    await svc.webhook("acme", *event())
    assert (await gate.check("acme", Metric.SIMULATION_RUN)).allowed
    assert await gate.feature_enabled_current("acme", "choke_points")
    assert not gate.feature_enabled("acme", "choke_points")  # sync calls fail closed in dynamic mode
    assert (await gate.require_asset_count_current("acme", 3)).allowed
    with pytest.raises(QuotaExceededError):
        await gate.require_asset_count_current("acme", 4)


async def test_replay_is_stable_and_conflicting_bytes_do_not_change_state() -> None:
    provider = Provider(); svc = service(provider)
    await bind(svc)
    first = event()
    await svc.webhook("acme", *first)
    before = await svc.state("acme")
    assert (await svc.webhook("acme", *first))["duplicate"] is True
    assert provider.calls == 1
    with pytest.raises(BillingConflict):
        await svc.webhook("acme", *event(extra="changed"))
    assert await svc.state("acme") == before


async def test_concurrent_replays_fetch_once_and_foreign_customer_cannot_mutate() -> None:
    provider = Provider(); svc = service(provider)
    await bind(svc)
    results = await asyncio.gather(*(svc.webhook("acme", *event()) for _ in range(8)))
    assert sum(not x["duplicate"] for x in results) == 1 and provider.calls == 1
    before = await svc.state("acme")
    for org, customer in (("foreign", "cus_a"), ("acme", "cus_foreign")):
        with pytest.raises(BillingInvalid):
            await svc.webhook(org, *event(customer=customer))
    assert await svc.state("acme") == before


async def test_provider_failure_commits_denial_but_retries_same_event_successfully() -> None:
    provider = Provider(); svc = service(provider)
    await bind(svc); await svc.webhook("acme", *event())
    provider.failure = True
    with pytest.raises(BillingUnavailable, match="temporarily unavailable"):
        await svc.webhook("acme", *event("evt_retry"))
    assert (await svc.subscription_loader("acme")).status.value == "suspended"  # type: ignore[union-attr]
    provider.failure = False
    assert (await svc.webhook("acme", *event("evt_retry")))["duplicate"] is False
    assert (await svc.subscription_loader("acme")).status.value == "active"  # type: ignore[union-attr]


async def test_old_event_cannot_reactivate_current_cancelled_state() -> None:
    provider = Provider(); svc = service(provider)
    await bind(svc); await svc.webhook("acme", *event())
    provider.assessment = Assessment(status="cancelled", reason="provider-cancelled")
    await svc.webhook("acme", *event("evt_oldpaid", created=1))
    assert (await svc.subscription_loader("acme")).status.value == "suspended"  # type: ignore[union-attr]


async def test_refund_hold_requires_explicit_fresh_review_and_mapped_dispute_charge() -> None:
    svc = service(); await bind(svc); await svc.webhook("acme", *event())
    raw, sig = event("evt_dispute", "charge.dispute.created", charge="ch_a")
    data = json.loads(raw); del data["data"]["object"]["customer"]
    raw = json.dumps(data).encode();stamp = str(int(NOW.timestamp()));sig = f"t={stamp},v1="+hmac.new(SECRET.encode(), stamp.encode()+b"."+raw, hashlib.sha256).hexdigest()
    await svc.webhook("acme", raw, sig)
    assert (await svc.subscription_loader("acme")).status.value == "suspended"  # type: ignore[union-attr]
    await svc.webhook("acme", *event("evt_nextpaid"))
    current = await svc.store.read("acme"); assert current is not None and current.hold
    await svc.reconcile("acme", ReconcileRequest(expected_version=current.version, clear_hold=True))
    assert (await svc.subscription_loader("acme")).status.value == "active"  # type: ignore[union-attr]


async def test_stale_or_expired_verification_denies_replayed_admission() -> None:
    svc = service(); await bind(svc); await svc.webhook("acme", *event())
    gate = EntitlementService([PLAN], SubscriptionRegistry(), InMemoryUsageLedger(), lambda: NOW, subscription_loader=svc.subscription_loader)
    await gate.consume("acme", Metric.SIMULATION_RUN, "same")
    svc.clock = lambda: NOW+timedelta(minutes=31)
    with pytest.raises(QuotaExceededError):
        await gate.consume("acme", Metric.SIMULATION_RUN, "same")
    with pytest.raises(QuotaExceededError):
        await gate.consume_many("acme", Metric.SIMULATION_RUN, ["same"])
    svc.clock = lambda: NOW+timedelta(days=2)
    assert not (await gate.check("acme", Metric.SIMULATION_RUN)).allowed


async def test_live_mode_never_reuses_test_state_and_bind_is_cas() -> None:
    svc = service(); await bind(svc); await svc.webhook("acme", *event())
    live = BillingService(svc.store, svc.provider, [PLAN], SECRET, price_plans={"price_a": "paid"}, livemode=True, clock=lambda: NOW)
    assert (await live.subscription_loader("acme")).status.value == "suspended"  # type: ignore[union-attr]
    with pytest.raises(BillingConflict):
        await svc.bind("acme", BindingChange(**BINDING.model_dump(), expected_version=0))


@pytest.mark.parametrize("signature", ["", "t=1,v1="+"0"*64, "t=1796644800,t=1796644800,v1="+"0"*64])
def test_invalid_signatures_fail_before_trusting_event(signature: str) -> None:
    with pytest.raises(BillingInvalid):
        authenticate_event(event()[0], signature, SECRET, livemode=False, now=NOW.timestamp())


def provider_objects() -> dict[str, Any]:
    base = {"customer": "cus_a", "livemode": False}
    return {
        "/v1/subscriptions/sub_a": {**base, "object": "subscription", "id": "sub_a", "status": "active", "pause_collection": None,
            "items": {"has_more": False, "data": [{"price": {"id": "price_a", "recurring": {"interval": "month", "interval_count": 1}}, "quantity": 1,
                "current_period_start": int((NOW-timedelta(days=1)).timestamp()), "current_period_end": int((NOW+timedelta(days=29)).timestamp())}]}, "latest_invoice": "in_a"},
        "/v1/invoices/in_a": {**base, "object": "invoice", "id": "in_a", "parent": {"subscription_details": {"subscription": "sub_a"}},
            "amount_due": 100, "amount_paid": 100, "amount_remaining": 0, "post_payment_credit_notes_amount": 0, "status": "paid", "currency": "usd"},
        "/v1/invoice_payments": {"object": "list", "has_more": False, "data": [{"object": "invoice_payment", "invoice": "in_a", "status": "paid",
            "livemode": False, "amount_paid": 100, "currency": "usd", "payment": {"type": "payment_intent", "payment_intent": "pi_a"}}]},
        "/v1/payment_intents/pi_a": {**base, "object": "payment_intent", "id": "pi_a", "status": "succeeded", "amount_received": 100, "latest_charge": "ch_a", "currency": "usd"},
        "/v1/charges/ch_a": {**base, "object": "charge", "id": "ch_a", "payment_intent": "pi_a", "amount_refunded": 0, "refunded": False,
            "disputed": False, "paid": True, "captured": True, "status": "succeeded", "amount_captured": 100, "currency": "usd"},
    }


async def test_price_to_plan_authority_is_server_controlled() -> None:
    elite = Plan("elite", "Higher entitlement", {Metric.SIMULATION_RUN: None})
    store = InMemoryBillingStore()
    svc = BillingService(store, Provider(), [PLAN, elite], SECRET, price_plans={"price_a": "paid"})
    with pytest.raises(BillingInvalid):
        await svc.bind("acme", BindingChange(**{**BINDING.model_dump(), "plan_id": "elite"}, expected_version=0))
    assert await store.read("acme") is None
    with pytest.raises(BillingInvalid):
        BillingService(store, Provider(), [PLAN], SECRET)


async def test_provider_ownership_is_verified_before_customer_can_be_reserved() -> None:
    objects = provider_objects()
    sub = objects["/v1/subscriptions/sub_a"]
    sub["metadata"] = {"organization_id": "foreign"}
    provider = StripeBillingProvider(TEST_API_KEY, transport=httpx.MockTransport(
        lambda request: httpx.Response(200, json=objects[request.url.path])))
    store = InMemoryBillingStore()
    svc = BillingService(store, provider, [PLAN], SECRET, price_plans={"price_a": "paid"})
    with pytest.raises(BillingUnavailable):
        await bind(svc)
    assert await store.read("acme") is None
    sub["metadata"] = {"organization_id": "acme"}
    await bind(svc)
    assert await store.read("acme") is not None


@pytest.mark.parametrize("change,reason", [("none", "paid-and-verified"), ("refund", "refund-or-dispute"), ("unknown-price", "unsupported-price"), ("unpaid", "invoice-not-paid"), ("cancelled", "provider-cancelled")])
async def test_provider_retrieves_current_complete_payment_chain(change: str, reason: str) -> None:
    objects = copy.deepcopy(provider_objects()); requests = []
    sub = objects["/v1/subscriptions/sub_a"]; assert isinstance(sub, dict)
    if change == "refund": objects["/v1/charges/ch_a"]["amount_refunded"] = 1
    if change == "unknown-price": sub["items"]["data"][0]["price"]["id"] = "price_unknown"
    if change == "unpaid": objects["/v1/invoices/in_a"]["status"] = "open"
    if change == "cancelled": sub["status"] = "canceled"

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.method == "GET" and request.url.host == "api.stripe.com" and "cookie" not in request.headers
        return httpx.Response(200, json=objects[request.url.path], headers={"Set-Cookie": "private=not-forwarded"})

    provider = StripeBillingProvider(TEST_API_KEY, transport=httpx.MockTransport(handle))
    assessment = await provider.assess(BINDING, livemode=False, now=NOW)
    assert assessment.reason == reason
    assert (assessment.status == "active") == (change == "none")
    if change == "none":
        assert len(requests) == 5
        assert requests[2].url.params["invoice"] == "in_a"


@pytest.mark.parametrize("mode,key", [(False, LIVE_API_KEY), (True, TEST_API_KEY)])
def test_key_mode_must_be_selected_explicitly(mode: bool, key: str) -> None:
    with pytest.raises(BillingUnavailable):
        StripeBillingProvider(key, livemode=mode)
