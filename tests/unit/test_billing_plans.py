"""Hypothetical launch plans: monthly/annual prices, volume tiers, unknowns, gauge, feature gating."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal

import pytest

from art_sim.billing import (
    HYPOTHETICAL_PLANS,
    AssetPriceTier,
    BillingInterval,
    DecisionReason,
    EntitlementService,
    InMemoryUsageLedger,
    Plan,
    Subscription,
    SubscriptionRegistry,
    compute_invoice_preview,
)
from art_sim.billing.examples import ENTERPRISE, STARTER, TEAM

ANCHOR = datetime(2026, 1, 15, 9, 30, tzinfo=UTC)
NOW = datetime(2026, 3, 20, tzinfo=UTC)


def _sub(plan_id: str, **kw):  # type: ignore[no-untyped-def]
    return Subscription("acme", plan_id, ANCHOR, **kw)


def _service(*subs: Subscription) -> EntitlementService:
    return EntitlementService(HYPOTHETICAL_PLANS, SubscriptionRegistry(subs), InMemoryUsageLedger(), lambda: NOW)


def test_starter_and_team_monthly_and_annual_prices() -> None:
    assert compute_invoice_preview(STARTER, _sub("starter"), None).amount == Decimal("299.00")
    assert compute_invoice_preview(TEAM, _sub("team"), None).amount == Decimal("499.00")
    annual = compute_invoice_preview(STARTER, _sub("starter", interval=BillingInterval.ANNUAL), None)
    assert annual.amount == Decimal("2870.40")  # 12 x 299 less 20%
    assert annual.interval is BillingInterval.ANNUAL and "annual billing discount: -20%" in annual.basis
    team = compute_invoice_preview(TEAM, _sub("team", interval=BillingInterval.ANNUAL), None)
    assert team.amount == Decimal("4790.40")


def test_negotiated_early_access_discount_applies_on_top() -> None:
    early = compute_invoice_preview(STARTER, _sub("starter", discount_percent=Decimal(50)), None)
    assert early.amount == Decimal("149.50") and "negotiated discount: -50%" in early.basis
    both = compute_invoice_preview(
        STARTER, _sub("starter", interval=BillingInterval.ANNUAL, discount_percent=Decimal(50)), None
    )
    assert both.amount == Decimal("1435.20")


def test_enterprise_is_priced_per_asset_by_volume_tier() -> None:
    sub = _sub("enterprise")
    cases = {
        1: "30.00",
        400: "12000.00",
        500: "15000.00",
        501: "12525.00",
        1500: "37500.00",
        1501: "30020.00",
        2000: "40000.00",
    }
    for assets, expected in cases.items():
        preview = compute_invoice_preview(ENTERPRISE, sub, assets)
        assert preview.amount == Decimal(expected), assets
        assert preview.interval is BillingInterval.ANNUAL
    discounted = compute_invoice_preview(ENTERPRISE, _sub("enterprise", discount_percent=Decimal(10)), 400)
    assert discounted.amount == Decimal("10800.00")


def test_unmeasured_assets_make_a_per_asset_price_unknown_not_zero() -> None:
    preview = compute_invoice_preview(ENTERPRISE, _sub("enterprise"), None)
    assert preview.amount is None and "not measured" in preview.basis[0]


async def test_asset_count_is_unknown_until_bound_and_capped_by_the_plan() -> None:
    svc = _service(_sub("starter"), Subscription("big", "enterprise", ANCHOR))
    assert await svc.assets_monitored("acme") is None and await svc.check_assets("acme") is None
    usage = (await svc.summary("acme"))["usage"]
    assert usage["assets_monitored"] == {"used": None, "limit": 50, "remaining": None}  # type: ignore[index]
    counts = {"acme": 50, "big": 100_000}

    async def counter(org: str) -> int:
        return counts[org]

    svc.bind_asset_counter(counter)
    at_cap = await svc.check_assets("acme")
    assert at_cap is not None and at_cap.allowed
    counts["acme"] = 51
    over = await svc.check_assets("acme")
    assert over is not None and not over.allowed and over.reason is DecisionReason.QUOTA_EXCEEDED
    unlimited = await svc.check_assets("big")
    assert unlimited is not None and unlimited.allowed
    assert (await svc.summary("big"))["invoice_preview"]["amount"] == "2000000.00"  # type: ignore[index]


def test_feature_gating_follows_the_hypothetical_plans() -> None:
    svc = _service(_sub("starter"), Subscription("t", "team", ANCHOR))
    assert not svc.feature_enabled("acme", "choke_points")
    assert svc.feature_enabled("t", "choke_points")
    assert not svc.feature_enabled("t", "compliance_report")  # platform-level report, not a tenant feature


def test_hypothetical_plans_are_clearly_marked_and_not_the_default() -> None:
    assert all("hypothetical" in p.name.lower() for p in HYPOTHETICAL_PLANS)
    assert all(p.plan_id != "development" for p in HYPOTHETICAL_PLANS)


def test_plan_and_tier_validation() -> None:
    one = AssetPriceTier(None, Decimal(1))
    with pytest.raises(ValueError, match="either monthly or per asset"):
        Plan("p", "x", {}, monthly_price=Decimal(1), asset_price_tiers=(one,))
    with pytest.raises(ValueError, match="last asset tier"):
        Plan("p", "x", {}, asset_price_tiers=(one, AssetPriceTier(None, Decimal(2))))
    with pytest.raises(ValueError, match="strictly increasing"):
        Plan("p", "x", {}, asset_price_tiers=(AssetPriceTier(10, Decimal(1)), AssetPriceTier(10, Decimal(1)), one))
    with pytest.raises(ValueError, match="between 0 and 100"):
        Plan("p", "x", {}, annual_discount_percent=Decimal(101))
    with pytest.raises(ValueError, match="per-asset"):  # would load but be silently ignored by pricing
        Plan("p", "x", {}, asset_price_tiers=(one,), annual_discount_percent=Decimal(10))
    with pytest.raises(ValueError, match="between 0 and 100"):
        Subscription("o", "p", ANCHOR, discount_percent=Decimal(-1))
