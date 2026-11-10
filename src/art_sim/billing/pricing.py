"""Non-binding invoice preview from a plan, a subscription and (for per-asset plans) a measured asset count.

Prices come only from the operator's plan. When an input needed for the amount is missing (no
price configured, or assets not measured) the amount is ``None`` (unknown), never zero.
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

from art_sim.billing.models import BillingInterval, InvoicePreview, Plan, Subscription

_CENT = Decimal("0.01")
_HUNDRED = Decimal(100)


def _money(value: Decimal) -> Decimal:
    return value.quantize(_CENT, rounding=ROUND_HALF_UP)


def _discounted(amount: Decimal, percent: Decimal, label: str, basis: list[str]) -> Decimal:
    if percent == 0:
        return amount
    basis.append(f"{label}: -{percent}%")
    return amount * (_HUNDRED - percent) / _HUNDRED


def asset_unit_price(plan: Plan, assets: int) -> Decimal:
    """Volume pricing: the tier containing ``assets`` prices every asset."""
    for tier in plan.asset_price_tiers:
        if tier.up_to is None or assets <= tier.up_to:
            return tier.unit_price
    raise ValueError("plan has no asset price tiers")  # pragma: no cover - guarded by caller


def compute_invoice_preview(plan: Plan, subscription: Subscription, assets_monitored: int | None) -> InvoicePreview:
    """Estimate one billing-interval charge. Nothing is billed or sent anywhere."""
    basis: list[str] = []
    if plan.asset_price_tiers:
        # Per-asset plans are annual by construction.
        if assets_monitored is None:
            return InvoicePreview(
                None, plan.currency, BillingInterval.ANNUAL,
                ("per-asset plan: the number of monitored assets is not measured, so the amount is unknown",),
            )
        unit = asset_unit_price(plan, assets_monitored)
        basis.append(f"{assets_monitored} assets x {unit} {plan.currency} per asset per year (volume tier)")
        amount = _discounted(unit * assets_monitored, subscription.discount_percent, "negotiated discount", basis)
        return InvoicePreview(_money(amount), plan.currency, BillingInterval.ANNUAL, tuple(basis))
    if plan.monthly_price is None:
        return InvoicePreview(
            None, plan.currency, subscription.interval, ("no price configured for this plan: amount is unknown, not zero",)
        )
    if subscription.interval is BillingInterval.ANNUAL:
        basis.append(f"12 x {plan.monthly_price} {plan.currency} per month")
        amount = _discounted(plan.monthly_price * 12, plan.annual_discount_percent, "annual billing discount", basis)
    else:
        basis.append(f"{plan.monthly_price} {plan.currency} per month")
        amount = plan.monthly_price
    amount = _discounted(amount, subscription.discount_percent, "negotiated discount", basis)
    return InvoicePreview(_money(amount), plan.currency, subscription.interval, tuple(basis))
