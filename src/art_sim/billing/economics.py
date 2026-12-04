"""Explicit unit-economics scenarios. No benchmark is substituted for an unknown cost."""

from __future__ import annotations

from decimal import ROUND_CEILING, Decimal, localcontext
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

HUNDRED = Decimal(100)
CENT = Decimal("0.01")


def _decimal(value: object) -> object:
    if not isinstance(value, (str, Decimal)):
        raise ValueError("monetary amounts and percentages must be decimal strings")  # noqa: TRY004 - Pydantic converts ValueError into a safe validation error
    return value


Amount = Annotated[
    Decimal, BeforeValidator(_decimal),
    Field(ge=0, le=1_000_000_000, max_digits=18, decimal_places=6, allow_inf_nan=False),
]
Percent = Annotated[Amount, Field(le=100)]


class UnitEconomicsScenario(BaseModel):
    """Monthly USD assumptions supplied by an operator; never observed accounting data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    monthly_price: Amount = Field(gt=0)
    discount_percent: Percent = Decimal(0)
    infrastructure_per_customer: Amount
    runs_per_customer: int = Field(strict=True, ge=0, le=1_000_000)
    cost_per_run: Amount
    support_hours_per_customer: Amount = Field(le=744)
    support_hourly_cost: Amount
    payment_fee_percent: Percent
    payment_fee_per_customer: Amount
    fixed_monthly_cost: Amount
    paying_customers: int = Field(strict=True, ge=0, le=1_000_000)
    target_margin_percent: Percent = Decimal(70)
    acquisition_cost_per_customer: Amount | None = None
    monthly_churn_percent: Percent | None = None


def _money(value: Decimal | None) -> str | None:
    return str(value.quantize(CENT)) if value is not None else None


def unit_economics(s: UnitEconomicsScenario) -> dict[str, object]:
    """Contribution covers fixed operating cost; break-even always rounds customers UP.

    Margin and CAC payback use contribution after infrastructure, runs, support and
    processing fees. LTV uses the simplified constant-churn approximation and is
    unknown at missing/zero churn. It is not a revenue forecast or valuation.
    """
    # Bounds allow products of large costs and very small remaining fee/discount
    # percentages. Keep cent rounding safe even at those accepted extremes.
    with localcontext() as context:
        context.prec = 64
        return _calculate(s)


def _calculate(s: UnitEconomicsScenario) -> dict[str, object]:
    price_factor = 1 - s.discount_percent / HUNDRED
    price = s.monthly_price * price_factor
    usage = s.runs_per_customer * s.cost_per_run
    support = s.support_hours_per_customer * s.support_hourly_cost
    fees = price * s.payment_fee_percent / HUNDRED + s.payment_fee_per_customer
    variable = s.infrastructure_per_customer + usage + support + fees
    contribution = price - variable
    revenue = s.paying_customers * price
    profit = s.paying_customers * contribution - s.fixed_monthly_cost
    margin = contribution / price * HUNDRED if price > 0 else None
    break_even = (
        int((s.fixed_monthly_cost / contribution).to_integral_value(rounding=ROUND_CEILING))
        if contribution > 0 else None
    )
    non_percentage_cost = variable - price * s.payment_fee_percent / HUNDRED
    denominator = 1 - (s.payment_fee_percent + s.target_margin_percent) / HUNDRED
    minimum_price = (
        (non_percentage_cost / denominator / price_factor).quantize(CENT, rounding=ROUND_CEILING)
        if denominator > 0 and price_factor > 0 else None
    )
    payback = (
        s.acquisition_cost_per_customer / contribution
        if s.acquisition_cost_per_customer is not None and contribution > 0 else None
    )
    ltv = (
        contribution / (s.monthly_churn_percent / HUNDRED)
        if s.monthly_churn_percent is not None and s.monthly_churn_percent > 0 and contribution > 0
        else None
    )
    ltv_cac = (
        ltv / s.acquisition_cost_per_customer
        if ltv is not None and s.acquisition_cost_per_customer is not None
        and s.acquisition_cost_per_customer > 0 else None
    )
    warnings = [
        "Scenario from operator-supplied assumptions, not measured profitability or a revenue forecast.",
        "Include fully loaded support, compute, storage, model calls and founder salaries in the cost inputs.",
        "Taxes, working capital, refunds and acquisition cash flow are excluded from monthly operating profit.",
    ]
    if contribution <= 0:
        warnings.append("Each additional customer has zero or negative contribution; growth does not cover fixed costs.")
    if price == 0:
        warnings.append("The discount removes all revenue; contribution margin is undefined.")
    if minimum_price is None:
        warnings.append("The target margin cannot be priced with these percentage fees and discount.")
    if ltv is None:
        warnings.append("Contribution LTV is unknown without positive churn and positive contribution.")
    if s.paying_customers == 0:
        warnings.append("No paying customers in this scenario; revenue is zero.")
    sensitivity = []
    for multiplier in (Decimal("0.5"), Decimal(1), Decimal(2)):
        stress_variable = variable + usage * (multiplier - 1)
        stress_contribution = price - stress_variable
        sensitivity.append({
            "run_volume_multiplier": str(multiplier),
            "variable_cost_per_customer": _money(stress_variable),
            "contribution_per_customer": _money(stress_contribution),
            "monthly_operating_profit": _money(s.paying_customers * stress_contribution - s.fixed_monthly_cost),
        })
    return {
        "currency": "USD", "basis": "operator-supplied-scenario", "assumptions": s.model_dump(mode="json"),
        "effective_monthly_price": _money(price),
        "cost_breakdown_per_customer": {
            "infrastructure": _money(s.infrastructure_per_customer), "runs": _money(usage),
            "support": _money(support), "payment_processing": _money(fees),
        },
        "variable_cost_per_customer": _money(variable),
        "contribution_per_customer": _money(contribution),
        "contribution_margin_percent": _money(margin),
        "monthly_revenue": _money(revenue),
        "monthly_operating_profit": _money(profit),
        "break_even_customers": break_even,
        "minimum_list_price_for_target_margin": _money(minimum_price),
        "cac_payback_months": _money(payback),
        "simplified_contribution_ltv": _money(ltv),
        "ltv_to_cac": _money(ltv_cac),
        "usage_sensitivity": sensitivity,
        "warnings": warnings,
    }
