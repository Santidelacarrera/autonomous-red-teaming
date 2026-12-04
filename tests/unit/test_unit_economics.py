"""Commercial arithmetic must be reproducible and must not invent missing inputs."""

from decimal import Decimal

import pytest
from pydantic import ValidationError

from art_sim.billing.economics import UnitEconomicsScenario, unit_economics


def scenario(**overrides: object) -> UnitEconomicsScenario:
    return UnitEconomicsScenario.model_validate({
        "monthly_price": "500", "discount_percent": "20", "infrastructure_per_customer": "30",
        "runs_per_customer": 100, "cost_per_run": "0.2", "support_hours_per_customer": "1",
        "support_hourly_cost": "40", "payment_fee_percent": "2.5", "payment_fee_per_customer": "0",
        "fixed_monthly_cost": "3000", "paying_customers": 12,
        "acquisition_cost_per_customer": "600", "monthly_churn_percent": "2",
        **overrides,
    })


def test_discount_fees_support_and_fixed_cost_are_all_included() -> None:
    result = unit_economics(scenario())
    assert result["effective_monthly_price"] == "400.00"
    assert result["variable_cost_per_customer"] == "100.00"  # 30 infra + 20 runs + 40 support + 10 fees
    assert result["contribution_per_customer"] == "300.00"
    assert result["contribution_margin_percent"] == "75.00"
    assert result["break_even_customers"] == 10
    assert result["monthly_revenue"] == "4800.00"
    assert result["monthly_operating_profit"] == "600.00"
    assert result["cac_payback_months"] == "2.00"
    assert result["simplified_contribution_ltv"] == "15000.00"
    assert result["ltv_to_cac"] == "25.00"
    assert result["minimum_list_price_for_target_margin"] == "409.10"  # ceil to a cent
    assert "not measured" in str(result["warnings"])


def test_break_even_rounds_up_and_stress_cases_recompute_usage_cost() -> None:
    result = unit_economics(scenario(fixed_monthly_cost="3000.01"))
    assert result["break_even_customers"] == 11
    rows = result["usage_sensitivity"]
    assert isinstance(rows, list)
    assert [row["monthly_operating_profit"] for row in rows] == ["719.99", "599.99", "359.99"]


@pytest.mark.parametrize("churn", [None, "0"])
def test_zero_or_unknown_churn_is_not_infinite_ltv(churn: str | None) -> None:
    result = unit_economics(scenario(monthly_churn_percent=churn, acquisition_cost_per_customer=None))
    assert result["simplified_contribution_ltv"] is None
    assert result["ltv_to_cac"] is None
    assert result["cac_payback_months"] is None


def test_negative_contribution_cannot_be_fixed_by_growing_customers() -> None:
    result = unit_economics(scenario(cost_per_run="10"))
    assert Decimal(str(result["contribution_per_customer"])) < 0
    assert result["break_even_customers"] is None
    assert result["cac_payback_months"] is None
    assert "growth does not cover" in str(result["warnings"])


def test_complete_discount_and_impossible_margin_are_explicit() -> None:
    result = unit_economics(scenario(discount_percent="100"))
    assert result["monthly_revenue"] == "0.00"
    assert result["contribution_margin_percent"] is None
    assert result["minimum_list_price_for_target_margin"] is None
    assert unit_economics(scenario(payment_fee_percent="30"))["minimum_list_price_for_target_margin"] is None


@pytest.mark.parametrize("field,value", [
    ("monthly_price", 500), ("monthly_price", True), ("monthly_price", "NaN"),
    ("cost_per_run", "Infinity"), ("fixed_monthly_cost", "-1"),
    ("paying_customers", True), ("runs_per_customer", "100"),
    ("monthly_churn_percent", "100.01"), ("monthly_price", "0.0000001"),
])
def test_ambiguous_or_unbounded_financial_inputs_are_rejected(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        scenario(**{field: value})


def test_accepted_extreme_inputs_do_not_overflow_decimal_rounding() -> None:
    result = unit_economics(scenario(
        monthly_price="1000000000", runs_per_customer=1_000_000, cost_per_run="1000000000",
        discount_percent="99.999999", payment_fee_percent="29.999999", target_margin_percent="70",
    ))
    assert result["minimum_list_price_for_target_margin"] is not None


def test_zero_customers_does_not_invent_revenue() -> None:
    result = unit_economics(scenario(paying_customers=0))
    assert result["monthly_operating_profit"] == "-3000.00"
    assert result["monthly_revenue"] == "0.00"
