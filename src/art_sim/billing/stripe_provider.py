"""Bounded read-only Stripe state lookup. No price creation, charge or refund operation."""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from art_sim.billing.reconciliation import (
    MAX_EVENT_BYTES,
    Assessment,
    BillingBinding,
    BillingUnavailable,
    strict_json,
)

STRIPE_VERSION = "2026-11-18.endive"


def _id(value: object, prefix: str) -> str:
    if not isinstance(value, str) or re.fullmatch(prefix + r"_[A-Za-z0-9]{1,128}", value) is None:
        raise BillingUnavailable("Invalid billing provider state")
    return value


def _amount(value: object) -> int:
    if type(value) is not int or value < 0 or value > 10**15:
        raise BillingUnavailable("Invalid billing provider state")
    return value


class StripeBillingProvider:
    def __init__(self, api_key: str, *, livemode: bool = False, transport: httpx.AsyncBaseTransport | None = None) -> None:
        expected = "live" if livemode else "test"
        if type(livemode) is not bool or re.fullmatch(rf"(?:sk|rk)_{expected}_[A-Za-z0-9]{{8,256}}", api_key) is None:
            raise BillingUnavailable("Billing key does not match configured mode")
        self._key, self._mode, self._transport = api_key, livemode, transport

    @staticmethod
    def _object(value: dict[str, Any], kind: str, object_id: str, customer: str, mode: bool) -> None:
        if (value.get("object") != kind or value.get("id") != object_id or value.get("customer") != customer
            or value.get("livemode") is not mode):
            raise BillingUnavailable("Billing provider state does not match its binding")

    async def validate_binding(self, organization: str, binding: BillingBinding, *, livemode: bool) -> None:
        if livemode is not self._mode:
            raise BillingUnavailable("Billing provider mode mismatch")
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, transport=self._transport,
            timeout=httpx.Timeout(8, connect=4), headers={"Authorization": "Bearer " + self._key,
            "Stripe-Version": STRIPE_VERSION, "Accept-Encoding": "identity"}) as client:
            sub = await self._read(client, "subscriptions/" + binding.subscription_id)
        self._object(sub, "subscription", binding.subscription_id, binding.customer_id, livemode)
        metadata = sub.get("metadata")
        if not isinstance(metadata, dict) or metadata.get("organization_id") != organization:
            raise BillingUnavailable("Billing provider tenant ownership is not verified")

    async def _read(self, client: httpx.AsyncClient, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        client.cookies.clear()
        async with client.stream("GET", "https://api.stripe.com/v1/" + path, params=params) as response:
            if response.status_code != 200 or response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise BillingUnavailable("Billing provider is temporarily unavailable")
            if response.headers.get("Content-Type", "").split(";", 1)[0].lower().strip() != "application/json":
                raise BillingUnavailable("Invalid billing provider response")
            length = response.headers.get("Content-Length")
            if length is not None and (not length.isascii() or not length.isdecimal() or len(length) > 9 or int(length) > MAX_EVENT_BYTES):
                raise BillingUnavailable("Billing provider response exceeded its budget")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                if len(body) + len(chunk) > MAX_EVENT_BYTES:
                    raise BillingUnavailable("Billing provider response exceeded its budget")
                body.extend(chunk)
        return strict_json(bytes(body))

    async def assess(self, binding: BillingBinding, *, livemode: bool, now: datetime) -> Assessment:
        if livemode is not self._mode:
            raise BillingUnavailable("Billing provider mode mismatch")
        async with httpx.AsyncClient(
            transport=self._transport, trust_env=False, follow_redirects=False,
            timeout=httpx.Timeout(4, connect=3), limits=httpx.Limits(max_connections=1),
            headers={"Authorization": "Bearer " + self._key, "Stripe-Version": STRIPE_VERSION, "Accept-Encoding": "identity"},
        ) as client:
            sub = await self._read(client, "subscriptions/" + binding.subscription_id)
            self._object(sub, "subscription", binding.subscription_id, binding.customer_id, livemode)
            if sub.get("status") == "canceled":
                return Assessment(status="cancelled", reason="provider-cancelled")
            if sub.get("status") != "active" or sub.get("pause_collection") is not None:
                return Assessment(status="suspended", reason="provider-not-active")
            items = sub.get("items")
            rows = items.get("data") if isinstance(items, dict) else None
            if not isinstance(items, dict) or not isinstance(rows, list) or len(rows) != 1 or items.get("has_more") is not False or not isinstance(rows[0], dict):
                return Assessment(status="suspended", reason="unsupported-items")
            item = rows[0]
            price = item.get("price")
            if not isinstance(price, dict) or price.get("id") != binding.price_id or item.get("quantity") != 1 or type(item.get("quantity")) is not int:
                return Assessment(status="suspended", reason="unsupported-price")
            recurring = price.get("recurring")
            expected_interval = "year" if binding.interval.value == "annual" else "month"
            if not isinstance(recurring, dict) or recurring.get("interval") != expected_interval or recurring.get("interval_count") != 1:
                return Assessment(status="suspended", reason="unsupported-interval")
            start, end = _amount(item.get("current_period_start")), _amount(item.get("current_period_end"))
            try:
                paid_until = datetime.fromtimestamp(end, UTC)
                period_start = datetime.fromtimestamp(start, UTC)
            except (OverflowError, OSError, ValueError) as error:
                raise BillingUnavailable("Invalid provider period") from error
            if not period_start <= now < paid_until or paid_until - period_start > timedelta(days=400):
                return Assessment(status="suspended", reason="provider-period-expired")
            invoice_id = _id(sub.get("latest_invoice"), "in")
            invoice = await self._read(client, "invoices/" + invoice_id)
            self._object(invoice, "invoice", invoice_id, binding.customer_id, livemode)
            parent = invoice.get("parent")
            details = parent.get("subscription_details") if isinstance(parent, dict) else None
            if not isinstance(details, dict) or details.get("subscription") != binding.subscription_id:
                raise BillingUnavailable("Invoice does not match its subscription")
            due, paid = _amount(invoice.get("amount_due")), _amount(invoice.get("amount_paid"))
            if (invoice.get("status") != "paid" or due <= 0 or paid < due or _amount(invoice.get("amount_remaining")) != 0
                or _amount(invoice.get("post_payment_credit_notes_amount")) != 0):
                return Assessment(status="suspended", reason="invoice-not-paid")
            payments = await self._read(client, "invoice_payments", {"invoice": invoice_id, "limit": "2"})
            rows = payments.get("data")
            if (payments.get("object") != "list" or payments.get("has_more") is not False
                or not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)):
                return Assessment(status="suspended", reason="unsupported-payments")
            payment = rows[0]
            detail = payment.get("payment")
            if (payment.get("object") != "invoice_payment" or payment.get("invoice") != invoice_id
                or payment.get("status") != "paid" or payment.get("livemode") is not livemode
                or _amount(payment.get("amount_paid")) < due or not isinstance(detail, dict) or detail.get("type") != "payment_intent"):
                return Assessment(status="suspended", reason="payment-not-settled")
            intent_id = _id(detail.get("payment_intent"), "pi")
            intent = await self._read(client, "payment_intents/" + intent_id)
            self._object(intent, "payment_intent", intent_id, binding.customer_id, livemode)
            if intent.get("status") != "succeeded" or _amount(intent.get("amount_received")) < due:
                return Assessment(status="suspended", reason="payment-not-settled")
            charge_id = _id(intent.get("latest_charge"), "ch")
            charge = await self._read(client, "charges/" + charge_id)
            self._object(charge, "charge", charge_id, binding.customer_id, livemode)
            if charge.get("payment_intent") != intent_id:
                raise BillingUnavailable("Charge does not match its payment")
            if (_amount(charge.get("amount_refunded")) > 0 or charge.get("refunded") is not False
                or charge.get("disputed") is not False):
                return Assessment(status="suspended", reason="refund-or-dispute", hold=True, charge_id=charge_id)
            if (charge.get("paid") is not True or charge.get("captured") is not True or charge.get("status") != "succeeded"
                or _amount(charge.get("amount_captured")) < due):
                return Assessment(status="suspended", reason="payment-not-captured")
            currencies = [invoice.get("currency"), payment.get("currency"), intent.get("currency"), charge.get("currency")]
            if not isinstance(currencies[0], str) or re.fullmatch(r"[a-z]{3}", currencies[0]) is None or len(set(currencies)) != 1:
                raise BillingUnavailable("Provider currency mismatch")
            return Assessment(status="active", reason="paid-and-verified", paid_until=paid_until, charge_id=charge_id, currency=currencies[0].upper())
