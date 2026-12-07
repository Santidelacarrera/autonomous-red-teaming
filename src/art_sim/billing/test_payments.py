"""Opt-in Stripe test Checkout and offline snapshot-event verification.

No live keys, HTTP routes, payment reconciliation or entitlement writes exist here.
The raw webhook signature proves authenticity, not that an invoice was paid.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Never
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from art_sim.security.identity import ORGANIZATION_ID_PATTERN

MAX_BYTES = 262_144
STRIPE_API = "https://api.stripe.com/v1/checkout/sessions"
STRIPE_VERSION = "2026-11-18.endive"


class TestPaymentError(Exception):
    """Fixed public diagnostic; never includes operator input or provider response."""


def _fail() -> Never:
    raise TestPaymentError("Test payment operation failed; no entitlement was changed")


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail()
        result[key] = value
    return result


def _constant(_: str) -> Never:
    _fail()


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        _fail()
    return result


def _json(raw: bytes) -> dict[str, object]:
    if not raw or len(raw) > MAX_BYTES:
        _fail()
    try:
        result: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                                    parse_constant=_constant, parse_float=_finite_float)
    except (ValueError, UnicodeError, RecursionError):
        _fail()
    if not isinstance(result, dict):
        _fail()
    return result


def _https_url(value: str) -> str:
    if not value or len(value) > 2048 or "\\" in value or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("HTTPS URL required")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
        or parsed.password is not None or parsed.port not in (None, 443) or parsed.fragment):
        raise ValueError("HTTPS URL required")
    return value


class CheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    organization: str = Field(pattern=ORGANIZATION_ID_PATTERN)
    price_id: str = Field(pattern=r"^price_[A-Za-z0-9]{1,128}$")
    intent_id: str = Field(pattern=r"^[A-Za-z0-9_-]{16,128}$")
    success_url: str
    cancel_url: str

    @field_validator("success_url", "cancel_url")
    @classmethod
    def valid_url(cls, value: str) -> str:
        return _https_url(value)


def payment_plan() -> dict[str, object]:
    """No files, environment, credentials or network are inspected."""
    return {"mode": "plan", "network_checked": False, "live_payments_supported": False,
            "entitlements_changed": False, "provider": "stripe-test",
            "required": ["existing test recurring price", "organization", "stable intent ID",
                         "HTTPS return URLs", "ART_STRIPE_TEST_SECRET_KEY", "new private receipt path"],
            "pending": ["test account transaction", "durable webhook reconciliation", "refund/cancellation policy", "tax configuration", "production acceptance"]}


async def create_test_checkout(
    request: CheckoutRequest, key: str, *, transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, object]:
    """One bounded request; retry manually with the same intent after ambiguity.

    Stripe may prune idempotency records after 24 hours. Inspect the provider account
    before reusing an old intent; this function never automatically retries.
    """
    if re.fullmatch(r"(?:sk|rk)_test_[A-Za-z0-9]{8,256}", key) is None:
        _fail()
    intent = hashlib.sha256(("art-stripe-test:" + request.intent_id).encode()).hexdigest()
    data = {"mode": "subscription", "line_items[0][price]": request.price_id, "line_items[0][quantity]": "1",
            "client_reference_id": request.organization, "success_url": request.success_url,
            "cancel_url": request.cancel_url, "subscription_data[metadata][organization_id]": request.organization}
    try:
        async with asyncio.timeout(15), httpx.AsyncClient(
            trust_env=False, follow_redirects=False, transport=transport,
            timeout=httpx.Timeout(10, connect=5), limits=httpx.Limits(max_connections=1),
        ) as client, client.stream("POST", STRIPE_API, data=data, headers={
            "Authorization": "Bearer " + key, "Idempotency-Key": intent,
            "Stripe-Version": STRIPE_VERSION, "Accept-Encoding": "identity",
        }) as response:
            if response.status_code != 200 or response.headers.get("Content-Encoding", "identity").lower() != "identity":
                _fail()
            declared = response.headers.get("Content-Length")
            if declared is not None and (not declared.isascii() or not declared.isdecimal() or len(declared) > 9 or int(declared) > MAX_BYTES):
                _fail()
            if response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                _fail()
            body = bytearray()
            async for chunk in response.aiter_bytes():
                if len(body) + len(chunk) > MAX_BYTES:
                    _fail()
                body.extend(chunk)
            result = _json(bytes(body))
        session, url = result.get("id"), result.get("url")
        if (result.get("object") != "checkout.session" or result.get("livemode") is not False
            or result.get("mode") != "subscription" or result.get("client_reference_id") != request.organization
            or not isinstance(session, str) or re.fullmatch(r"cs_test_[A-Za-z0-9]{1,256}", session) is None
            or not isinstance(url, str) or len(url) > 8192 or "\\" in url
            or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
            _fail()
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.hostname != "checkout.stripe.com" or parsed.username is not None
            or parsed.password is not None or parsed.port not in (None, 443) or parsed.path != "/c/pay/" + session):
            _fail()
        return {"format": "art-stripe-test-checkout-v1", "mode": "test", "session_id": session,
                "checkout_url": url, "intent_sha256": intent, "network_checked": True,
                "entitlements_changed": False, "payment_proved": False}
    except Exception:  # noqa: BLE001 - provider errors can contain credentials and account details
        _fail()


def verify_test_webhook(raw: bytes, signature: str, secret: str, *, now: float | None = None) -> dict[str, object]:
    """Verify raw snapshot bytes and a five-minute signature window; no replay ledger.

    Multiple v1 signatures permit key rotation. Unknown header entries are ignored;
    debug metadata is never used for authentication. Future timestamps are bounded too.
    """
    if (not raw or len(raw) > MAX_BYTES or not isinstance(signature, str) or len(signature) > 8192
        or re.fullmatch(r"whsec_[A-Za-z0-9]{8,256}", secret) is None):
        _fail()
    stamps: list[str] = []
    signatures: list[str] = []
    for item in signature.split(","):
        name, separator, value = item.partition("=")
        if not separator:
            _fail()
        if name == "t":
            stamps.append(value)
        elif name == "v1":
            signatures.append(value)
    current = time.time() if now is None else now
    if (not math.isfinite(current) or len(stamps) != 1 or re.fullmatch(r"[0-9]{1,12}", stamps[0]) is None
        or abs(current - int(stamps[0])) > 300):
        _fail()
    expected = hmac.new(secret.encode(), stamps[0].encode() + b"." + raw, hashlib.sha256).hexdigest()
    if not any(re.fullmatch(r"[a-f0-9]{64}", value) and hmac.compare_digest(value, expected) for value in signatures):
        _fail()
    event = _json(raw)
    event_id, event_type = event.get("id"), event.get("type")
    if (event.get("object") != "event" or event.get("livemode") is not False
        or not isinstance(event_id, str) or re.fullmatch(r"evt_[A-Za-z0-9]{1,256}", event_id) is None
        or not isinstance(event_type, str) or re.fullmatch(r"[a-z0-9_.]{1,128}", event_type) is None
        or not isinstance(event.get("data"), dict)):
        _fail()
    return {"format": "art-stripe-test-signature-v1", "mode": "test", "signature_verified": True,
            "event_sha256": hashlib.sha256(event_id.encode()).hexdigest(), "payload_sha256": hashlib.sha256(raw).hexdigest(),
            "entitlements_changed": False, "payment_proved": False, "replay_prevented": False}


def _receipt_path(path: Path) -> None:
    if (path.exists() or path.is_symlink() or not path.parent.is_dir()
        or any(parent.is_symlink() for parent in (path.parent, *path.parent.parents))):
        _fail()


def publish_receipt(path: Path, receipt: dict[str, object]) -> None:
    """Private atomic publication; no replacement of operator-owned existing files."""
    _receipt_path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".stripe-test-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(receipt, stream, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
    finally:
        Path(temporary).unlink(missing_ok=True)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid test-payment arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--live-test", action="store_true", help="Create one TEST Checkout session; no live keys")
    actions.add_argument("--verify-webhook", type=Path, help="Verify a captured raw TEST snapshot event offline")
    parser.add_argument("--organization")
    parser.add_argument("--price-id")
    parser.add_argument("--intent-id")
    parser.add_argument("--success-url")
    parser.add_argument("--cancel-url")
    parser.add_argument("--receipt", type=Path, help="New private output; never overwrite an existing receipt")
    args = parser.parse_args(argv)
    if not args.live_test and args.verify_webhook is None:
        print(json.dumps(payment_plan()))
        return 0
    try:
        if args.receipt is None:
            _fail()
        _receipt_path(args.receipt)
        if args.live_test:
            request = CheckoutRequest(organization=args.organization, price_id=args.price_id, intent_id=args.intent_id,
                                      success_url=args.success_url, cancel_url=args.cancel_url)
            receipt = asyncio.run(create_test_checkout(request, os.getenv("ART_STRIPE_TEST_SECRET_KEY", "")))
        else:
            with args.verify_webhook.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            receipt = verify_test_webhook(raw, os.getenv("ART_STRIPE_TEST_SIGNATURE", ""),
                                          os.getenv("ART_STRIPE_TEST_WEBHOOK_SECRET", ""))
        publish_receipt(args.receipt, receipt)
    except Exception:  # noqa: BLE001 - CLI diagnostics never include provider/input values
        print(json.dumps({"status": "failed", "mode": "test", "reason": "test-payment-failed", "entitlements_changed": False}))
        return 2
    print(json.dumps({"status": "passed", "mode": "test", "entitlements_changed": False,
                      "payment_proved": False, "receipt_written": True}))
    return 0
