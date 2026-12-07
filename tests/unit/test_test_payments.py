"""Test-only checkout never leaks keys or grants access; raw event verification is bounded."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from art_sim.billing.test_payments import (
    MAX_BYTES,
    STRIPE_API,
    CheckoutRequest,
    create_test_checkout,
    main,
    publish_receipt,
    verify_test_webhook,
)
from art_sim.billing.test_payments import (
    TestPaymentError as PaymentError,
)

KEY = "sk_test_PRIVATEFIXTURE123"
SECRET = "whsec_fixtureEndpointSecret123"
NOW = 1_800_000_000
REQUEST = CheckoutRequest(organization="acme", price_id="price_fixture123", intent_id="stable_intent_12345",
                          success_url="https://console.example/success", cancel_url="https://console.example/cancel")
SESSION = {"id": "cs_test_fixture123", "object": "checkout.session", "livemode": False, "mode": "subscription",
           "client_reference_id": "acme", "url": "https://checkout.stripe.com/c/pay/cs_test_fixture123#fixture"}
EVENT = {"id": "evt_fixture123", "object": "event", "livemode": False, "type": "invoice.paid", "data": {"object": {}}}


def signed(raw: bytes, timestamp: int = NOW) -> str:
    # Stripe's published snapshot algorithm: HMAC-SHA256(secret, timestamp + '.' + raw body).
    digest = hmac.new(SECRET.encode(), str(timestamp).encode() + b"." + raw, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def test_offline_default_never_reads_secrets_files_or_opens_client(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("offline plan inspected external state")
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(httpx, "AsyncClient", forbidden)
    assert main([]) == 0
    report = json.loads(capsys.readouterr().out)
    assert not report["network_checked"] and not report["live_payments_supported"] and not report["entitlements_changed"]


async def test_test_checkout_uses_fixed_host_bound_inputs_and_same_intent_without_retry() -> None:
    requests: list[httpx.Request] = []
    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert str(request.url) == STRIPE_API and request.method == "POST"
        assert request.headers["Authorization"] == "Bearer " + KEY
        assert "cookie" not in request.headers
        form = parse_qs(request.content.decode())
        assert form["mode"] == ["subscription"] and form["client_reference_id"] == ["acme"]
        assert form["line_items[0][price]"] == ["price_fixture123"]
        assert form["subscription_data[metadata][organization_id]"] == ["acme"]
        return httpx.Response(200, json=SESSION)
    for _ in range(2):
        receipt = await create_test_checkout(REQUEST, KEY, transport=httpx.MockTransport(handle))
        assert receipt["checkout_url"] == SESSION["url"] and not receipt["payment_proved"]
    assert len(requests) == 2
    assert requests[0].headers["Idempotency-Key"] == requests[1].headers["Idempotency-Key"]
    assert "acme" not in requests[0].headers["Idempotency-Key"]


@pytest.mark.parametrize("key", ["sk_live_PRIVATE123", "rk_live_PRIVATE123", "", "sk_test_SHORT", KEY + "\n"])
async def test_invalid_or_live_keys_never_open_network(key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("invalid key opened a client")
    monkeypatch.setattr(httpx, "AsyncClient", forbidden)
    with pytest.raises(PaymentError):
        await create_test_checkout(REQUEST, key)


@pytest.mark.parametrize("override", [
    {"livemode": True}, {"livemode": 0}, {"mode": "payment"}, {"client_reference_id": "foreign"},
    {"id": "cs_live_private"}, {"url": "https://foreign.invalid/c/pay/cs_test_fixture123"},
    {"url": "https://checkout.stripe.com@foreign.invalid/c/pay/cs_test_fixture123"},
    {"url": "http://checkout.stripe.com/c/pay/cs_test_fixture123"},
    {"url": "https://checkout.stripe.com/c/pay/cs_test_fixture123DIFFERENT"},
])
async def test_unbound_or_foreign_checkout_responses_fail(override: dict[str, object]) -> None:
    with pytest.raises(PaymentError):
        await create_test_checkout(REQUEST, KEY, transport=httpx.MockTransport(lambda _: httpx.Response(200, json=SESSION | override)))


@pytest.mark.parametrize("status,body,headers", [
    (302, b"PRIVATE", {"Location": "https://foreign.invalid"}),
    (500, b"PRIVATE", {}), (200, b"x" * (MAX_BYTES + 1), {}),
    (200, b'{"livemode":true,"livemode":false}', {}),
    (200, b'{}', {"Content-Encoding": "gzip"}),
], ids=["redirect", "server-error", "oversize", "duplicate-fields", "compression"])
async def test_bad_provider_responses_are_not_followed_retried_or_reflected(status: int, body: bytes, headers: dict[str, str]) -> None:
    seen: list[httpx.Request] = []
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, content=body, headers={"Content-Type": "application/json", **headers})
    with pytest.raises(PaymentError) as error:
        await create_test_checkout(REQUEST, KEY, transport=httpx.MockTransport(handle))
    assert len(seen) == 1 and "PRIVATE" not in str(error.value)


@pytest.mark.parametrize("url", ["http://console.example", "https://user:PRIVATE@console.example", "https://console.example/#private",
                                  "https://console.example:99999", "https://console.example\\evil", "https://console.example\n"])
def test_unsafe_return_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValueError):
        CheckoutRequest(**(REQUEST.model_dump() | {"success_url": url}))


def test_exact_raw_body_and_rotation_signatures_verify_but_never_prove_payment_or_replay_protection() -> None:
    raw = json.dumps(EVENT).encode()
    receipt = verify_test_webhook(raw, "v0=ignored,secret=ignored," + signed(raw) + ",v1=" + "0" * 64, SECRET, now=NOW)
    assert receipt["signature_verified"] and not receipt["payment_proved"]
    assert not receipt["replay_prevented"] and not receipt["entitlements_changed"]
    assert receipt == verify_test_webhook(raw, signed(raw), SECRET, now=NOW)
    with pytest.raises(PaymentError):
        verify_test_webhook(raw + b" ", signed(raw), SECRET, now=NOW)


@pytest.mark.parametrize("timestamp", [NOW - 301, NOW + 301])
def test_replayed_old_or_future_timestamp_is_rejected(timestamp: int) -> None:
    raw = json.dumps(EVENT).encode()
    with pytest.raises(PaymentError):
        verify_test_webhook(raw, signed(raw, timestamp), SECRET, now=NOW)


@pytest.mark.parametrize("signature", ["", "v1=" + "0" * 64, f"t={NOW},v0=" + "0" * 64,
                                       f"t={NOW},t={NOW},v1=" + "0" * 64, f"t={NOW},v1=PRIVATE"])
def test_missing_ambiguous_or_invalid_v1_signature_is_rejected(signature: str) -> None:
    with pytest.raises(PaymentError):
        verify_test_webhook(json.dumps(EVENT).encode(), signature, SECRET, now=NOW)


@pytest.mark.parametrize("raw", [
    b'{"object":"event","id":"evt_1","type":"invoice.paid","data":{},"livemode":true,"livemode":false}',
    json.dumps(EVENT | {"livemode": True}).encode(), json.dumps(EVENT | {"livemode": 0}).encode(),
    b'{"object":"event","id":"evt_1","type":"invoice.paid","data":{},"livemode":NaN}',
    b'{"object":"event","id":"evt_1","type":"invoice.paid","data":{"overflow":1e999},"livemode":false}',
    b'[' * 1200 + b'0' + b']' * 1200, b'x' * (MAX_BYTES + 1),
], ids=["duplicate-livemode", "live-event", "coerced-livemode", "nan", "overflow", "deep", "oversize"])
def test_authenticated_but_unsafe_event_payloads_cannot_pass(raw: bytes) -> None:
    with pytest.raises(PaymentError):
        verify_test_webhook(raw, signed(raw), SECRET, now=NOW)


def test_receipt_is_private_new_and_not_overwritten(tmp_path: Path) -> None:
    target = tmp_path / "receipt.json"
    publish_receipt(target, {"payment_proved": False})
    original = target.read_bytes()
    if os.name == "posix":
        assert target.stat().st_mode & 0o077 == 0
    with pytest.raises(PaymentError):
        publish_receipt(target, {"replace": True})
    assert target.read_bytes() == original and len(list(tmp_path.iterdir())) == 1


def test_cli_existing_receipt_stops_before_reading_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "receipt.json"
    target.write_text("preserve")
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("receipt collision read credentials")
    monkeypatch.setattr(os, "getenv", forbidden)
    assert main(["--live-test", "--receipt", str(target)]) == 2
    assert target.read_text() == "preserve" and json.loads(capsys.readouterr().out)["reason"] == "test-payment-failed"


def test_cli_signature_check_publishes_only_hashes_without_touching_billing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    raw = json.dumps(EVENT | {"data": {"object": {"customer": "PRIVATE-CUSTOMER"}}}).encode()
    source, target = tmp_path / "raw.json", tmp_path / "verified.json"
    source.write_bytes(raw)
    monkeypatch.setenv("ART_STRIPE_TEST_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("ART_STRIPE_TEST_SIGNATURE", signed(raw))
    monkeypatch.setattr(time, "time", lambda: float(NOW))
    assert main(["--verify-webhook", str(source), "--receipt", str(target)]) == 0
    receipt = json.loads(target.read_text())
    assert receipt["signature_verified"] and not receipt["entitlements_changed"]
    public = capsys.readouterr().out + target.read_text()
    assert "PRIVATE-CUSTOMER" not in public and SECRET not in public and "evt_fixture123" not in public
    assert source.read_bytes() == raw
