"""OTP interoperability, production configuration and safe journey transport boundaries."""
from __future__ import annotations

import base64
import json
import os
import ssl
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
import yaml  # type: ignore[import-untyped,unused-ignore]

from art_sim.collector.client import CollectorError
from art_sim.pilot.fixtures import PilotCredentials, inventory_fixture, pilot_realm, totp
from art_sim.pilot.journey import PilotCheckError, PilotJourney
from art_sim.platform.config import RuntimeEnvironment
from art_sim.security.config import SecuritySettings

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(("at", "expected"), [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130")])
def test_totp_matches_rfc6238_sha1_vectors_truncated_to_six_digits(at: int, expected: str) -> None:
    seed = base64.b32encode(b"12345678901234567890").decode()
    assert totp(seed, at) == expected


def test_generated_credentials_are_distinct_and_not_in_repr() -> None:
    first, second = PilotCredentials.fresh(), PilotCredentials.fresh()
    assert first != second
    values = [getattr(first, key) for key in first.__dataclass_fields__]
    assert len(set(values)) == len(values) and all(value not in repr(first) for value in values)


def test_pilot_inventory_is_schema_valid_fictional_and_has_bound_finding_ids() -> None:
    asset, finding = uuid4(), uuid4()
    bundle = inventory_fixture(asset, finding)
    assert bundle.assets[0].asset_id == asset and bundle.assets[0].environment.value == "shadow"
    assert bundle.assets[0].provider == "synthetic"
    assert bundle.findings[0].finding_id == finding and bundle.findings[0].vulnerability.affected_asset_id == asset
    assert bundle.findings[0].status.value == "detected"


def test_realm_mfa_uses_completed_otp_authenticator_not_a_hardcoded_claim() -> None:
    base = json.loads((ROOT / "deploy/dev-idp/realm-art.json").read_text(encoding="utf-8"))
    before = json.dumps(base, sort_keys=True)
    credentials = PilotCredentials.fresh()
    generated = pilot_realm(base, credentials)
    assert json.dumps(base, sort_keys=True) == before
    reviewers = [user for user in generated["users"] if user["username"] == "reviewer"]
    otp = next(item for item in reviewers[0]["credentials"] if item["type"] == "otp")
    assert json.loads(otp["secretData"])["value"] == credentials.otp_seed
    assert json.loads(otp["credentialData"])["secretEncoding"] == "BASE32"
    assert generated["directGrantFlow"] == "pilot-direct-grant"
    for client in generated["clients"]:
        mappers = client["protocolMappers"]
        assert any(item["protocolMapper"] == "oidc-amr-mapper" for item in mappers)
        assert not any(item["protocolMapper"] == "oidc-hardcoded-claim-mapper" and item.get("config", {}).get("claim.name") == "amr" for item in mappers)
    otp_flow = next(flow for flow in generated["authenticationFlows"] if flow["alias"] == "pilot-conditional-otp")
    assert [item["requirement"] for item in otp_flow["authenticationExecutions"]] == ["REQUIRED", "REQUIRED"]


def test_production_compose_constructs_actual_mfa_security_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    # A manifest can contain every unconditional required name while still omitting
    # the conditional MFA claim contract, which previously prevented real startup.
    for name in os.environ:
        if name.startswith("ART_"):
            monkeypatch.delenv(name, raising=False)
    compose = yaml.safe_load((ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8"))
    for key, value in compose["services"]["api"]["environment"].items():
        monkeypatch.setenv(key, value)
    settings = SecuritySettings.from_environment(RuntimeEnvironment.PRODUCTION)
    assert settings.mfa_required_for_sensitive_actions
    assert settings.oidc is not None and settings.oidc.mfa_claim == "amr" and settings.oidc.mfa_values == {"mfa"}


@pytest.fixture
def journey(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> PilotJourney:
    monkeypatch.setattr("art_sim.pilot.journey.ssl.create_default_context", lambda **kwargs: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    return PilotJourney("http://127.0.0.1:10001", "http://127.0.0.1:10002", "https://localhost:10003", tmp_path / "ca.pem", PilotCredentials.fresh(), tmp_path)


@pytest.mark.parametrize("origin", ["http://192.0.2.1", "https://customer.example", "http://localhost:8080/path", "http://user:credential@localhost:8080"])
def test_journey_refuses_remote_or_credentialed_origins(tmp_path: Path, origin: str) -> None:
    with pytest.raises((PilotCheckError, CollectorError)):
        PilotJourney(origin, "http://127.0.0.1:10002", "https://localhost:10003", tmp_path / "missing", PilotCredentials.fresh(), tmp_path)


@pytest.mark.parametrize("response", [httpx.Response(302, headers={"Location": "https://outside.invalid"}), httpx.Response(500, text="PRIVATE-RESPONSE-CREDENTIAL")])
async def test_failed_response_does_not_publish_body_or_redirect(journey: PilotJourney, response: httpx.Response) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return response

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        with pytest.raises(PilotCheckError, match="evidence-export") as caught:
            await journey._request(client, "GET", "/api/v1/incidents/example/export", 200, "evidence-export", token="PRIVATE-BEARER")
    assert len(seen) == 1 and "PRIVATE" not in str(caught.value)
    assert not journey.checks


@pytest.mark.parametrize("payload", [b"not JSON PRIVATE-CREDENTIAL", b"x" * (2 * 1024 * 1024 + 1)], ids=["malformed-json", "oversized"])
async def test_invalid_or_oversized_success_is_not_accepted(journey: PilotJourney, payload: bytes) -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, content=payload))) as client:
        with pytest.raises(PilotCheckError) as caught:
            await journey._request(client, "GET", "/readiness", 200, "api-readiness")
    assert "PRIVATE" not in str(caught.value)
    assert journey.checks == []


def test_unknown_failure_identifiers_are_redacted() -> None:
    error = PilotCheckError("accidentally supplied PRIVATE-CREDENTIAL")
    assert error.check_id == str(error) == "pilot-contract"


async def test_status_and_bounded_json_are_recorded_without_credentials(journey: PilotJourney) -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"ok": True}))) as client:
        result: dict[str, Any] = await journey._request(client, "GET", "/health", 200, "api-readiness", token="PRIVATE-BEARER")
    assert result == {"ok": True}
    assert journey.checks[0]["status"] == "passed"
    assert "PRIVATE" not in json.dumps(journey.checks)
