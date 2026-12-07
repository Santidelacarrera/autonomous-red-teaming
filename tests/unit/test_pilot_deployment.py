"""GET-only deployment checks are explicit, tenant-bound, bounded and redacted."""
from __future__ import annotations

import gzip
import json
import os
import ssl
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from art_sim.api.app import create_app
from art_sim.api.security import DevelopmentHeaderAuthenticator
from art_sim.api.services import ApprovalService, ScenarioCatalog, SimulationService
from art_sim.detection import DetectionService, InMemoryDetectionStore
from art_sim.inventory import InMemoryInventoryStore, InventoryService
from art_sim.pilot import deployment_check as module
from art_sim.pilot.deployment_check import (
    DeploymentOptions,
    check_deployment,
    main,
    plan_deployment,
)
from art_sim.platform.health import HealthService
from art_sim.platform.sqlite import SqliteOperationalStore
from art_sim.security.config import SecuritySettings
from art_sim.security.identity import AuthenticationContext, AuthenticationMethod, Identity

TOKEN = "fixture-opaque-credential"
OPTIONS = DeploymentOptions("https://deployment.example.invalid", "acme")
HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
           "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
           "Strict-Transport-Security": "max-age=31536000; includeSubDomains"}


def identity(organization: str = "acme") -> dict[str, object]:
    return {"subject": "PRIVATE-OPERATOR-NAME", "issuer": "https://PRIVATE-ISSUER.example.invalid",
            "organization_id": organization, "roles": ["viewer"], "permissions": ["simulation:read", "inventory:read", "incident:read"],
            "authentication": {"method": "oidc", "strength": "standard", "authenticated_at": datetime.now(UTC).isoformat(), "mfa_satisfied": False}}


def operations() -> dict[str, object]:
    return {"data_source": "tenant-security-observations", "durable": True, "events": 1, "detections": 1,
            "incidents": 1, "active_incidents": 1, "incident_status_counts": {"open": 1, "investigating": 0, "resolved": 0, "closed": 0},
            "storage": {"retained_bytes": 100, "replay_ids": 1, "retained_byte_limit": 1000, "replay_id_limit": 100}}


def payload(path: str, organization: str = "acme") -> object:
    if path == "/health":
        return {"status": "ok", "checks": {"process": "ok"}}
    if path == "/api/v1/identity":
        return identity(organization)
    if path == "/api/v1/inventory":
        return {"data_source": "tenant-inventory", "durable": True, "assets": 1, "relationships": 0, "findings": 1}
    if path == "/api/v1/operations/summary":
        return operations()
    return {"status": "ok", "checks": dict.fromkeys(module._READY_CHECKS, "ok")}


def transport(requests: list[httpx.Request], *, internal: bool = False) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.method == "GET" and not request.url.query
        if request.url.path in {"/health", "/readiness"}:
            assert "Authorization" not in request.headers
        else:
            assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        return httpx.Response(404 if request.url.path == "/readiness" and not internal else 200,
                              headers=HEADERS, json=payload(request.url.path))
    return httpx.MockTransport(handle)


def test_default_plan_never_reads_credentials_files_tls_or_network(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Offline plans must not inspect external state")

    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(ssl, "create_default_context", forbidden)
    monkeypatch.setattr(httpx, "AsyncClient", forbidden)
    monkeypatch.setattr(Path, "read_bytes", forbidden)
    assert main([]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["mode"] == "plan" and result["requests_attempted"] == 0 and not result["network_checked"]
    assert not result["all_checks_passed"] and not result["production_ready"]
    assert all(check["status"] == "not_run" for check in result["checks"])
    assert plan_deployment(replace(OPTIONS, ca_file=Path("/not-read/private-ca.pem"))).target_sha256 is not None


@pytest.mark.parametrize("origin", ["https://user:PRIVATE-CREDENTIAL@api.example", "https://api.example/path",
    "https://api.example?credential=PRIVATE", "https://api.example#PRIVATE", "https://api.example?", "https://api.example#",
    "https://api.example:0", "https://api.example:99999", "https://api.example\\PRIVATE", "http://api.example", "ftp://api.example"])
def test_unsafe_authorities_are_rejected_without_echoing_values(origin: str) -> None:
    report = plan_deployment(replace(OPTIONS, api_origin=origin))
    assert report.checks[0].reason == "configuration-invalid" and not report.network_checked
    assert origin not in report.model_dump_json() and "PRIVATE" not in report.model_dump_json()


@pytest.mark.parametrize("origin", ["http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"])
def test_loopback_http_requires_explicit_opt_in(origin: str) -> None:
    assert plan_deployment(replace(OPTIONS, api_origin=origin)).checks[0].status == "failed"
    assert all(c.status == "not_run" for c in plan_deployment(replace(OPTIONS, api_origin=origin, allow_loopback_http=True)).checks)
    assert plan_deployment(replace(OPTIONS, api_origin="http://elsewhere.invalid", allow_loopback_http=True)).checks[0].status == "failed"


@pytest.mark.parametrize("options", [replace(OPTIONS, samples=0), replace(OPTIONS, samples=6), replace(OPTIONS, samples=True),
    replace(OPTIONS, interval_seconds=0.9), replace(OPTIONS, interval_seconds=5.1), replace(OPTIONS, interval_seconds=float("nan")),
    replace(OPTIONS, interval_seconds=float("inf")), replace(OPTIONS, organization="bad/org")])
def test_sample_and_tenant_bounds_fail_offline(options: DeploymentOptions) -> None:
    assert plan_deployment(options).checks[0].reason == "configuration-invalid"


@pytest.mark.parametrize("internal", [False, True])
async def test_success_is_fixed_get_only_tenant_bound_and_never_production_acceptance(internal: bool) -> None:
    requests: list[httpx.Request] = []
    report = await check_deployment(replace(OPTIONS, surface="internal" if internal else "edge"), token=TOKEN,
                                    transport=transport(requests, internal=internal))
    assert report.all_checks_passed and report.network_checked and report.requests_attempted == 5
    assert not report.production_ready and report.operations_latency is not None
    assert len(report.operations_latency.samples) == 1
    assert [r.url.path for r in requests] == ["/health", "/api/v1/identity", "/api/v1/inventory", "/api/v1/operations/summary", "/readiness"]
    encoded = report.model_dump_json()
    assert all(value not in encoded for value in (TOKEN, "PRIVATE", "acme", "deployment.example.invalid"))
    assert "MFA" in report.qualification and "not proved" in report.qualification


async def test_wrong_tenant_after_credential_change_stops_before_private_inventory() -> None:
    requests: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        org = "foreign" if request.headers.get("Authorization") == "Bearer replacement-token" else "acme"
        return httpx.Response(404 if request.url.path == "/readiness" else 200, headers=HEADERS, json=payload(request.url.path, org))

    client_transport = httpx.MockTransport(handle)
    assert (await check_deployment(OPTIONS, token=TOKEN, transport=client_transport)).all_checks_passed
    requests.clear()
    wrong = await check_deployment(OPTIONS, token="replacement-token", transport=client_transport)
    assert not wrong.all_checks_passed and wrong.checks[1].reason == "tenant-mismatch"
    assert [r.url.path for r in requests] == ["/health", "/api/v1/identity"]
    assert "foreign" not in wrong.model_dump_json() and "replacement-token" not in wrong.model_dump_json()


@pytest.mark.parametrize("token", [None, "", "credential\nPRIVATE", "x" * 16385])
async def test_missing_or_unsafe_credential_never_builds_http_client(monkeypatch: pytest.MonkeyPatch, token: str | None) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Invalid credentials must not open a client")
    monkeypatch.setattr(httpx, "AsyncClient", forbidden)
    report = await check_deployment(OPTIONS, token=token)
    assert report.checks[0].reason == "credential-unavailable" and not report.network_checked


async def test_redirect_is_not_followed_and_token_is_not_sent_to_redirect_target() -> None:
    requests: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(302, headers={"Location": "https://foreign.invalid/?PRIVATE=token"}, text="PRIVATE-RESPONSE")

    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert len(requests) == 1 and report.checks[0].http_status == 302
    assert report.checks[0].reason == "unexpected-status" and "PRIVATE" not in report.model_dump_json()


@pytest.mark.parametrize("body,headers,reason", [(b"x" * 65_537, {}, "response-budget"),
    (b"{}", {"Content-Length": "65537"}, "response-budget"), (b"{}", {"Content-Length": "+2"}, "response-budget"),
    (b'{"status":"ok","status":"bad","checks":{"process":"ok"}}', {}, "invalid-json"),
    (b'{"status":"ok","checks":{"process":NaN}}', {}, "invalid-json"), (b"PRIVATE RESPONSE", {}, "invalid-json"),
    (gzip.compress(b"{}"), {"Content-Encoding": "gzip"}, "invalid-response")],
    ids=["oversize", "declared-oversize", "invalid-length", "duplicate-fields", "nonfinite", "invalid-json", "compressed"])
async def test_malformed_or_over_budget_responses_fail_without_contents(body: bytes, headers: dict[str, str], reason: str) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={**HEADERS, "Content-Type": "application/json", **headers}, content=body)
    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert report.checks[0].reason == reason and not report.all_checks_passed and "PRIVATE RESPONSE" not in report.model_dump_json()


@pytest.mark.parametrize("header,value", [("X-Content-Type-Options", "unsafe"), ("X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "unsafe-url"), ("Strict-Transport-Security", "max-age=0"),
    ("Strict-Transport-Security", "max-age=31536000"),
    ("Strict-Transport-Security", 'max-age=""31536000""; includeSubDomains'),
    ("Strict-Transport-Security", 'max-age=31536000"; includeSubDomains'),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains=false")])
async def test_https_security_header_failures_are_explicit(header: str, value: str) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={**HEADERS, header: value}, json=payload(request.url.path))
    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert report.checks[0].reason == "unsafe-headers"


@pytest.mark.parametrize("hsts", ['max-age="31536000"; includeSubDomains', "MAX-AGE=31536000; includeSubDomains; preload"])
async def test_valid_quoted_or_extended_hsts_remains_accepted(hsts: str) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404 if request.url.path == "/readiness" else 200,
                              headers={**HEADERS, "Strict-Transport-Security": hsts}, json=payload(request.url.path))

    assert (await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))).all_checks_passed


async def test_multiple_hsts_fields_are_not_merged_into_an_apparent_safe_policy() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        headers = list(HEADERS.items()) + [("Strict-Transport-Security", "preload")]
        return httpx.Response(200, headers=headers, json=payload(request.url.path))

    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert report.checks[0].reason == "unsafe-headers" and report.requests_attempted == 1


@pytest.mark.parametrize("header,value", [("Cache-Control", "public, max-age=600"), ("Content-Security-Policy", "default-src *")])
async def test_private_api_responses_require_no_store_and_api_csp(header: str, value: str) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        overrides = {header: value} if request.url.path == "/api/v1/identity" else {}
        return httpx.Response(200, headers={**HEADERS, **overrides}, json=payload(request.url.path))
    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert report.checks[1].reason == "unsafe-headers" and report.requests_attempted == 2


@pytest.mark.parametrize("header,value,stage", [
    ("Strict-Transport-Security", "max-age=0; max-age=31536000; includeSubDomains", "health"),
    ("Strict-Transport-Security", "max-age=31536000; MAX-AGE=0; includeSubDomains", "health"),
    ("Content-Security-Policy", "default-src *; default-src 'none'; frame-ancestors 'none'", "identity"),
    ("Content-Security-Policy", "frame-ancestors *; FRAME-ANCESTORS 'none'; default-src 'none'", "identity"),
])
async def test_ambiguous_security_directives_cannot_pass_deployment_check(header: str, value: str, stage: str) -> None:
    requests: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        overrides = {header: value} if request.url.path == module._PATHS[stage] else {}
        return httpx.Response(200, headers={**HEADERS, **overrides}, json=payload(request.url.path))

    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert not report.all_checks_passed
    failed = next(check for check in report.checks if check.status == "failed")
    assert (failed.check, failed.reason) == (stage, "unsafe-headers")
    assert len(requests) == (1 if stage == "health" else 2)


@pytest.mark.parametrize("scenario", ["malformed-identity", "development-identity", "memory-inventory", "memory-operations", "capacity", "inconsistent-counts", "missing-readiness-check", "degraded-telemetry"])
async def test_false_readiness_and_invalid_private_shapes_cannot_pass(scenario: str) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        body: Any = payload(request.url.path)
        if request.url.path == "/api/v1/identity":
            if scenario == "malformed-identity":
                body = {"organization_id": "acme", "subject": "PRIVATE-INVALID"}
            elif scenario == "development-identity":
                body["authentication"]["method"] = "development"
        elif request.url.path == "/api/v1/inventory" and scenario == "memory-inventory":
            body["durable"] = False
        elif request.url.path == "/api/v1/operations/summary":
            if scenario == "memory-operations": body["durable"] = False
            elif scenario == "capacity": body["storage"]["retained_bytes"] = 1001
            elif scenario == "inconsistent-counts": body["incidents"] = 5
        elif request.url.path == "/readiness":
            if scenario == "missing-readiness-check": body["checks"].pop("detection")
            elif scenario == "degraded-telemetry": body["checks"]["telemetry"] = "degraded"
        return httpx.Response(200, headers=HEADERS, json=body)
    report = await check_deployment(replace(OPTIONS, surface="internal"), token=TOKEN, transport=httpx.MockTransport(handle))
    assert not report.all_checks_passed and any(c.status == "failed" for c in report.checks)
    assert "PRIVATE-INVALID" not in report.model_dump_json()


async def test_serial_sampling_is_bounded_and_has_no_throughput_or_sla_claim() -> None:
    requests: list[httpx.Request] = []
    delays: list[float] = []
    async def sleep(delay: float) -> None:
        delays.append(delay)
    report = await check_deployment(replace(OPTIONS, samples=5, interval_seconds=1.5), token=TOKEN,
                                    transport=transport(requests), sleep=sleep)
    assert report.all_checks_passed and report.requests_attempted == 9 and delays == [1.5] * 4
    assert sum(r.url.path == "/api/v1/operations/summary" for r in requests) == 5
    assert report.operations_latency is not None and len(report.operations_latency.samples) == 5
    assert report.operations_latency.minimum_ms <= report.operations_latency.median_ms <= report.operations_latency.maximum_ms


async def test_tls_verification_proxy_redirect_and_cookie_policies(monkeypatch: pytest.MonkeyPatch) -> None:
    original_client = httpx.AsyncClient
    captured: dict[str, Any] = {}
    def client(**kwargs: Any) -> httpx.AsyncClient:
        captured.update(kwargs)
        return original_client(**kwargs)
    monkeypatch.setattr(httpx, "AsyncClient", client)
    requests: list[httpx.Request] = []
    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert "cookie" not in request.headers
        return httpx.Response(404 if request.url.path == "/readiness" else 200,
            headers={**HEADERS, "Set-Cookie": "PRIVATE=do-not-replay; Path=/"}, json=payload(request.url.path))
    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert report.all_checks_passed and len(requests) == 5
    context = captured["verify"]
    assert isinstance(context, ssl.SSLContext) and context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    assert captured["trust_env"] is False and captured["follow_redirects"] is False


async def test_transport_errors_do_not_echo_url_credential_or_server_text() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"PRIVATE {TOKEN} {request.url}")
    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert report.checks[0].reason == "transport-unavailable"
    assert all(value not in report.model_dump_json() for value in (TOKEN, "PRIVATE", OPTIONS.api_origin or ""))


def test_cli_invalid_arguments_and_missing_live_configuration_are_redacted(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--token", "PRIVATE-CREDENTIAL"])
    assert caught.value.code == 2 and "PRIVATE-CREDENTIAL" not in capsys.readouterr().err
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Invalid configuration must not read the token")
    monkeypatch.setattr(os, "getenv", forbidden)
    assert main(["--live", "--api-origin", "https://user:PRIVATE@host.invalid", "--organization", "acme"]) == 2
    assert "PRIVATE" not in capsys.readouterr().out


async def test_real_asgi_api_uses_only_reads_and_rejects_memory_persistence(tmp_path: Path) -> None:
    class OidcFixtureAuthenticator(DevelopmentHeaderAuthenticator):
        async def authenticate(self, authorization: str | None) -> Identity:
            verified = await super().authenticate(authorization)
            return verified.model_copy(update={"authentication": AuthenticationContext(method=AuthenticationMethod.OIDC)})

    store = SqliteOperationalStore(tmp_path / "deployment-api.sqlite3")
    await store.initialize()
    inventory = InMemoryInventoryStore()
    detection = InMemoryDetectionStore()
    app = create_app(SimulationService(store, ScenarioCatalog(("shadow-demo",))), ApprovalService(store), HealthService({}),
        OidcFixtureAuthenticator(enabled=True), inventory_service=InventoryService(inventory),
        detection_service=DetectionService(detection, inventory), security_settings=SecuritySettings())
    report = await check_deployment(DeploymentOptions("http://127.0.0.1", "acme", "internal", allow_loopback_http=True), token="development:viewer:reader#acme",
                                    transport=httpx.ASGITransport(app=app))
    assert not report.all_checks_passed and report.checks[2].check == "inventory" and report.checks[2].reason == "not-durable"
    assert (await inventory.counts("acme")) == (0, 0, 0) and (await detection.counts("acme"))[:2] == (0, 0)


@pytest.mark.parametrize("declared", [None, "2"])
async def test_streaming_byte_limit_ignores_missing_or_understated_content_length(declared: str | None) -> None:
    class Chunks(httpx.AsyncByteStream):
        async def __aiter__(self):  # type: ignore[no-untyped-def]
            yield b"x" * 32768
            yield b"x" * 32768
            yield b"xx"
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={**HEADERS, "Content-Type": "application/json",
            **({"Content-Length": declared} if declared is not None else {})}, stream=Chunks())
    report = await check_deployment(OPTIONS, token=TOKEN, transport=httpx.MockTransport(handle))
    assert report.checks[0].reason == "response-budget"


def test_cli_live_credential_is_loaded_only_from_designated_environment(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    seen: list[str] = []
    def credential(name: str) -> str:
        seen.append(name)
        return TOKEN
    async def live(options: DeploymentOptions, *, token: str | None) -> module.DeploymentReport:
        assert options == OPTIONS and token == TOKEN
        return module.DeploymentReport(mode="live", surface="edge", all_checks_passed=True, checks=())
    monkeypatch.setattr(os, "getenv", credential)
    monkeypatch.setattr(module, "check_deployment", live)
    assert main(["--live", "--api-origin", OPTIONS.api_origin or "", "--organization", "acme"]) == 0
    assert seen == ["ART_PILOT_ACCESS_TOKEN"] and TOKEN not in capsys.readouterr().out
