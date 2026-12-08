"""An actual HTTP pilot journey against containers created by the rehearsal harness.

All writes concern fresh fictional records in that disposable database. This module
does not accept deployment credentials or act as a production go-live approval.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx

from art_sim.collector.checkpoint import deliver
from art_sim.collector.client import CollectorClient, normalize_origin
from art_sim.collector.input import prepare_input
from art_sim.pilot.deployment_check import DeploymentOptions, check_deployment
from art_sim.pilot.fixtures import PilotCredentials, inventory_fixture, totp

MAX_RESPONSE = 2 * 1024 * 1024
SAFE_FAILURE_CHECKS = frozenset({
    "isolated-loopback-origins", "response-byte-budget", "response-json-contract",
    "otp-negative-authentication", "real-idp-token", "real-idp-token-shape",
    "api-readiness", "peer-readiness", "all-runtime-dependencies", "real-otp-mfa-identity",
    "password-only-identity", "completed-authenticator-mfa-contract", "anonymous-is-private",
    "forged-token-is-private", "inventory-preview", "preview-does-not-import",
    "fresh-disposable-inventory", "viewer-import-denied", "operator-explicit-import",
    "finding-selection", "finding-selection-binding", "foreign-findings-hidden",
    "viewer-intake-denied", "collector-replay-checkpoint", "observed-incident",
    "one-observed-incident", "foreign-case-hidden", "governed-playbook",
    "no-infrastructure-execution", "resolution-requires-mfa", "mfa-source-verified-resolution",
    "stale-version-refused", "governed-closure", "evidence-export", "evidence-export-integrity",
    "second-replica-session", "server-logout", "revocation-across-replicas",
    "worker-queue-create", "worker-create-idempotency", "foreign-simulation-hidden",
    "worker-progress", "real-worker-completion", "shadow-approval-requires-mfa",
    "mfa-shadow-approval", "real-worker-deadline",
    "get-only-deployment-check",
    "contradiction-after-resolution", "recurrence-after-resolution", "stale-verification-close-denied",
    "verification-renewal-requires-mfa", "verification-renewal", "recurrence-resolution", "recurrence-closure",
    "verification-history-export",
    "schedule-viewer-denied", "schedule-mfa-required", "schedule-created", "schedule-peer-persistence",
    "schedule-foreign-isolation", "schedule-disabled", "schedule-stale-version",
})


class PilotCheckError(Exception):
    """Only a fixed check identifier may reach operator diagnostics."""

    def __init__(self, check: str, *, status_code: int | None = None) -> None:
        self.check_id = check if check in SAFE_FAILURE_CHECKS else "pilot-contract"
        self.status_code = status_code if type(status_code) is int and 100 <= status_code <= 599 else None
        super().__init__(self.check_id)


class PilotJourney:
    def __init__(self, api: str, peer: str, idp: str, ca: Path, credentials: PilotCredentials, work: Path) -> None:
        # The public orchestrator creates these origins and owns their containers.
        origins = [normalize_origin(value) for value in (api, peer, idp)]
        if any(httpx.URL(origin).host not in {"127.0.0.1", "localhost", "::1"} for origin in origins):
            raise PilotCheckError("isolated-loopback-origins")
        self.api, self.peer, self.idp = origins
        self.credentials, self.work = credentials, work
        self._tls = ssl.create_default_context(cafile=str(ca))
        self.checks: list[dict[str, object]] = []

    async def _request(
        self, client: httpx.AsyncClient, method: str, path: str, expected: int, check: str,
        *, token: str | None = None, origin: str | None = None, payload: object = None,
        extra: dict[str, str] | None = None,
    ) -> Any:
        started = time.monotonic()
        headers = {"Accept-Encoding": "identity", **(extra or {})}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        async with client.stream(method, (origin or self.api) + path, json=payload, headers=headers) as response:
            if response.status_code != expected:
                raise PilotCheckError(check, status_code=response.status_code)
            content = bytearray()
            async for chunk in response.aiter_bytes():
                content.extend(chunk)
                if len(content) > MAX_RESPONSE:
                    raise PilotCheckError("response-byte-budget")
        try:
            result = json.loads(content) if content else None
        except (ValueError, RecursionError) as error:
            raise PilotCheckError("response-json-contract") from error
        self.checks.append({"check": check, "status": "passed", "milliseconds": round((time.monotonic() - started) * 1000, 2)})
        return result

    async def _token(self, client: httpx.AsyncClient, user: str, password: str, *, org: str = "acme", otp: str | None = None, rejected: bool = False) -> str:
        data = {"grant_type": "password", "client_id": f"art-sim-{org}", "username": user, "password": password}
        if otp is not None:
            data["totp"] = otp
        async with client.stream("POST", self.idp + "/realms/art/protocol/openid-connect/token", data=data) as response:
            if rejected:
                if response.status_code not in (400, 401):
                    raise PilotCheckError("otp-negative-authentication")
                return ""
            if response.status_code != 200:
                raise PilotCheckError("real-idp-token")
            encoded = bytearray()
            async for chunk in response.aiter_bytes():
                if len(encoded) + len(chunk) > 65_536:
                    raise PilotCheckError("real-idp-token-shape")
                encoded.extend(chunk)
        try:
            token = json.loads(encoded).get("access_token")
        except (ValueError, AttributeError, RecursionError) as error:
            raise PilotCheckError("real-idp-token-shape") from error
        if not isinstance(token, str) or len(token) > 16_384:
            raise PilotCheckError("real-idp-token-shape")
        return token

    async def run(self) -> dict[str, object]:
        started = time.monotonic()
        async with httpx.AsyncClient(verify=self._tls, timeout=10, follow_redirects=False, trust_env=False) as client:
            request = self._request
            for origin, label in ((self.api, "api"), (self.peer, "peer")):
                ready = await request(client, "GET", "/readiness", 200, f"{label}-readiness", origin=origin)
                if ready.get("status") != "ok" or len(ready.get("checks", {})) < 10 or any(value != "ok" for value in ready["checks"].values()):
                    raise PilotCheckError("all-runtime-dependencies")
            operator = await self._token(client, "alice", self.credentials.operator)
            viewer = await self._token(client, "vera", self.credentials.viewer)
            foreign = await self._token(client, "alice", self.credentials.operator, org="globex")
            collector = await self._token(client, "colin", self.credentials.collector)
            await self._token(client, "reviewer", self.credentials.reviewer, rejected=True)
            await self._token(client, "reviewer", self.credentials.reviewer, otp="invalid", rejected=True)
            reviewer = await self._token(client, "reviewer", self.credentials.reviewer, otp=totp(self.credentials.otp_seed, time.time()))
            identity = await request(client, "GET", "/api/v1/identity", 200, "real-otp-mfa-identity", token=reviewer)
            ordinary = await request(client, "GET", "/api/v1/identity", 200, "password-only-identity", token=operator)
            if identity["authentication"]["mfa_satisfied"] is not True or ordinary["authentication"]["mfa_satisfied"] is not False:
                raise PilotCheckError("completed-authenticator-mfa-contract")
            await request(client, "GET", "/api/v1/inventory", 401, "anonymous-is-private")
            await request(client, "GET", "/api/v1/inventory", 401, "forged-token-is-private", token=operator + "x")
            asset, finding = str(uuid4()), str(uuid4())
            bundle = inventory_fixture(UUID(asset), UUID(finding)).model_dump(mode="json")
            await request(client, "POST", "/api/v1/inventory/validate", 200, "inventory-preview", token=operator, payload=bundle)
            empty = await request(client, "GET", "/api/v1/inventory", 200, "preview-does-not-import", token=operator)
            if empty["assets"] != 0:
                raise PilotCheckError("fresh-disposable-inventory")
            await request(client, "POST", "/api/v1/inventory/import", 403, "viewer-import-denied", token=viewer, payload=bundle)
            await request(client, "POST", "/api/v1/inventory/import", 201, "operator-explicit-import", token=operator, payload=bundle)
            page = await request(client, "GET", f"/api/v1/inventory/findings?asset_id={asset}&limit=1", 200, "finding-selection", token=operator)
            if page["total"] != 1 or page["items"][0]["finding_id"] != finding:
                raise PilotCheckError("finding-selection-binding")
            hidden = await request(client, "GET", f"/api/v1/inventory/findings?asset_id={asset}", 200, "foreign-findings-hidden", token=foreign)
            if hidden["total"] != 0:
                raise PilotCheckError("foreign-findings-hidden")
            event = {"event_id": str(uuid4()), "asset_id": asset, "occurred_at": (datetime.now(UTC) - timedelta(minutes=2)).isoformat(),
                     "source": "pilot-export", "category": "vulnerability", "vulnerability_id": finding,
                     "severity": "critical", "evidence_refs": ["fixture:pilot-observation"]}
            await request(client, "POST", "/api/v1/telemetry/events", 403, "viewer-intake-denied", token=viewer, payload={"events": [event]})
            source = self.work / "observations.json"
            source.write_text(json.dumps({"events": [event]}), encoding="utf-8")
            prepared = await asyncio.to_thread(prepare_input, source)
            async with CollectorClient(self.api, collector) as intake:
                checkpoint = await deliver(prepared, intake, self.work / "checkpoint.json", interval_seconds=0)
                resumed = await deliver(prepared, intake, self.work / "checkpoint.json", interval_seconds=0)
                duplicate = await intake.send_batch(prepared.batches[0])
                if checkpoint.accepted != 1 or resumed != checkpoint or duplicate.duplicates != 1:
                    raise PilotCheckError("collector-replay-checkpoint")
                self.checks.append({"check": "collector-delivery-resume-replay", "status": "passed"})
                incidents = await request(client, "GET", "/api/v1/incidents", 200, "observed-incident", token=operator)
                if incidents["total"] != 1:
                    raise PilotCheckError("one-observed-incident")
                incident = incidents["items"][0]
                identifier = str(UUID(incident["incident_id"]))
                await request(client, "GET", f"/api/v1/incidents/{identifier}", 404, "foreign-case-hidden", token=foreign)
                incident = await request(client, "POST", f"/api/v1/incidents/{identifier}/playbooks", 200, "governed-playbook", token=operator,
                                         payload={"expected_version": incident["version"], "playbook_id": "incident-triage"})
                if any(run["automatic_execution"] for run in incident["playbook_runs"]):
                    raise PilotCheckError("no-infrastructure-execution")
                verification = {**event, "event_id": str(uuid4()), "category": "verification", "outcome": "success", "occurred_at": (datetime.now(UTC) - timedelta(seconds=1)).isoformat()}
                verification_file = self.work / "verification.json"
                verification_file.write_text(json.dumps({"events": [verification]}), encoding="utf-8")
                verified_input = await asyncio.to_thread(prepare_input, verification_file)
                await intake.send_batch(verified_input.batches[0])
            change = {"expected_version": incident["version"], "status": "resolved", "reason": "Reviewed attributable later pilot verification evidence.", "verification_event_id": verification["event_id"]}
            await request(client, "POST", f"/api/v1/incidents/{identifier}/update", 403, "resolution-requires-mfa", token=operator, payload=change)
            incident = await request(client, "POST", f"/api/v1/incidents/{identifier}/update", 200, "mfa-source-verified-resolution", token=reviewer, payload=change)
            await request(client, "POST", f"/api/v1/incidents/{identifier}/update", 409, "stale-version-refused", token=reviewer, payload=change)
            incident, renewed = await self._renew_verification(client, collector, operator, reviewer, incident, event, verification)
            await request(client, "POST", f"/api/v1/incidents/{identifier}/update", 200, "governed-closure", token=reviewer,
                          payload={"expected_version": incident["version"], "status": "closed", "reason": "Closed after reviewing the isolated pilot evidence."})
            archive = await request(client, "GET", f"/api/v1/incidents/{identifier}/export", 200, "evidence-export", token=viewer)
            body = json.loads(archive["content"])
            if hashlib.sha256(archive["content"].encode()).hexdigest() != archive["sha256"] or body["organization_id"] != "acme" or body["incident"]["incident_id"] != identifier:
                raise PilotCheckError("evidence-export-integrity")
            exported_ids = {row["event"]["event_id"] for row in body["events"]}
            if not {verification["event_id"], renewed["event_id"]} <= exported_ids:
                raise PilotCheckError("verification-history-export")
            self.checks.append({"check": "verification-history-export", "status": "passed"})
            await self._worker(client, operator, reviewer, foreign)
            await self._automation(client, operator, reviewer, viewer, foreign)
            observation = await check_deployment(DeploymentOptions(self.api, "acme", "internal", allow_loopback_http=True), token=viewer)
            if not observation.all_checks_passed or observation.method != "GET":
                raise PilotCheckError("get-only-deployment-check")
            self.checks.append({"check": "get-only-deployment-check", "status": "passed"})
            await request(client, "GET", "/api/v1/identity", 200, "second-replica-session", token=viewer, origin=self.peer)
            await request(client, "POST", "/api/v1/logout", 204, "server-logout", token=viewer)
            await request(client, "GET", "/api/v1/identity", 401, "revocation-across-replicas", token=viewer, origin=self.peer)
        return {"format": "art-pilot-acceptance-v1", "status": "passed", "scope": "isolated-compose-production-rehearsal",
                "customer_production_ready": False, "elapsed_seconds": round(time.monotonic() - started, 2),
                "checks": self.checks, "qualification": "Fresh fictional data, local test IdP and generated factors; deployment TLS/IdP/customer acceptance remain separate."}

    async def _renew_verification(
        self, client: httpx.AsyncClient, collector: str, operator: str, reviewer: str,
        incident: dict[str, Any], original: dict[str, Any], verification: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        identifier = str(UUID(incident["incident_id"]))
        contradiction = {**original, "event_id": str(uuid4()), "occurred_at": verification["occurred_at"]}
        async with CollectorClient(self.api, collector) as intake:
            source = self.work / "contradiction.json"
            source.write_text(json.dumps({"events": [contradiction]}), encoding="utf-8")
            prepared = await asyncio.to_thread(prepare_input, source)
            result = await intake.send_batch(prepared.batches[0])
            if result.accepted != 1 or result.incidents_created != 1:
                raise PilotCheckError("contradiction-after-resolution")
            self.checks.append({"check": "contradiction-after-resolution", "status": "passed"})
            await self._request(client, "POST", f"/api/v1/incidents/{identifier}/update", 409, "stale-verification-close-denied", token=reviewer,
                                payload={"expected_version": incident["version"], "status": "closed", "reason": "Closure must refuse the now contradictory verification."})
            renewed = {**verification, "event_id": str(uuid4()), "occurred_at": (datetime.now(UTC) - timedelta(milliseconds=100)).isoformat()}
            source = self.work / "renewed-verification.json"
            source.write_text(json.dumps({"events": [renewed]}), encoding="utf-8")
            prepared = await asyncio.to_thread(prepare_input, source)
            await intake.send_batch(prepared.batches[0])
        change = {"expected_version": incident["version"], "status": "resolved", "reason": "Reviewed fresh source verification after the late contradiction.", "verification_event_id": renewed["event_id"]}
        await self._request(client, "POST", f"/api/v1/incidents/{identifier}/update", 403, "verification-renewal-requires-mfa", token=operator, payload=change)
        incident = await self._request(client, "POST", f"/api/v1/incidents/{identifier}/update", 200, "verification-renewal", token=reviewer, payload=change)
        page = await self._request(client, "GET", "/api/v1/incidents?status=open", 200, "recurrence-after-resolution", token=operator)
        recurrences = [row for row in page["items"] if row["asset_id"] == original["asset_id"] and row["incident_id"] != identifier]
        if len(recurrences) != 1:
            raise PilotCheckError("recurrence-after-resolution")
        recurring = recurrences[0]
        recurrence_id = str(UUID(recurring["incident_id"]))
        recurring = await self._request(client, "POST", f"/api/v1/incidents/{recurrence_id}/update", 200, "recurrence-resolution", token=reviewer,
            payload={**change, "expected_version": recurring["version"]})
        await self._request(client, "POST", f"/api/v1/incidents/{recurrence_id}/update", 200, "recurrence-closure", token=reviewer,
            payload={"expected_version": recurring["version"], "status": "closed", "reason": "Closed the recurring episode after reviewing its later source verification."})
        return incident, renewed

    async def _automation(self, client: httpx.AsyncClient, operator: str, reviewer: str, viewer: str, foreign: str) -> None:
        payload = {"scenario_id": "shadow-demo", "interval_minutes": 60,
                   "next_due": (datetime.now(UTC) + timedelta(days=1)).isoformat()}
        await self._request(client, "POST", "/api/v1/automation/schedules", 403, "schedule-viewer-denied", token=viewer, payload=payload)
        await self._request(client, "POST", "/api/v1/automation/schedules", 403, "schedule-mfa-required", token=operator, payload=payload)
        created = await self._request(client, "POST", "/api/v1/automation/schedules", 201, "schedule-created", token=reviewer, payload=payload)
        identifier = str(UUID(created["job_id"]))
        page = await self._request(client, "GET", "/api/v1/automation/schedules", 200, "schedule-peer-persistence", token=operator, origin=self.peer)
        if page.get("durable") is not True or not any(row["job_id"] == identifier for row in page["items"]):
            raise PilotCheckError("schedule-peer-persistence")
        other = await self._request(client, "GET", "/api/v1/automation/schedules", 200, "schedule-foreign-isolation", token=foreign)
        if other["items"]:
            raise PilotCheckError("schedule-foreign-isolation")
        change = {"expected_version": created["version"], "enabled": False}
        await self._request(client, "PATCH", f"/api/v1/automation/schedules/{identifier}", 200, "schedule-disabled", token=reviewer, payload=change)
        await self._request(client, "PATCH", f"/api/v1/automation/schedules/{identifier}", 409, "schedule-stale-version", token=reviewer, payload=change)

    async def _worker(self, client: httpx.AsyncClient, operator: str, reviewer: str, foreign: str) -> None:
        key = str(uuid4())
        payload = {"scenario_id": "shadow-demo"}
        created = await self._request(client, "POST", "/api/v1/simulations", 202, "worker-queue-create", token=operator, payload=payload, extra={"Idempotency-Key": key})
        replay = await self._request(client, "POST", "/api/v1/simulations", 202, "worker-create-idempotency", token=operator, payload=payload, extra={"Idempotency-Key": key})
        identifier = str(UUID(created["run_id"]))
        if replay["run_id"] != identifier or replay["created"]:
            raise PilotCheckError("worker-create-idempotency")
        await self._request(client, "GET", f"/api/v1/simulations/{identifier}", 404, "foreign-simulation-hidden", token=foreign)
        deadline = time.monotonic() + 120
        approved = False
        previous_status: str | None = None
        while time.monotonic() < deadline:
            run = await self._request(client, "GET", f"/api/v1/simulations/{identifier}", 200, "worker-progress", token=operator)
            status = run.get("status")
            if not isinstance(status, str) or status not in {"created", "running", "waiting_approval", "resuming", "succeeded", "completed", "failed", "cancelled", "rejected"}:
                raise PilotCheckError("real-worker-completion")
            if status != previous_status:
                self.checks.append({"check": "worker-state", "status": "passed", "run_status": status})
                previous_status = status
            if run["status"] in {"succeeded", "completed"}:
                self.checks.append({"check": "real-worker-completed-shadow", "status": "passed"})
                return
            if run["status"] in {"failed", "cancelled", "rejected"}:
                raise PilotCheckError("real-worker-completion")
            if run["status"] == "waiting_approval" and not approved:
                decision = {"decision": "approved", "reason": "Reviewed the synthetic shadow proposal within the disposable pilot."}
                await self._request(client, "POST", f"/api/v1/simulations/{identifier}/approval", 403, "shadow-approval-requires-mfa", token=operator, payload=decision)
                await self._request(client, "POST", f"/api/v1/simulations/{identifier}/approval", 200, "mfa-shadow-approval", token=reviewer, payload=decision)
                approved = True
            await asyncio.sleep(2)
        raise PilotCheckError("real-worker-deadline")
