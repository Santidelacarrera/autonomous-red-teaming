"""Explicit authenticated per-tenant ticks; default plan never reads external state."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
from typing import Never
from urllib.parse import urlsplit

import httpx

from art_sim.automation.config import _nonfinite, _unique
from art_sim.collector.client import normalize_origin
from art_sim.security.identity import ORGANIZATION_ID_PATTERN


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid automation arguments; use --help.\n")


async def run_live(origin: str, organization: str, token: str, *, notifications: bool,
                   reconcile_billing: bool = False, allow_loopback_http: bool = False,
                   transport: httpx.AsyncBaseTransport | None = None) -> dict[str, object]:
    try:
        if "?" in origin or "#" in origin or re.fullmatch(ORGANIZATION_ID_PATTERN, organization) is None:
            raise ValueError
        target = normalize_origin(origin)
        if urlsplit(target).scheme != "https" and not allow_loopback_http:
            raise ValueError
        if not token or len(token) > 16384 or any(not 33 <= ord(c) <= 126 for c in token):
            raise ValueError
        async with asyncio.timeout(75), httpx.AsyncClient(base_url=target, timeout=30, trust_env=False, follow_redirects=False,
            transport=transport, headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"}) as client:
            async with client.stream("GET", "/api/v1/identity") as identity:
                if identity.status_code != 200 or identity.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise ValueError
                raw = bytearray()
                async for chunk in identity.aiter_bytes():
                    if len(raw) + len(chunk) > 65536:
                        raise ValueError
                    raw.extend(chunk)
            value = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite)
            if value.get("organization_id") != organization or value.get("authentication", {}).get("method") != "oidc":
                raise ValueError
            client.cookies.clear()
            if reconcile_billing:
                async with client.stream("GET", "/api/v1/billing/state") as billing:
                    if billing.status_code != 200 or billing.headers.get("Content-Encoding", "identity").lower() != "identity":
                        raise ValueError
                    raw = bytearray()
                    async for chunk in billing.aiter_bytes():
                        if len(raw) + len(chunk) > 65536:
                            raise ValueError
                        raw.extend(chunk)
                retained = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite)
                state = retained.get("state")
                if not isinstance(state, dict) or type(state.get("version")) is not int or not 1 <= state["version"] <= 2**31-1:
                    raise ValueError
                client.cookies.clear()
                async with client.stream("POST", "/api/v1/billing/reconcile",
                    json={"expected_version": state["version"], "clear_hold": False}) as reconciled:
                    if reconciled.status_code != 200:
                        raise ValueError
                client.cookies.clear()
            paths = ["/api/v1/automation/run-due", *(["/api/v1/automation/deliver"] if notifications else [])]
            for path in paths:
                async with client.stream("POST", path) as response:
                    if response.status_code != 200:
                        raise ValueError
                client.cookies.clear()
        return {"mode": "live", "status": "completed", "tenant_verified": True, "notifications_requested": notifications}
    except Exception:  # noqa: BLE001 - don't log credentials, response bodies or endpoint values
        return {"mode": "live", "status": "failed", "reason": "automation-check-or-dispatch-failed"}


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--api-origin")
    parser.add_argument("--organization")
    parser.add_argument("--deliver-notifications", action="store_true")
    parser.add_argument("--reconcile-billing", action="store_true", help="Refresh a configured subscription without clearing review holds")
    parser.add_argument("--allow-loopback-http", action="store_true")
    parser.add_argument("--loop", action="store_true", help="Repeat every 60 seconds; exits on the first rejected or failed tick")
    args = parser.parse_args(argv)
    if not args.live:
        print(json.dumps({"mode": "plan", "network_checked": False, "mutations_attempted": 0,
                          "required": ["API HTTPS origin", "verified organization", "ART_AUTOMATION_ACCESS_TOKEN"],
                          "notifications_enabled_by_default": False}))
        return 0
    if not args.api_origin or not args.organization:
        parser.error("Missing live configuration")
    while True:
        report = asyncio.run(run_live(args.api_origin, args.organization, os.getenv("ART_AUTOMATION_ACCESS_TOKEN", ""),
                                    notifications=args.deliver_notifications, reconcile_billing=args.reconcile_billing,
                                    allow_loopback_http=args.allow_loopback_http))
        print(json.dumps(report))
        if report["status"] != "completed":
            return 2
        if not args.loop:
            return 0
        import time
        try:
            time.sleep(60)
        except KeyboardInterrupt:
            return 0
