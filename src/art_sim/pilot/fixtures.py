"""Generate fresh lab credentials and real OTP/AMR configuration for pinned Keycloak 26.

This is a disposable verification realm, not a customer identity-provider template.
AMR values come from completed authenticators; no hardcoded MFA claim is used.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from art_sim.domain.models import Asset, AssetType, Criticality, Environment, Vulnerability
from art_sim.inventory.models import InventoryBundle, InventoryFinding


@dataclass(frozen=True, repr=False)
class PilotCredentials:
    operator: str
    viewer: str
    collector: str
    reviewer: str
    otp_seed: str
    owner_password: str
    app_password: str

    @classmethod
    def fresh(cls) -> PilotCredentials:
        return cls(operator=secrets.token_hex(24), viewer=secrets.token_hex(24),
                   collector=secrets.token_hex(24), reviewer=secrets.token_hex(24),
                   otp_seed=base64.b32encode(secrets.token_bytes(20)).decode(),
                   owner_password=secrets.token_hex(24), app_password=secrets.token_hex(24))


def totp(seed: str, at: float) -> str:
    """RFC 6238, HMAC-SHA1/6 digits/30 seconds as configured in the fixture IdP."""
    counter = struct.pack(">Q", int(at) // 30)
    digest = hmac.new(base64.b32decode(seed), counter, hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7fffffff) % 1_000_000:06d}"


def inventory_fixture(asset_id: UUID, finding_id: UUID) -> InventoryBundle:
    """Build fictional input through the application's authoritative schema."""
    return InventoryBundle(assets=(Asset(asset_id=asset_id, name="fictional-pilot-asset",
        asset_type=AssetType.COMPUTE, environment=Environment.SHADOW, provider="synthetic"),),
        findings=(InventoryFinding(vulnerability=Vulnerability(vulnerability_id=finding_id,
            title="Fictional pilot finding", severity=Criticality.CRITICAL, cvss_score=9.0,
            affected_asset_id=asset_id), evidence_refs=("fixture:pilot-export",)),))


def pilot_realm(base: dict[str, Any], credentials: PilotCredentials) -> dict[str, Any]:
    realm = copy.deepcopy(base)
    realm["accessTokenLifespan"] = 900
    realm["roles"]["realm"].append({"name": "collector"})
    passwords = {"alice": credentials.operator, "vera": credentials.viewer}
    for original_user in realm["users"]:
        original_user["credentials"][0]["value"] = passwords[original_user["username"]]
    for name, role, password in (("colin", "collector", credentials.collector),
                                 ("reviewer", "operator", credentials.reviewer)):
        user: dict[str, Any] = {"username": name, "enabled": True, "emailVerified": True,
                                "email": f"{name}@example.test", "firstName": name, "lastName": "Pilot",
                                "realmRoles": [role],
                                "credentials": [{"type": "password", "value": password, "temporary": False}]}
        if name == "reviewer":
            user["credentials"].append({"type": "otp", "userLabel": "Disposable pilot authenticator",
                "secretData": json.dumps({"value": credentials.otp_seed}),
                "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0,
                    "period": 30, "algorithm": "HmacSHA1", "secretEncoding": "BASE32"})})
        realm["users"].append(user)
    for client in realm["clients"]:
        client.setdefault("protocolMappers", []).append({"name": "completed-authenticators",
            "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper",
            "config": {"access.token.claim": "true", "id.token.claim": "true"}})
    realm["authenticatorConfig"] = [
        {"alias": "pilot-password", "config": {"default.reference.value": "pwd", "default.reference.maxAge": "900"}},
        {"alias": "pilot-otp", "config": {"default.reference.value": "otp", "default.reference.maxAge": "900"}},
    ]
    realm["authenticationFlows"] = [
        {"alias": "pilot-direct-grant", "providerId": "basic-flow", "topLevel": True, "builtIn": False,
         "authenticationExecutions": [
             {"authenticator": "direct-grant-validate-username", "requirement": "REQUIRED", "priority": 10, "userSetupAllowed": False, "authenticatorFlow": False},
             {"authenticator": "direct-grant-validate-password", "authenticatorConfig": "pilot-password", "requirement": "REQUIRED", "priority": 20, "userSetupAllowed": False, "authenticatorFlow": False},
             {"flowAlias": "pilot-conditional-otp", "requirement": "CONDITIONAL", "priority": 30, "userSetupAllowed": False, "authenticatorFlow": True},
         ]},
        {"alias": "pilot-conditional-otp", "providerId": "basic-flow", "topLevel": False, "builtIn": False,
         "authenticationExecutions": [
             {"authenticator": "conditional-user-configured", "requirement": "REQUIRED", "priority": 10, "userSetupAllowed": False, "authenticatorFlow": False},
             {"authenticator": "direct-grant-validate-otp", "authenticatorConfig": "pilot-otp", "requirement": "REQUIRED", "priority": 20, "userSetupAllowed": False, "authenticatorFlow": False},
         ]},
    ]
    realm["directGrantFlow"] = "pilot-direct-grant"
    return realm
