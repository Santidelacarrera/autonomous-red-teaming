"""Compose scheduled runs through existing admission and authoritative tenant references."""
from __future__ import annotations

import os
from uuid import UUID

from art_sim.api.services import Admit, SimulationService
from art_sim.automation.config import destinations_from_environment
from art_sim.automation.service import AutomationService
from art_sim.automation.store import AutomationStore
from art_sim.billing import EntitlementService, Metric
from art_sim.control_plane import PROFILE_ID, ControlPlaneService
from art_sim.detection import DetectionService, IncidentNotFoundError
from art_sim.domain.exceptions import AuthorizationError, ConfigurationError
from art_sim.platform.sqlite import OperationalStoreError


def stripe_mode() -> str:
    mode = os.getenv("ART_STRIPE_MODE", "off")
    if mode not in {"off", "test", "live"} or mode == "live" and os.getenv("ART_STRIPE_ALLOW_LIVE") != "true":
        raise ConfigurationError("Stripe mode requires explicit supported configuration and live opt-in")
    return mode


def build_automation(
    store: AutomationStore, simulations: SimulationService, scenarios: tuple[str, ...],
    entitlements: EntitlementService | None, detection: DetectionService | None,
    control_plane: ControlPlaneService,
) -> AutomationService:
    async def dispatch(org: str, scenario: str, key: str) -> object:
        profile = await control_plane.store.load(org, "organization", PROFILE_ID)
        if profile is not None and not profile["enabled"]:
            raise AuthorizationError("Organization is disabled")
        admission: Admit | None = None
        if entitlements is not None:
            async def admit(ids: tuple[str, ...]) -> int:
                return await entitlements.consume_many(org, Metric.SIMULATION_RUN, ids)
            admission = admit
        return await simulations.create(scenario, "system:scheduler", key, organization_id=org, admit=admission)

    async def reference(org: str, kind: str, key: UUID, status: str) -> bool:
        if kind == "incident" and detection is not None:
            try:
                return (await detection.get_incident(org, key)).status.value == status
            except IncidentNotFoundError:
                return False
        if kind == "simulation":
            try:
                return (await simulations.get_scoped(key, org)).status.value.lower() == status
            except OperationalStoreError:
                return False
        return False

    return AutomationService(store, dispatch, scenarios=scenarios, destinations=destinations_from_environment(),
                             reference_check=reference)
