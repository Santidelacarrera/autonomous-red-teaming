"""Bounded investigation playbooks using real inventory engines and incident evidence.

These deterministic workers are not LLMs. Their only tools read tenant state,
calculate model-based priorities and append a version-bound investigation record.
There is no shell, network probe, policy editor or infrastructure mutation tool.
"""

from __future__ import annotations

from datetime import UTC, datetime
from time import perf_counter
from typing import Literal, cast
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from art_sim.detection.models import IncidentStatus, SecurityIncident
from art_sim.detection.service import DetectionService, IncidentStateError
from art_sim.detection.store import DetectionConflictError
from art_sim.inventory.service import InventoryService
from art_sim.inventory.workload import AnalysisBusyError, AnalysisWorkload
from art_sim.playbooks.models import (
    InvestigationTool,
    PlaybookRun,
    PlaybookStatus,
    PlaybookStep,
    StepStatus,
)


class PlaybookRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    expected_version: int = Field(strict=True, ge=1)
    playbook_id: Literal["incident-triage", "verification-review"]
    include_attack_paths: bool = Field(default=False, strict=True)


CATALOG = (
    {"playbook_id": "incident-triage", "name": "Evidence and exposure triage", "version": "1.0",
     "description": "Correlate the incident with one inventory snapshot, finding priorities and optional modelled attack paths.",
     "automatic_execution": False},
    {"playbook_id": "verification-review", "name": "Post-change evidence review", "version": "1.0",
     "description": "Review subsequent observations from the same authenticated collector; resolution remains a separate governed decision.",
     "automatic_execution": False},
)


class PlaybookService:
    def __init__(self, detection: DetectionService, inventory: InventoryService) -> None:
        self._detection = detection
        self._inventory = inventory
        self._workload = AnalysisWorkload()

    async def run(self, organization_id: str, incident_id: UUID, request: PlaybookRequest, actor: str) -> SecurityIncident:
        async def investigate() -> SecurityIncident:
            incident = await self._detection.get_incident(organization_id, incident_id)
            if incident.version != request.expected_version:
                raise DetectionConflictError("Incident version changed; reload before investigation")
            if incident.status not in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING):
                raise IncidentStateError("Only active incidents accept investigation")
            started = perf_counter()
            context = await self._inventory.investigation_context(
                organization_id, incident.asset_id,
                include_attack_paths=request.include_attack_paths and request.playbook_id == "incident-triage",
            )
            elapsed = min(3_600_000, (perf_counter() - started) * 1000)
            digest = str(context["inventory_digest"])
            reference = f"inventory:{digest}"
            steps = [PlaybookStep(
                agent_id="agent:asset_intelligence", tool=InvestigationTool.INVENTORY_CONTEXT,
                status=StepStatus.COMPLETED, evidence_refs=(reference, f"asset:{incident.asset_id}"),
                detail="Tenant asset context and content fingerprint loaded from a single inventory snapshot.", duration_ms=elapsed,
            )]
            recommendations: list[str] = []
            partial = False
            if request.playbook_id == "incident-triage":
                priorities = cast(dict[str, object], context["priorities"])
                intel = cast(dict[str, object], priorities["intel"])
                items = cast(list[dict[str, object]], priorities["items"])
                partial = not bool(intel.get("available")) or bool(priorities.get("truncated"))
                steps.append(PlaybookStep(
                    agent_id="agent:risk_analysis", tool=InvestigationTool.FINDING_PRIORITIES,
                    status=StepStatus.COMPLETED,
                    evidence_refs=tuple(f"finding:{item['vulnerability_id']}" for item in items[:20]),
                    detail=f"Ranked {len(items)} asset findings using available CVSS, threat intelligence and path evidence; absent factors stay unknown.",
                    duration_ms=None,
                ))
                if not intel.get("available"):
                    recommendations.append("Load and verify threat-intelligence feeds; EPSS and KEV are currently unknown and were excluded.")
                exposure = context["exposure"]
                available = isinstance(exposure, dict) and exposure.get("available") is True
                steps.append(PlaybookStep(
                    agent_id="agent:attack_path_analysis", tool=InvestigationTool.ATTACK_PATHS,
                    status=StepStatus.COMPLETED if available else StepStatus.BLOCKED if request.include_attack_paths else StepStatus.SKIPPED,
                    evidence_refs=(reference,) if available else (),
                    detail="Attack routes analysed on the same inventory model." if available else "Attack-path analysis was not requested or topology evidence is insufficient; exposure is not assumed absent.",
                    duration_ms=None,
                ))
                partial |= request.include_attack_paths and not available
                recommendations.extend((
                    "Investigate the source observations and affected asset; a deterministic detection does not confirm compromise.",
                    "Review the highest-priority related findings and prepare the smallest reversible correction through an approved change workflow.",
                    "Collect post-change evidence from the same authenticated collector before requesting incident resolution.",
                ))
            else:
                verified = await self._detection.verification_candidates(organization_id, incident_id)
                partial = not bool(verified)
                steps.append(PlaybookStep(
                    agent_id="agent:continuous_monitoring", tool=InvestigationTool.VERIFICATION_EVIDENCE,
                    status=StepStatus.COMPLETED if verified else StepStatus.BLOCKED,
                    evidence_refs=tuple(f"event:{row.event.event_id}" for row in verified[:20]),
                    detail="Source-attested post-change observations passed the incident evidence binding checks; no independent production fix is asserted." if verified else "No valid post-change verification evidence is available; submit a verification observation before resolving.",
                    duration_ms=None,
                ))
                recommendations.append("Use the governed incident resolution operation to validate the collector, asset, control, subject and observation time.")
            steps.append(PlaybookStep(
                agent_id="agent:incident_response", tool=InvestigationTool.RESPONSE_RECOMMENDATIONS,
                status=StepStatus.COMPLETED, evidence_refs=tuple(f"event:{item}" for item in incident.event_ids[:20]),
                detail="An evidence-bound response plan was produced without executing infrastructure changes.", duration_ms=None,
            ))
            run = PlaybookRun(
                playbook_id=request.playbook_id, trigger_incident_id=incident_id, incident_version=incident.version,
                inventory_digest=digest, status=PlaybookStatus.PARTIAL if partial else PlaybookStatus.COMPLETED,
                generated_at=datetime.now(UTC), steps=tuple(steps), recommendations=tuple(recommendations),
            )
            return await self._detection.append_playbook(organization_id, incident_id, request.expected_version, run, actor)

        try:
            return await self._workload.run_async(organization_id, investigate, 45)
        except TimeoutError:
            raise AnalysisBusyError("Investigation playbook exceeded its time budget") from None
