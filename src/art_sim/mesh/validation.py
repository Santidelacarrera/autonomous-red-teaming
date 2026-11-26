"""Patch Validation Engine: proves a patch in a disposable copy, never on the live asset."""

from __future__ import annotations

import re
from copy import deepcopy
from datetime import datetime

from art_sim.mesh.models import (
    Config,
    PatchArtifact,
    Rule,
    ValidationRun,
    ValidationStatus,
)

_SECRET = re.compile(r"AKIA[0-9A-Z]{16}|-----BEGIN|(?i:password|secret|token)\s*[=:]")


def violations(rules: dict[str, Rule], config: Config) -> frozenset[str]:
    return frozenset(r.rule_id for r in rules.values() if r.violated(config))


class ValidationEngine:
    SANDBOX = "sandbox:in-memory-copy"

    def validate(
        self,
        artifact: PatchArtifact,
        rules: dict[str, Rule],
        live_config: Config,
        validated_by: str,
        now: datetime,
    ) -> ValidationRun:
        """PASSED only if every check holds; BLOCKED on integrity, INCONCLUSIVE if unreproducible."""

        def run(status: ValidationStatus, checks: dict[str, bool]) -> ValidationRun:
            return ValidationRun(
                artifact_sha256=artifact.sha256,
                status=status,
                checks=checks,
                environment=self.SANDBOX,
                validated_by=validated_by,
                validated_at=now,
            )

        if not artifact.intact():
            return run(ValidationStatus.BLOCKED, {"artifact_integrity": False})
        rule = rules.get(artifact.rule_id)
        if rule is None:
            return run(ValidationStatus.BLOCKED, {"artifact_integrity": True, "known_rule": False})
        before = violations(rules, live_config)
        if rule.rule_id not in before:
            return run(ValidationStatus.INCONCLUSIVE, {"artifact_integrity": True, "finding_reproduced": False})

        sandbox = deepcopy(live_config)
        applies = True
        for change in artifact.changes:
            if change.key not in sandbox or sandbox[change.key] != change.expected_old:
                applies = False
                break
            sandbox[change.key] = change.new_value
        after = violations(rules, sandbox) if applies else before
        checks = {
            "artifact_integrity": True,
            "finding_reproduced": True,
            "applies_cleanly": applies,
            "finding_fixed": applies and rule.rule_id not in after,
            "no_new_violations": applies and after <= before,
            "no_secrets": not any(_SECRET.search(f"{c.new_value}") for c in artifact.changes)
            and not _SECRET.search(artifact.rationale),
        }
        return run(ValidationStatus.PASSED if all(checks.values()) else ValidationStatus.FAILED, checks)
