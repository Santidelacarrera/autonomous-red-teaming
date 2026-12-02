"""Direct tests of ``RemediationWorkflow``: publish only what the agent generated."""

from __future__ import annotations

from typing import cast

import pytest

from art_sim.remediation.agent import RemediationAgent
from art_sim.remediation.models import (
    PullRequestReceipt,
    RemediationArtifact,
    RemediationRequest,
)
from art_sim.remediation.ports import PullRequestPublisher
from art_sim.remediation.workflow import RemediationWorkflow

REQUEST = cast(RemediationRequest, object())
ARTIFACT = cast(RemediationArtifact, object())
RECEIPT = cast(PullRequestReceipt, object())


class FakeAgent:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.requests: list[RemediationRequest] = []

    async def generate(self, request: RemediationRequest) -> RemediationArtifact:
        self.requests.append(request)
        if self.error:
            raise self.error
        return ARTIFACT


class FakePublisher(PullRequestPublisher):
    def __init__(self) -> None:
        self.calls: list[tuple[RemediationArtifact, RemediationRequest]] = []

    async def publish(
        self, artifact: RemediationArtifact, request: RemediationRequest
    ) -> PullRequestReceipt:
        self.calls.append((artifact, request))
        return RECEIPT


async def test_publishes_exactly_the_generated_artifact_for_the_same_request() -> None:
    agent, publisher = FakeAgent(), FakePublisher()
    workflow = RemediationWorkflow(cast(RemediationAgent, agent), publisher)
    assert await workflow.create_pull_request(REQUEST) is RECEIPT
    assert agent.requests == [REQUEST] and publisher.calls == [(ARTIFACT, REQUEST)]


async def test_generation_failure_publishes_nothing() -> None:
    agent, publisher = FakeAgent(ValueError("not eligible")), FakePublisher()
    workflow = RemediationWorkflow(cast(RemediationAgent, agent), publisher)
    with pytest.raises(ValueError, match="not eligible"):
        await workflow.create_pull_request(REQUEST)
    assert publisher.calls == []
