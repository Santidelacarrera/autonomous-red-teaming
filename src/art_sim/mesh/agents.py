"""Runtime agent identities, tool allowlists and the mediated message bus.

There is deliberately no tool for approving, editing policy or executing changes: the only
path to a mutation is the orchestrator calling the execution engine, which re-checks policy.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID, uuid4


class Role(StrEnum):
    ORCHESTRATOR = "orchestrator"
    DETECTION = "detection"
    ANALYSIS = "analysis"
    PATCH = "patch"
    VALIDATION = "validation"
    DEFENSE = "defense"
    MONITORING = "monitoring"


class Tool(StrEnum):
    READ_CONFIG = "read_config"
    EVALUATE_RULES = "evaluate_rules"
    PROPOSE_PATCH = "propose_patch"
    RUN_SANDBOX = "run_sandbox"
    REQUEST_EXECUTION = "request_execution"
    REQUEST_ROLLBACK = "request_rollback"


ALLOWLIST: dict[Role, frozenset[Tool]] = {
    Role.ORCHESTRATOR: frozenset(),
    Role.DETECTION: frozenset({Tool.READ_CONFIG, Tool.EVALUATE_RULES}),
    Role.ANALYSIS: frozenset({Tool.READ_CONFIG, Tool.EVALUATE_RULES}),
    Role.PATCH: frozenset({Tool.EVALUATE_RULES, Tool.PROPOSE_PATCH}),
    Role.VALIDATION: frozenset({Tool.RUN_SANDBOX}),
    Role.DEFENSE: frozenset({Tool.REQUEST_EXECUTION}),
    Role.MONITORING: frozenset({Tool.READ_CONFIG, Tool.EVALUATE_RULES, Tool.REQUEST_ROLLBACK}),
}

#: message type -> (sender, recipient) pairs that may exchange it. Anything else is refused.
ROUTES: dict[str, frozenset[tuple[Role, Role]]] = {
    "finding": frozenset({(Role.DETECTION, Role.ANALYSIS)}),
    "analysis": frozenset({(Role.ANALYSIS, Role.PATCH)}),
    "patch": frozenset({(Role.PATCH, Role.VALIDATION)}),
    "validation": frozenset({(Role.VALIDATION, Role.DEFENSE)}),
    "execution_request": frozenset({(Role.DEFENSE, Role.ORCHESTRATOR)}),
    "rollback_request": frozenset({(Role.MONITORING, Role.ORCHESTRATOR)}),
}


class AgentError(Exception):
    """A tool, route, tenant or lifetime rule was violated."""


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    role: Role
    organization_id: str


@dataclass(frozen=True)
class AgentMessage:
    """Payloads carry ids and hashes only; free text from findings never travels as instructions."""

    sender: AgentIdentity
    recipient: AgentIdentity
    type: str
    correlation_id: UUID
    organization_id: str
    evidence_ref: str
    payload: dict[str, str]
    issued_at: datetime
    expires_at: datetime
    message_id: UUID = field(default_factory=uuid4)
    hops: int = 0


class AgentRegistry:
    def __init__(self) -> None:
        self._agents: dict[str, AgentIdentity] = {}

    def register(self, role: Role, organization_id: str) -> AgentIdentity:
        identity = AgentIdentity(f"agent:{role.value}:{organization_id}", role, organization_id)
        self._agents[identity.agent_id] = identity
        return identity

    def require_tool(self, agent: AgentIdentity, tool: Tool) -> None:
        """Raise unless this exact registered identity holds the tool (least privilege)."""
        if self._agents.get(agent.agent_id) != agent:
            raise AgentError("unregistered agent identity")
        if tool not in ALLOWLIST[agent.role]:
            raise AgentError(f"{agent.role.value} may not use {tool.value}")

    def is_registered(self, agent: AgentIdentity) -> bool:
        return self._agents.get(agent.agent_id) == agent


class MessageBus:
    """Queues per recipient; validates route, tenant, lifetime and duplicates on send."""

    def __init__(self, registry: AgentRegistry, *, max_pending: int = 256, max_seen: int = 8192, max_history: int = 2048) -> None:
        if any(type(value) is not int or value < 1 for value in (max_pending, max_seen, max_history)):
            raise ValueError("message bus capacities must be positive integers")
        self._registry = registry
        self._max_pending, self._max_seen, self._max_history = max_pending, max_seen, max_history
        self._queues: dict[str, deque[AgentMessage]] = defaultdict(deque)
        self._seen: dict[UUID, datetime] = {}
        self.log: list[AgentMessage] = []

    def send(self, message: AgentMessage, now: datetime) -> None:
        s, r = message.sender, message.recipient
        if not (self._registry.is_registered(s) and self._registry.is_registered(r)):
            raise AgentError("unregistered sender or recipient")
        if not (s.organization_id == r.organization_id == message.organization_id):
            raise AgentError("cross-organization message refused")
        if (s.role, r.role) not in ROUTES.get(message.type, frozenset()):
            raise AgentError(f"route {s.role.value}->{r.role.value} not permitted for {message.type}")
        try:
            if not message.issued_at <= now < message.expires_at:
                raise AgentError("message expired or not yet valid")
            if message.expires_at - message.issued_at > timedelta(minutes=5):
                raise AgentError("message lifetime exceeds the allowed budget")
        except TypeError as exc:
            raise AgentError("message and receiver clocks must have explicit timezones") from exc
        if type(message.hops) is not int or not 0 <= message.hops <= 8:
            raise AgentError("message hop budget exceeded")
        if len(message.payload) > 32 or any(len(k) > 64 or len(v) > 512 for k, v in message.payload.items()):
            raise AgentError("message payload exceeds its budget")
        self._seen = {key: expiry for key, expiry in self._seen.items() if expiry > now}
        if message.message_id in self._seen:
            raise AgentError("duplicate message")
        queue = self._queues[r.agent_id]
        self._queues[r.agent_id] = deque(item for item in queue if item.expires_at > now)
        if len(self._seen) >= self._max_seen or len(self._queues[r.agent_id]) >= self._max_pending:
            raise AgentError("message bus capacity is occupied; retry after expiry or consumption")
        self._seen[message.message_id] = message.expires_at
        self._queues[r.agent_id].append(message)
        self.log.append(message)
        if len(self.log) > self._max_history:
            del self.log[:-self._max_history]

    def receive(self, agent: AgentIdentity, now: datetime) -> AgentMessage | None:
        """Next unexpired message for this agent; expired ones are dropped, never delivered."""
        if not self._registry.is_registered(agent):
            raise AgentError("unregistered recipient")
        queue = self._queues[agent.agent_id]
        while queue:
            message = queue.popleft()
            if now < message.expires_at:
                return message
        return None
