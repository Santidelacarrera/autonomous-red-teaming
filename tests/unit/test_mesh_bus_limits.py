"""In-process agent messages have bounded lifetimes, hops, queues and diagnostic history."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from art_sim.mesh.agents import (
    AgentError,
    AgentIdentity,
    AgentMessage,
    AgentRegistry,
    MessageBus,
    Role,
)

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)


def setup() -> tuple[AgentRegistry, AgentIdentity, AgentMessage]:
    registry = AgentRegistry()
    sender = registry.register(Role.DETECTION, "acme")
    receiver = registry.register(Role.ANALYSIS, "acme")
    message = AgentMessage(sender, receiver, "finding", uuid4(), "acme", "sha256:evidence", {}, NOW, NOW + timedelta(minutes=1))
    return registry, receiver, message


@pytest.mark.parametrize("changes", [
    {"issued_at": NOW + timedelta(seconds=1)}, {"expires_at": NOW},
    {"expires_at": NOW + timedelta(minutes=6)}, {"hops": 9}, {"hops": True},
    {"payload": {"data": "x" * 513}},
])
def test_invalid_messages_never_enter_the_queue(changes: dict[str, object]) -> None:
    registry, receiver, message = setup()
    bus = MessageBus(registry)
    with pytest.raises(AgentError):
        bus.send(replace(message, **changes), NOW)  # type: ignore[arg-type]
    assert bus.receive(receiver, NOW) is None


def test_queue_and_seen_capacities_fail_closed_and_expired_slots_reopen() -> None:
    registry, receiver, message = setup()
    bus = MessageBus(registry, max_pending=1, max_seen=2, max_history=1)
    bus.send(message, NOW)
    with pytest.raises(AgentError, match="capacity"):
        bus.send(replace(message, message_id=uuid4()), NOW)
    assert bus.receive(receiver, NOW) == message
    second = replace(message, message_id=uuid4())
    bus.send(second, NOW)
    assert len(bus.log) == 1
    assert bus.receive(receiver, NOW) == second
    with pytest.raises(AgentError, match="capacity"):
        bus.send(replace(message, message_id=uuid4()), NOW)
    later = NOW + timedelta(minutes=2)
    bus.send(replace(message, message_id=uuid4(), issued_at=later, expires_at=later + timedelta(minutes=1)), later)


def test_unregistered_recipient_cannot_read_a_registered_queue() -> None:
    registry, _, _ = setup()
    with pytest.raises(AgentError):
        MessageBus(registry).receive(AgentIdentity("forged", Role.ANALYSIS, "acme"), NOW)
