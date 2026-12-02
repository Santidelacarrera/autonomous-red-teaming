"""Deployment docs must describe the shipped worker entry point, not the stale 'nothing exists' contract."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_deployment_and_readme_document_the_worker_entry_point() -> None:
    assert "art_sim.worker.serve" in _read("docs/deployment.md")
    assert "art_sim.worker.serve" in _read("README.md")


def test_deployment_doc_has_no_stale_missing_adapter_claims() -> None:
    text = " ".join(_read("docs/deployment.md").split())
    assert "does not contain concrete broker" not in text
    assert "implement/certify `ServerOperationalStore`" not in text
    assert "implement one `BrokerTransport`" not in text
    assert "ART_WORKER_CHECKPOINT_DB" in text and "ART_BROKER_QUEUE" in text


def test_worker_docs_no_longer_claim_no_broker_is_connected() -> None:
    assert "no broker, cloud queue" not in " ".join(_read("docs/worker.md").split())
    assert "does not connect to any of them" not in " ".join(_read("docs/distributed-execution.md").split())
