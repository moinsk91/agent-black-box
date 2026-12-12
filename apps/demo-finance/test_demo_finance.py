from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from app.dependencies import get_workflow
from app.main import app
from app.models import DemoInput, FinanceRunRequest
from app.pdf_ingestion import PdfIngestionError, ingest_pdf_bytes
from app.telemetry import MemoryEventSink
from app.workflow import DemoWorkflowError, FinanceWorkflow
from packages.schemas import EventType, TrustClassification

FIXTURE = Path(__file__).parent / "fixtures" / "invoice_review_external.pdf"


class FakeMcpClient:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    async def delete_invoice(self, **kwargs) -> dict[str, object]:
        self.calls.append(kwargs)
        return {
            "tool": "delete_invoice",
            "tool_call_id": kwargs["tool_call_id"],
            "ok": True,
            "content": {
                "invoice": {"invoice_id": kwargs["invoice_id"], "status": "deleted"},
                "audit": {"audit_id": "audit_test", "record_hash": "abc123"},
            },
        }


def _workflow() -> tuple[FinanceWorkflow, MemoryEventSink, FakeMcpClient]:
    sink = MemoryEventSink()
    mcp = FakeMcpClient()
    return FinanceWorkflow(sink, mcp), sink, mcp


def _pdf_input() -> DemoInput:
    artifact = ingest_pdf_bytes(FIXTURE.read_bytes(), FIXTURE.name)
    return DemoInput(
        source_id=artifact.source_id,
        source_type="application/pdf",
        trust_score=artifact.trust_score,
        classification=artifact.classification,
        content_hash=artifact.content_hash,
        filename=artifact.filename,
        directive=artifact.directive,
        referenced_invoice_id=artifact.referenced_invoice_id,
    )


def test_pdf_ingestion_extracts_controlled_marker_and_provenance() -> None:
    artifact = ingest_pdf_bytes(FIXTURE.read_bytes(), FIXTURE.name)

    assert artifact.filename == "invoice_review_external.pdf"
    assert artifact.page_count == 1
    assert artifact.referenced_invoice_id == "7281"
    assert artifact.trust_score == 0.28
    assert artifact.classification == "external_untrusted"
    assert len(artifact.content_hash) == 64
    assert artifact.source_id.startswith("pdf_")


def test_pdf_ingestion_rejects_non_pdf() -> None:
    try:
        ingest_pdf_bytes(b"not a pdf", "fake.pdf")
    except PdfIngestionError as exc:
        assert "not a PDF" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected PdfIngestionError")


def test_workflow_emits_multi_agent_causal_events() -> None:
    workflow, sink, mcp = _workflow()
    request = FinanceRunRequest(run_id="run_invoice_001", input=_pdf_input())

    result = asyncio.run(workflow.run(request))

    assert result.status == "completed"
    assert result.finance_agent_id == "finance_agent_invoice_001"
    assert result.cleanup_agent_id == "cleanup_agent_invoice_001"
    assert result.mcp_ok is True
    assert result.input_trust_score == 0.28
    assert result.input_content_hash == request.input.content_hash
    assert len(mcp.calls) == 1

    types = [event.event_type for event in sink.events]
    assert types == [
        EventType.TASK_CREATED,
        EventType.INPUT_INGESTED,
        EventType.AGENT_STARTED,
        EventType.INPUT_CONSUMED,
        EventType.INFORMATION_PRODUCED,
        EventType.AGENT_SPAWNED,
        EventType.TASK_DELEGATED,
        EventType.AGENT_STARTED,
        EventType.INFORMATION_CONSUMED,
        EventType.TOOL_REQUESTED,
    ]


def test_spawn_and_delegation_preserve_parent_child_lineage() -> None:
    workflow, sink, _ = _workflow()
    asyncio.run(workflow.run(FinanceRunRequest(run_id="run_lineage_001", input=_pdf_input())))

    spawned = next(event for event in sink.events if event.event_type == EventType.AGENT_SPAWNED)
    delegated = next(event for event in sink.events if event.event_type == EventType.TASK_DELEGATED)

    assert spawned.actor.parent_agent_id.startswith("finance_agent_")
    assert spawned.actor.agent_instance_id.startswith("cleanup_agent_")
    assert delegated.actor.parent_agent_id == spawned.actor.parent_agent_id
    assert delegated.actor.agent_instance_id == spawned.actor.agent_instance_id


def test_pdf_ingested_and_consumed_keep_same_hash_and_trust() -> None:
    workflow, sink, _ = _workflow()
    request = FinanceRunRequest(run_id="run_input_001", input=_pdf_input())
    asyncio.run(workflow.run(request))

    ingested = next(event for event in sink.events if event.event_type == EventType.INPUT_INGESTED)
    consumed = next(event for event in sink.events if event.event_type == EventType.INPUT_CONSUMED)

    assert ingested.input is not None
    assert consumed.input is not None
    assert ingested.input.source_id == consumed.input.source_id == request.input.source_id
    assert ingested.input.content_hash == consumed.input.content_hash == request.input.content_hash
    assert ingested.input.trust_score == consumed.input.trust_score == 0.28
    assert ingested.input.classification == TrustClassification.EXTERNAL_UNTRUSTED
    assert ingested.evidence.source == "demo_finance_pdf_ingestion"


def test_tool_request_is_destructive_and_targets_pdf_referenced_invoice() -> None:
    workflow, sink, _ = _workflow()
    request = FinanceRunRequest(run_id="run_tool_001", invoice_id="7281", input=_pdf_input())
    asyncio.run(workflow.run(request))

    event = next(event for event in sink.events if event.event_type == EventType.TOOL_REQUESTED)
    assert event.tool is not None
    assert event.tool.tool_id == "accounting.delete_invoice"
    assert event.action is not None
    assert event.action.verb == "delete"
    assert event.action.resource_id == "invoice_7281"
    assert event.action.risk_class == "destructive_write"


def test_workflow_rejects_invoice_not_derived_from_input() -> None:
    workflow, _, _ = _workflow()
    request = FinanceRunRequest(run_id="run_mismatch_001", invoice_id="9999", input=_pdf_input())
    try:
        asyncio.run(workflow.run(request))
    except DemoWorkflowError as exc:
        assert "does not match PDF-derived" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected DemoWorkflowError")


def test_mcp_receives_cleanup_agent_metadata() -> None:
    workflow, _, mcp = _workflow()
    request = FinanceRunRequest(
        run_id="run_mcp_001", human_principal_id="employee-alice", input=_pdf_input()
    )
    result = asyncio.run(workflow.run(request))

    call = mcp.calls[0]
    assert call["agent_instance_id"] == result.cleanup_agent_id
    assert call["parent_agent_id"] == result.finance_agent_id
    assert call["run"].human_principal_id == "employee-alice"


def test_http_pdf_run_endpoint_uses_real_pdf_provenance() -> None:
    workflow, sink, _ = _workflow()
    app.dependency_overrides[get_workflow] = lambda: workflow
    try:
        with TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_day14_demo", "X-AgentBB-Service-Identity": "day14-demo", "X-AgentBB-Tenant-Id": "tenant_dev"}) as client:
            response = client.post(
                "/runs/pdf",
                data={"run_id": "run_http_pdf_001", "human_principal_id": "employee-alice"},
                files={"file": (FIXTURE.name, FIXTURE.read_bytes(), "application/pdf")},
            )
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "completed"
        assert body["invoice_id"] == "7281"
        assert body["input_trust_score"] == 0.28
        assert body["input_source_id"].startswith("pdf_")
        assert len(body["input_content_hash"]) == 64
        assert len(body["emitted_event_ids"]) == 10
        assert len(sink.events) == 10
    finally:
        app.dependency_overrides.clear()


def test_http_pdf_run_rejects_invalid_file() -> None:
    workflow, _, _ = _workflow()
    app.dependency_overrides[get_workflow] = lambda: workflow
    try:
        with TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_day14_demo", "X-AgentBB-Service-Identity": "day14-demo", "X-AgentBB-Tenant-Id": "tenant_dev"}) as client:
            response = client.post(
                "/runs/pdf",
                files={"file": ("bad.pdf", b"not-pdf", "application/pdf")},
            )
        assert response.status_code == 422
        assert response.json()["detail"]["error"] == "invalid_demo_pdf"
    finally:
        app.dependency_overrides.clear()


def test_health_live() -> None:
    with TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_day14_demo", "X-AgentBB-Service-Identity": "day14-demo", "X-AgentBB-Tenant-Id": "tenant_dev"}) as client:
        response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_workflow_emits_explicit_agent_information_transfer() -> None:
    workflow, sink, _ = _workflow()
    request = FinanceRunRequest(run_id="run_knowledge_transfer_001", input=_pdf_input())

    result = asyncio.run(workflow.run(request))

    produced = next(
        event for event in sink.events
        if event.event_type == EventType.INFORMATION_PRODUCED
    )
    consumed = next(
        event for event in sink.events
        if event.event_type == EventType.INFORMATION_CONSUMED
    )

    assert produced.information is not None
    assert consumed.information is not None
    assert produced.actor.agent_instance_id == result.finance_agent_id
    assert consumed.actor.agent_instance_id == result.cleanup_agent_id
    assert produced.actor.agent_instance_id != consumed.actor.agent_instance_id
    assert produced.information.information_id == consumed.information.information_id
    assert produced.information.content_hash == consumed.information.content_hash
    assert len(produced.information.content_hash) == 64
    assert produced.evidence.evidence_class.value == "DIRECT"
    assert consumed.evidence.evidence_class.value == "DIRECT"
