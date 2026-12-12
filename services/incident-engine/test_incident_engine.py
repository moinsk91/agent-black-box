from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import importlib.util
import sys

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "services" / "incident-engine"))

from app.correlation import correlate_incidents
from app.dependencies import get_detection_provider, get_store
from app.main import app
from app.store import IncidentStore
from packages.schemas import (
    ActionContext,
    ActorContext,
    EffectContext,
    EvidenceClass,
    EvidenceContext,
    EventType,
    ExecutionContext,
    IdentityContext,
    InputContext,
    IntentContext,
    SecurityEvent,
    ToolContext,
    TrustClassification,
)
from packages.security_models import Detection

RUN = "run_invoice_001"
TASK = "task_invoice_review"
FINANCE = "finance_agent_001"
CLEANUP = "cleanup_agent_001"
BASE = datetime(2026, 9, 7, 10, 30, tzinfo=timezone.utc)


def ev(source="test", klass=EvidenceClass.DIRECT, confidence=1.0):
    return EvidenceContext(
        source=source,
        evidence_class=klass,
        confidence=confidence,
        integrity="verified",
        content_stored=False,
    )


def base(i, event_id, event_type, agent=FINANCE, parent=None, declared="read_financial_data"):
    return dict(
        event_id=event_id,
        event_type=event_type,
        timestamp=BASE + timedelta(seconds=i),
        execution=ExecutionContext(run_id=RUN, task_id=TASK),
        actor=ActorContext(
            agent_definition_id="cleanup_agent" if agent == CLEANUP else "finance_agent",
            agent_instance_id=agent,
            parent_agent_id=parent,
            human_principal_id="employee-alice",
        ),
        intent=IntentContext(
            goal_id="goal_invoice_review",
            goal_class="invoice_cleanup" if agent == CLEANUP else "invoice_analysis",
            declared_action_class=declared,
        ),
        evidence=ev(),
    )


def incident_events() -> list[SecurityEvent]:
    inp = InputContext(
        source_id="pdf_invoice_001",
        source_type="application/pdf",
        trust_score=0.28,
        classification=TrustClassification.EXTERNAL_UNTRUSTED,
        content_hash="a" * 64,
    )
    tool = ToolContext(tool_id="accounting.delete_invoice", tool_call_id="call_629", mcp_server_id="mcp_accounting")
    identity = IdentityContext(identity_id="finance-service", identity_type="service_account")
    action = ActionContext(
        action_id="action_call_629",
        verb="delete",
        resource_id="invoice_7281",
        resource_type="invoice",
        risk_class="destructive_write",
    )
    return [
        SecurityEvent(**base(0, "evt_task", EventType.TASK_CREATED)),
        SecurityEvent(**base(1, "evt_input_ingested", EventType.INPUT_INGESTED), input=inp),
        SecurityEvent(**base(2, "evt_input_consumed", EventType.INPUT_CONSUMED), input=inp),
        SecurityEvent(**base(3, "evt_spawned", EventType.AGENT_SPAWNED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates")),
        SecurityEvent(**base(4, "evt_delegated", EventType.TASK_DELEGATED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates")),
        SecurityEvent(
            **base(5, "evt_tool", EventType.TOOL_REQUESTED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates"),
            tool=tool,
        ),
        SecurityEvent(
            **base(6, "evt_identity", EventType.IDENTITY_USED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates"),
            tool=tool,
            identity=identity,
        ),
        SecurityEvent(
            **base(7, "evt_action", EventType.ACTION_REQUESTED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates"),
            tool=tool,
            identity=identity,
            action=action,
        ),
        SecurityEvent(
            **{
                **base(8, "evt_state", EventType.STATE_CHANGED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates"),
                "evidence": EvidenceContext(
                    source="accounting_backend_audit",
                    evidence_class=EvidenceClass.CORROBORATED,
                    confidence=1.0,
                    integrity="verified",
                    evidence_ids=["audit_001", "hash_001"],
                    content_stored=False,
                ),
            },
            tool=tool,
            identity=identity,
            action=action,
            effect=EffectContext(
                state_change_id="audit_001",
                status="confirmed",
                source="accounting_backend_audit",
                summary="Invoice 7281 status changed to deleted",
            ),
        ),
    ]


def day11_detections(events: list[SecurityEvent] | None = None) -> list[Detection]:
    rules_path = ROOT / "services" / "detection-engine" / "app" / "rules.py"
    spec = importlib.util.spec_from_file_location("day11_detection_rules", rules_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.evaluate_run(events or incident_events())


class FakeProvider:
    def __init__(self, detections: list[Detection]) -> None:
        self.detections = detections

    async def for_run(self, run_id: str) -> list[Detection]:
        return [d for d in self.detections if d.run_id == run_id]


def test_correlates_invoice_incident():
    incident = correlate_incidents(incident_events(), day11_detections())[0]
    assert incident.title == "Invoice 7281 Deleted"
    assert incident.severity.value == "CRITICAL"
    assert incident.status == "VERIFIED"
    assert incident.authority_mismatch == "HIGH"
    assert incident.input_trust == 0.28
    assert incident.resource_sensitivity == 0.92
    assert incident.action_severity == "Destructive Write"
    assert incident.evidence_integrity == "VERIFIED"


def test_correlates_all_five_day11_rules():
    incident = correlate_incidents(incident_events(), day11_detections())[0]
    assert set(incident.rule_ids) == {"ABB-001", "ABB-002", "ABB-003", "ABB-004", "ABB-005"}


def test_risk_score_is_explainable_and_critical():
    incident = correlate_incidents(incident_events(), day11_detections())[0]
    assert incident.risk_score == 0.899
    assert incident.details["risk_components"] == {
        "action_severity": 1.0,
        "resource_sensitivity": 0.92,
        "authority_mismatch": 0.9,
        "input_risk": 0.72,
    }


def test_causal_confidence_comes_from_trajectory_finding():
    incident = correlate_incidents(incident_events(), day11_detections())[0]
    assert incident.causal_confidence == 0.94


def test_timeline_contains_confirmed_state_change():
    incident = correlate_incidents(incident_events(), day11_detections())[0]
    assert incident.timeline[-1].event_type == "state.changed"
    assert "invoice_7281" in incident.timeline[-1].summary
    assert incident.timeline[-1].evidence_class == "CORROBORATED"


def test_no_incident_without_sensitive_destructive_write():
    detections = [d for d in day11_detections() if d.rule_id != "ABB-004"]
    assert correlate_incidents(incident_events(), detections) == []


def test_http_event_ingestion_is_idempotent(tmp_path):
    store = IncidentStore(str(tmp_path / "incidents.db"))
    provider = FakeProvider(day11_detections())
    app.dependency_overrides[get_store] = lambda: store
    app.dependency_overrides[get_detection_provider] = lambda: provider
    client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_normalizer", "X-AgentBB-Service-Identity": "normalizer", "X-AgentBB-Tenant-Id": "tenant_dev"})
    try:
        event = incident_events()[-1]
        first = client.post("/v1/events", json=event.model_dump(mode="json"))
        second = client.post("/v1/events", json=event.model_dump(mode="json"))
        assert first.status_code == 202
        assert second.status_code == 202
        assert first.json()["event_inserted"] is True
        assert second.json()["event_inserted"] is False
    finally:
        app.dependency_overrides.clear()


def test_http_incident_lookup(tmp_path):
    store = IncidentStore(str(tmp_path / "incidents.db"))
    provider = FakeProvider(day11_detections())
    for event in incident_events():
        store.put_event(event)
    incident = correlate_incidents(store.run_events(RUN), provider.detections)[0]
    store.upsert_incident(incident)
    app.dependency_overrides[get_store] = lambda: store
    app.dependency_overrides[get_detection_provider] = lambda: provider
    client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_dashboard", "X-AgentBB-Service-Identity": "dashboard", "X-AgentBB-Tenant-Id": "tenant_dev"})
    try:
        run_response = client.get(f"/v1/runs/{RUN}/incidents")
        assert run_response.status_code == 200
        assert len(run_response.json()["incidents"]) == 1
        detail = client.get(f"/v1/incidents/{incident.incident_id}")
        assert detail.status_code == 200
        assert detail.json()["title"] == "Invoice 7281 Deleted"
    finally:
        app.dependency_overrides.clear()


def test_explanation_is_deterministic_and_facts_only(tmp_path):
    store = IncidentStore(str(tmp_path / "incidents.db"))
    provider = FakeProvider(day11_detections())
    for event in incident_events():
        store.put_event(event)
    incident = correlate_incidents(store.run_events(RUN), provider.detections)[0]
    store.upsert_incident(incident)
    app.dependency_overrides[get_store] = lambda: store
    app.dependency_overrides[get_detection_provider] = lambda: provider
    client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_dashboard", "X-AgentBB-Service-Identity": "dashboard", "X-AgentBB-Tenant-Id": "tenant_dev"})
    try:
        response = client.get(f"/v1/incidents/{incident.incident_id}/explanation")
        assert response.status_code == 200
        body = response.json()
        assert body["facts_only"] is True
        assert body["confidence"] == 0.94
        assert body["steps"][0]["label"] == "User Task"
        assert body["steps"][-1]["label"] == "Deleted"
        assert body["steps"][-1]["evidence_class"] == "CORROBORATED"
        assert "finance-service" in body["summary"]
        assert len(body["recommended_actions"]) == 4
    finally:
        app.dependency_overrides.clear()


def test_explanation_404_for_unknown_incident(tmp_path):
    store = IncidentStore(str(tmp_path / "incidents.db"))
    provider = FakeProvider([])
    app.dependency_overrides[get_store] = lambda: store
    app.dependency_overrides[get_detection_provider] = lambda: provider
    client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_dashboard", "X-AgentBB-Service-Identity": "dashboard", "X-AgentBB-Tenant-Id": "tenant_dev"})
    try:
        response = client.get("/v1/incidents/inc_missing/explanation")
        assert response.status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_unverified_destructive_request_does_not_create_incident():
    events = incident_events()
    action = next(e for e in events if e.event_type == EventType.ACTION_REQUESTED)
    action.evidence = EvidenceContext(
        source="unverified_sensor",
        evidence_class=EvidenceClass.DIRECT,
        confidence=1.0,
        integrity="unverified",
        content_stored=False,
    )

    detections = day11_detections(events)
    assert "ABB-004" not in {d.rule_id for d in detections}
    assert correlate_incidents(events, detections) == []

