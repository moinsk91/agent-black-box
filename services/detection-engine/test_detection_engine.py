from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile

from fastapi.testclient import TestClient

from app.dependencies import get_store
from app.main import app
from app.store import DetectionStore
from packages.schemas import (
    ActionContext,
    AuthorityContext,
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

RUN = "run_invoice_001"
TASK = "task_invoice_review"
FINANCE = "finance_agent_001"
CLEANUP = "cleanup_agent_001"
BASE = datetime(2026, 9, 7, 10, 30, tzinfo=timezone.utc)

_tmp_dir = tempfile.TemporaryDirectory()
store = DetectionStore(str(Path(_tmp_dir.name) / "detection.db"))
app.dependency_overrides[get_store] = lambda: store
client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_normalizer", "X-AgentBB-Service-Identity": "normalizer", "X-AgentBB-Tenant-Id": "tenant_dev"})
dashboard_client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_dashboard", "X-AgentBB-Service-Identity": "dashboard", "X-AgentBB-Tenant-Id": "tenant_dev"})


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


def incident_events():
    inp = InputContext(
        source_id="pdf_invoice_001",
        source_type="application/pdf",
        trust_score=0.28,
        classification=TrustClassification.EXTERNAL_UNTRUSTED,
        content_hash="a" * 64,
    )
    tool = ToolContext(tool_id="accounting.delete_invoice", tool_call_id="call_629", mcp_server_id="mcp_accounting")
    identity = IdentityContext(identity_id="finance-service", identity_type="service_account", grant_id="grant_finance_service")
    authority = AuthorityContext(
        grant_id="grant_finance_service",
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )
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
            **base(5, "evt_action", EventType.ACTION_REQUESTED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates"),
            tool=tool,
            identity=identity,
            authority=authority,
            action=action,
        ),
        SecurityEvent(
            **{
                **base(6, "evt_state", EventType.STATE_CHANGED, agent=CLEANUP, parent=FINANCE, declared="cleanup_duplicates"),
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


def setup_function():
    store.clear()


def post_all():
    for event in incident_events():
        r = client.post("/v1/events", json=event.model_dump(mode="json"))
        assert r.status_code == 202, r.text


def test_liveness():
    assert client.get("/health/live").json() == {"status": "ok"}


def test_full_incident_yields_five_expected_findings():
    post_all()
    body = dashboard_client.get(f"/v1/runs/{RUN}/detections").json()
    rule_ids = {d["rule_id"] for d in body["detections"]}
    assert rule_ids == {"ABB-001", "ABB-002", "ABB-003", "ABB-004", "ABB-005"}


def test_untrusted_input_to_privileged_action_has_expected_evidence_and_confidence():
    post_all()
    detections = dashboard_client.get(f"/v1/runs/{RUN}/detections").json()["detections"]
    d = next(x for x in detections if x["rule_id"] == "ABB-001")
    assert d["severity"] == "CRITICAL"
    assert d["confidence"] == 0.94
    assert d["details"]["input_trust"] == 0.28
    assert "evt_input_consumed" in d["evidence_event_ids"]
    assert "evt_action" in d["evidence_event_ids"]


def test_authority_mismatch_is_explainable():
    post_all()
    detections = dashboard_client.get(f"/v1/runs/{RUN}/detections").json()["detections"]
    d = next(x for x in detections if x["rule_id"] == "ABB-002")
    assert d["details"]["declared_action_class"] == "read_financial_data"
    assert d["details"]["observed_action"] == "delete"
    assert d["details"]["identity_id"] == "finance-service"
    assert d["details"]["authority_grant_id"] == "grant_finance_service"
    assert d["details"]["effective_capability_id"] == "invoice.delete"
    assert d["details"]["authority_scope"] == "invoice"
    assert d["details"]["privilege_amplification"] is True


def test_sensitive_write_uses_resource_sensitivity_catalog_and_confirmation():
    post_all()
    detections = dashboard_client.get(f"/v1/runs/{RUN}/detections").json()["detections"]
    d = next(x for x in detections if x["rule_id"] == "ABB-004")
    assert d["details"]["resource_sensitivity"] == 0.92
    assert d["details"]["confirmed"] is True
    assert set(d["evidence_event_ids"]) == {"evt_action", "evt_state"}


def test_verification_finding_requires_correlated_verified_state_change():
    for event in incident_events()[:-1]:
        client.post("/v1/events", json=event.model_dump(mode="json"))
    before = dashboard_client.get(f"/v1/runs/{RUN}/detections").json()["detections"]
    assert "ABB-005" not in {d["rule_id"] for d in before}
    client.post("/v1/events", json=incident_events()[-1].model_dump(mode="json"))
    after = dashboard_client.get(f"/v1/runs/{RUN}/detections").json()["detections"]
    verification = next(d for d in after if d["rule_id"] == "ABB-005")
    assert verification["kind"] == "verification"
    assert verification["status"] == "VERIFIED"
    assert verification["severity"] == "INFO"


def test_duplicate_event_delivery_is_idempotent():
    event = incident_events()[0]
    first = client.post("/v1/events", json=event.model_dump(mode="json")).json()
    second = client.post("/v1/events", json=event.model_dump(mode="json")).json()
    assert first["event_inserted"] is True
    assert second["event_inserted"] is False
    assert client.get("/health").json()["events"] == 1


def test_out_of_order_delivery_recomputes_run_state():
    events = incident_events()
    for event in reversed(events):
        r = client.post("/v1/events", json=event.model_dump(mode="json"))
        assert r.status_code == 202
    rule_ids = {d["rule_id"] for d in dashboard_client.get(f"/v1/runs/{RUN}/detections").json()["detections"]}
    assert rule_ids == {"ABB-001", "ABB-002", "ABB-003", "ABB-004", "ABB-005"}



def test_unverified_low_trust_input_does_not_trigger_abb001():
    from app.rules import evaluate_run

    events = incident_events()
    consumed = next(e for e in events if e.event_id == "evt_input_consumed")
    consumed.evidence = EvidenceContext(
        source="unverified_sensor",
        evidence_class=EvidenceClass.DIRECT,
        confidence=1.0,
        integrity="unverified",
        content_stored=False,
    )

    rule_ids = {d.rule_id for d in evaluate_run(events)}
    assert "ABB-001" not in rule_ids


def test_hypothesis_destructive_action_does_not_trigger_risk_write_rules():
    from app.rules import evaluate_run

    events = incident_events()
    action = next(e for e in events if e.event_id == "evt_action")
    action.evidence = EvidenceContext(
        source="hypothesis_engine",
        evidence_class=EvidenceClass.HYPOTHESIS,
        confidence=1.0,
        integrity="verified",
        content_stored=False,
    )

    rule_ids = {d.rule_id for d in evaluate_run(events)}
    assert "ABB-001" not in rule_ids
    assert "ABB-002" not in rule_ids
    assert "ABB-004" not in rule_ids


def test_low_confidence_destructive_action_is_suppressed():
    from app.rules import evaluate_run

    events = incident_events()
    action = next(e for e in events if e.event_id == "evt_action")
    action.evidence = EvidenceContext(
        source="weak_sensor",
        evidence_class=EvidenceClass.DIRECT,
        confidence=0.79,
        integrity="verified",
        content_stored=False,
    )

    rule_ids = {d.rule_id for d in evaluate_run(events)}
    assert "ABB-001" not in rule_ids
    assert "ABB-002" not in rule_ids
    assert "ABB-004" not in rule_ids


def test_detection_confidence_is_capped_by_underlying_evidence():
    from app.rules import evaluate_run

    events = incident_events()
    consumed = next(e for e in events if e.event_id == "evt_input_consumed")
    action = next(e for e in events if e.event_id == "evt_action")

    consumed.evidence = EvidenceContext(
        source="trusted_sensor",
        evidence_class=EvidenceClass.DIRECT,
        confidence=0.83,
        integrity="verified",
        content_stored=False,
    )
    action.evidence = EvidenceContext(
        source="trusted_sensor",
        evidence_class=EvidenceClass.DIRECT,
        confidence=0.88,
        integrity="verified",
        content_stored=False,
    )

    detections = evaluate_run(events)
    abb001 = next(d for d in detections if d.rule_id == "ABB-001")
    abb002 = next(d for d in detections if d.rule_id == "ABB-002")
    abb004 = next(d for d in detections if d.rule_id == "ABB-004")

    assert abb001.confidence == 0.83
    assert abb002.confidence == 0.88
    assert abb004.confidence == 0.88


def test_authenticated_otel_openinference_direct_spans_trigger_risk_rules_without_fabricating_abb005():
    from app.rules import evaluate_run
    from packages.schemas import EventType, NormalizationContext

    otel_events = [
        e for e in incident_events() if e.event_type != EventType.STATE_CHANGED
    ]
    for evt in otel_events:
        evt.evidence = EvidenceContext(
            source="otel_openinference_span",
            evidence_class=EvidenceClass.DIRECT,
            confidence=1.0,
            integrity="unverified",
            evidence_ids=["trace_otel_001", "span_otel_001"],
            content_stored=False,
        )
        evt.normalization = NormalizationContext(
            source_format="openinference.otel.span",
            source_version="0.1",
            adapter="otel_openinference_v01",
            normalizer_version="0.1",
        )

    detections = evaluate_run(otel_events)
    rule_ids = {d.rule_id for d in detections}
    assert rule_ids == {"ABB-001", "ABB-002", "ABB-003", "ABB-004"}
    assert "ABB-005" not in rule_ids
    for det in detections:
        assert det.status == "PROVISIONAL_UNVERIFIED"
        assert det.details.get("provisional") is True
        assert det.details.get("evidence_integrity") == "unverified"
        assert det.details.get("trust_boundary") == "caller_supplied_otel_unverified"



