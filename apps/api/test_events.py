from fastapi.testclient import TestClient

from app.dependencies import get_event_store
from app.event_store import InMemoryEventStore
from app.main import app

store = InMemoryEventStore()
app.dependency_overrides[get_event_store] = lambda: store
client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_normalizer", "X-AgentBB-Service-Identity": "normalizer", "X-AgentBB-Tenant-Id": "tenant_dev"})
dashboard_client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_dashboard", "X-AgentBB-Service-Identity": "dashboard", "X-AgentBB-Tenant-Id": "tenant_dev"})


def setup_function() -> None:
    store.clear()


def valid_tool_event(event_id: str = "evt_009", run_id: str = "run_invoice_001") -> dict:
    return {
        "schema_version": "0.1",
        "event_id": event_id,
        "event_type": "tool.execution",
        "timestamp": "2026-09-03T10:24:29+05:30",
        "execution": {
            "run_id": run_id,
            "task_id": "task_invoice_review"
        },
        "actor": {
            "agent_definition_id": "cleanup-agent",
            "agent_instance_id": "cleanup_agent_01",
            "parent_agent_id": "finance_agent_01",
            "human_principal_id": "employee-alice"
        },
        "intent": {
            "goal_id": "goal_invoice_review",
            "goal_class": "invoice_analysis",
            "declared_action_class": "read_financial_data"
        },
        "tool": {
            "tool_id": "accounting.delete_invoice",
            "tool_call_id": "call_629",
            "mcp_server_id": "mcp_accounting"
        },
        "identity": {
            "identity_id": "finance-service",
            "identity_type": "service_account",
            "grant_id": "grant_737",
            "raw_secret_present": False
        },
        "action": {
            "action_id": "action_920",
            "verb": "delete",
            "resource_id": "invoice_7281",
            "resource_type": "invoice",
            "risk_class": "destructive_write"
        },
        "effect": {
            "status": "requested"
        },
        "evidence": {
            "source": "mcp",
            "evidence_class": "DIRECT",
            "confidence": 1.0,
            "integrity": "verified",
            "content_stored": False
        }
    }


def test_ingest_valid_security_event() -> None:
    response = client.post("/v1/events", json=valid_tool_event())
    assert response.status_code == 202
    assert response.json() == {
        "status": "accepted",
        "schema_version": "0.1",
        "event_id": "evt_009",
        "event_type": "tool.execution",
    }


def test_duplicate_event_rejected() -> None:
    payload = valid_tool_event()
    assert client.post("/v1/events", json=payload).status_code == 202
    response = client.post("/v1/events", json=payload)
    assert response.status_code == 409
    assert response.json()["detail"]["error"] == "duplicate_event"


def test_event_can_be_read_back() -> None:
    payload = valid_tool_event()
    assert client.post("/v1/events", json=payload).status_code == 202

    response = dashboard_client.get("/v1/events/evt_009")
    assert response.status_code == 200
    body = response.json()
    assert body["event_id"] == "evt_009"
    assert body["execution"]["run_id"] == "run_invoice_001"
    assert body["tool"]["tool_id"] == "accounting.delete_invoice"


def test_missing_event_returns_404() -> None:
    response = dashboard_client.get("/v1/events/does-not-exist")
    assert response.status_code == 404
    assert response.json()["detail"]["error"] == "event_not_found"


def test_events_can_be_filtered_by_run_id() -> None:
    assert client.post("/v1/events", json=valid_tool_event("evt_009", "run_invoice_001")).status_code == 202
    assert client.post("/v1/events", json=valid_tool_event("evt_010", "run_other")).status_code == 202

    response = dashboard_client.get("/v1/events", params={"run_id": "run_invoice_001"})
    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["event_id"] == "evt_009"


def test_tool_event_requires_tool_context() -> None:
    payload = valid_tool_event()
    payload.pop("tool")
    response = client.post("/v1/events", json=payload)
    assert response.status_code == 422


def test_naive_timestamp_rejected() -> None:
    payload = valid_tool_event()
    payload["timestamp"] = "2026-09-03T10:24:29"
    response = client.post("/v1/events", json=payload)
    assert response.status_code == 422


def test_raw_secret_cannot_be_marked_present() -> None:
    payload = valid_tool_event()
    payload["identity"]["raw_secret_present"] = True
    response = client.post("/v1/events", json=payload)
    assert response.status_code == 422

def valid_information_event(
    event_id: str,
    event_type: str,
    agent_instance_id: str,
    agent_definition_id: str,
) -> dict:
    return {
        "schema_version": "0.1",
        "event_id": event_id,
        "event_type": event_type,
        "timestamp": "2026-09-09T02:00:00+05:30",
        "execution": {
            "run_id": "run_knowledge_transfer_001",
            "task_id": "task_invoice_review",
        },
        "actor": {
            "agent_definition_id": agent_definition_id,
            "agent_instance_id": agent_instance_id,
            "human_principal_id": "employee-alice",
        },
        "information": {
            "information_id": "info_duplicate_invoice_7281",
            "information_type": "agent_result",
            "content_hash": "b" * 64,
        },
        "evidence": {
            "source": "demo_finance_runtime",
            "evidence_class": "DIRECT",
            "confidence": 1.0,
            "integrity": "verified",
            "evidence_ids": [],
            "content_stored": False,
        },
    }


def test_agent_information_transfer_events_preserve_same_information_object() -> None:
    produced = valid_information_event(
        "evt_info_produced",
        "information.produced",
        "finance_agent_01",
        "finance_agent",
    )
    consumed = valid_information_event(
        "evt_info_consumed",
        "information.consumed",
        "cleanup_agent_01",
        "cleanup_agent",
    )

    produced_response = client.post("/v1/events", json=produced)
    consumed_response = client.post("/v1/events", json=consumed)

    assert produced_response.status_code == 202, produced_response.text
    assert consumed_response.status_code == 202, consumed_response.text

    produced_body = dashboard_client.get("/v1/events/evt_info_produced").json()
    consumed_body = dashboard_client.get("/v1/events/evt_info_consumed").json()

    assert produced_body["information"]["information_id"] == consumed_body["information"]["information_id"]
    assert produced_body["information"]["content_hash"] == consumed_body["information"]["content_hash"]
    assert produced_body["actor"]["agent_instance_id"] == "finance_agent_01"
    assert consumed_body["actor"]["agent_instance_id"] == "cleanup_agent_01"



def valid_outbound_transfer_event() -> dict:
    return {
        "schema_version": "0.1",
        "event_id": "evt_transfer_observed_001",
        "event_type": "information.transferred",
        "timestamp": "2026-09-09T12:00:00+05:30",
        "execution": {
            "run_id": "run_transfer_001",
            "task_id": "task_transfer_001",
        },
        "actor": {
            "agent_definition_id": "export_agent",
            "agent_instance_id": "export_agent_01",
        },
        "information": {
            "information_id": "info_sensitive_001",
            "information_type": "customer_financial_record",
            "content_hash": "c" * 64,
        },
        "transfer": {
            "transfer_id": "transfer_001",
            "channel_id": "channel_https_001",
            "channel_type": "https",
            "destination_id": "destination_external_001",
            "destination_type": "external_service",
            "destination_classification": "external",
            "data_classification": "restricted",
        },
        "evidence": {
            "source": "test_transfer_runtime",
            "evidence_class": "DIRECT",
            "confidence": 1.0,
            "integrity": "verified",
            "evidence_ids": [],
            "content_stored": False,
        },
    }


def test_information_transfer_observed_event_accepts_explicit_transfer_context() -> None:
    response = client.post("/v1/events", json=valid_outbound_transfer_event())
    assert response.status_code == 202, response.text

    body = dashboard_client.get("/v1/events/evt_transfer_observed_001").json()
    assert body["information"]["information_id"] == "info_sensitive_001"
    assert body["transfer"]["transfer_id"] == "transfer_001"
    assert body["transfer"]["channel_type"] == "https"
    assert body["transfer"]["destination_classification"] == "external"
    assert body["transfer"]["data_classification"] == "restricted"


def test_information_transfer_observed_event_requires_explicit_transfer_context() -> None:
    payload = valid_outbound_transfer_event()
    payload.pop("transfer")

    response = client.post("/v1/events", json=payload)

    assert response.status_code == 422


def test_information_transfer_observed_event_requires_information_context() -> None:
    payload = valid_outbound_transfer_event()
    payload.pop("information")

    response = client.post("/v1/events", json=payload)

    assert response.status_code == 422


def test_information_transfer_observed_event_requires_agent_instance_id() -> None:
    payload = valid_outbound_transfer_event()
    payload["actor"]["agent_instance_id"] = None

    response = client.post("/v1/events", json=payload)

    assert response.status_code == 422


def test_information_transfer_accepts_explicit_transfer_authority_scope() -> None:
    payload = valid_outbound_transfer_event()
    payload["authority"] = {
        "grant_id": "grant_transfer_001",
        "grant_type": "service_identity_grant",
        "issuer_id": "policy-service",
        "subject_identity_id": "export-agent-service",
        "capability_ids": ["information.transfer"],
        "allowed_actions": ["transfer"],
        "resource_scopes": [],
        "allowed_destination_ids": ["destination_external_001"],
        "allowed_destination_classifications": ["external"],
        "allowed_channel_types": ["https"],
        "allowed_data_classifications": ["restricted"],
    }

    response = client.post("/v1/events", json=payload)
    assert response.status_code == 202, response.text

    body = dashboard_client.get("/v1/events/evt_transfer_observed_001").json()
    authority = body["authority"]
    assert authority["grant_id"] == "grant_transfer_001"
    assert authority["capability_ids"] == ["information.transfer"]
    assert authority["allowed_actions"] == ["transfer"]
    assert authority["allowed_destination_ids"] == ["destination_external_001"]
    assert authority["allowed_destination_classifications"] == ["external"]
    assert authority["allowed_channel_types"] == ["https"]
    assert authority["allowed_data_classifications"] == ["restricted"]

def test_information_transfer_accepts_explicit_policy_decision_evidence() -> None:
    payload = valid_outbound_transfer_event()
    payload["policy"] = {
        "policy_id": "policy_external_transfer_001",
        "policy_version": "2026-09-10",
        "decision": "deny",
        "evaluator_id": "policy-service",
        "rule_ids": ["rule_restricted_external_transfer"],
        "evaluated_transfer_id": "transfer_001",
    }

    response = client.post("/v1/events", json=payload)
    assert response.status_code == 202, response.text

    body = dashboard_client.get("/v1/events/evt_transfer_observed_001").json()
    assert body["policy"]["policy_id"] == "policy_external_transfer_001"
    assert body["policy"]["decision"] == "deny"
    assert body["policy"]["evaluated_transfer_id"] == "transfer_001"
    assert body["policy"]["rule_ids"] == ["rule_restricted_external_transfer"]
def test_information_transfer_rejects_policy_for_different_transfer() -> None:
    payload = valid_outbound_transfer_event()
    payload["policy"] = {
        "policy_id": "policy_external_transfer_001",
        "policy_version": "2026-09-10",
        "decision": "deny",
        "evaluator_id": "policy-service",
        "rule_ids": ["rule_restricted_external_transfer"],
        "evaluated_transfer_id": "different_transfer",
    }

    response = client.post("/v1/events", json=payload)

    assert response.status_code == 422
