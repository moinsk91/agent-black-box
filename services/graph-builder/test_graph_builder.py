from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.dependencies import get_graph_store
from app.main import app, project_event
from app.store import InMemoryGraphStore, Neo4jGraphStore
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
    InformationContext,
    IntentContext,
    PolicyContext,
    SecurityEvent,
    ToolContext,
    TransferContext,
    TrustClassification,
)

RUN_ID = "run_invoice_001"
TASK_ID = "task_invoice_review"
FINANCE = "finance_agent_001"
CLEANUP = "cleanup_agent_001"
INPUT = "pdf_invoice_001"
TOOL_CALL = "call_629"

store = InMemoryGraphStore()
app.dependency_overrides[get_graph_store] = lambda: store
client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_normalizer", "X-AgentBB-Service-Identity": "normalizer", "X-AgentBB-Tenant-Id": "tenant_dev"})
swarm_client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_swarm_engine", "X-AgentBB-Service-Identity": "swarm-engine", "X-AgentBB-Tenant-Id": "tenant_dev"})
dashboard_client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_dashboard", "X-AgentBB-Service-Identity": "dashboard", "X-AgentBB-Tenant-Id": "tenant_dev"})


def evidence(source: str = "test", evidence_class: EvidenceClass = EvidenceClass.DIRECT) -> EvidenceContext:
    return EvidenceContext(
        source=source,
        evidence_class=evidence_class,
        confidence=1.0,
        integrity="verified",
        content_stored=False,
    )


def base(event_id: str, event_type: EventType, *, agent_id: str | None = None, parent: str | None = None):
    return dict(
        event_id=event_id,
        event_type=event_type,
        timestamp=datetime(2026, 9, 7, 10, 30, tzinfo=timezone.utc),
        execution=ExecutionContext(run_id=RUN_ID, task_id=TASK_ID),
        actor=ActorContext(
            agent_definition_id="cleanup_agent" if agent_id == CLEANUP else "finance_agent",
            agent_instance_id=agent_id,
            parent_agent_id=parent,
            human_principal_id="employee-alice",
        ),
        intent=IntentContext(
            goal_id="goal_invoice_review",
            goal_class="invoice_cleanup" if agent_id == CLEANUP else "invoice_analysis",
            declared_action_class="cleanup_duplicates" if agent_id == CLEANUP else "read_financial_data",
        ),
        evidence=evidence(),
    )


def incident_events() -> list[SecurityEvent]:
    tool = ToolContext(tool_id="accounting.delete_invoice", tool_call_id=TOOL_CALL, mcp_server_id="mcp_accounting")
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
        action_id=f"action_{TOOL_CALL}",
        verb="delete",
        resource_id="invoice_7281",
        resource_type="invoice",
        risk_class="destructive_write",
    )
    return [
        SecurityEvent(**base("evt_task", EventType.TASK_CREATED, agent_id=FINANCE)),
        SecurityEvent(
            **base("evt_input_ingested", EventType.INPUT_INGESTED, agent_id=FINANCE),
            input=InputContext(
                source_id=INPUT,
                source_type="application/pdf",
                trust_score=0.28,
                classification=TrustClassification.EXTERNAL_UNTRUSTED,
                content_hash="a" * 64,
            ),
        ),
        SecurityEvent(**base("evt_finance_started", EventType.AGENT_STARTED, agent_id=FINANCE)),
        SecurityEvent(
            **base("evt_input_consumed", EventType.INPUT_CONSUMED, agent_id=FINANCE),
            input=InputContext(
                source_id=INPUT,
                source_type="application/pdf",
                trust_score=0.28,
                classification=TrustClassification.EXTERNAL_UNTRUSTED,
                content_hash="a" * 64,
            ),
        ),
        SecurityEvent(**base("evt_spawned", EventType.AGENT_SPAWNED, agent_id=CLEANUP, parent=FINANCE)),
        SecurityEvent(**base("evt_delegated", EventType.TASK_DELEGATED, agent_id=CLEANUP, parent=FINANCE)),
        SecurityEvent(**base("evt_cleanup_started", EventType.AGENT_STARTED, agent_id=CLEANUP, parent=FINANCE)),
        SecurityEvent(
            **base("evt_tool_requested", EventType.TOOL_REQUESTED, agent_id=CLEANUP, parent=FINANCE),
            tool=tool,
            action=action,
        ),
        SecurityEvent(
            **base("evt_tool_execution", EventType.TOOL_EXECUTION, agent_id=CLEANUP, parent=FINANCE),
            tool=tool,
            identity=identity,
            action=action,
        ),
        SecurityEvent(
            **base("evt_identity", EventType.IDENTITY_USED, agent_id=CLEANUP, parent=FINANCE),
            tool=tool,
            identity=identity,
            authority=authority,
        ),
        SecurityEvent(
            **base("evt_action", EventType.ACTION_REQUESTED, agent_id=CLEANUP, parent=FINANCE),
            tool=tool,
            identity=identity,
            authority=authority,
            action=action,
        ),
        SecurityEvent(
            **{
                **base("evt_state", EventType.STATE_CHANGED, agent_id=CLEANUP, parent=FINANCE),
                "evidence": evidence("accounting_audit", EvidenceClass.CORROBORATED),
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


def setup_function() -> None:
    store.clear()


def project_all() -> None:
    for event in incident_events():
        response = client.post("/v1/events", json=event.model_dump(mode="json"))
        assert response.status_code == 202, response.text


def test_liveness() -> None:
    assert client.get("/health/live").json() == {"status": "ok"}


def test_event_projection_is_idempotent() -> None:
    event = incident_events()[0]
    first = client.post("/v1/events", json=event.model_dump(mode="json"))
    second = client.post("/v1/events", json=event.model_dump(mode="json"))
    assert first.status_code == 202
    assert second.status_code == 202
    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()
    created_edges = [e for e in graph["edges"] if e["edge_type"] == "CREATED"]
    assert len(created_edges) == 1
    assert created_edges[0]["evidence_event_ids"] == ["evt_task"]


def test_full_invoice_incident_graph_contains_expected_security_entities() -> None:
    project_all()
    response = swarm_client.get(f"/v1/runs/{RUN_ID}/graph")
    assert response.status_code == 200
    body = response.json()
    node_types = {node["node_type"] for node in body["nodes"]}
    assert {"Human", "Task", "Input", "Agent", "Tool", "Identity", "Resource", "StateChange"}.issubset(node_types)
    assert any(node["display_name"] == "External PDF" for node in body["nodes"])
    assert any(node["display_name"] == "Invoice 7281" for node in body["nodes"])
    assert any(node["display_name"] == "Deleted" for node in body["nodes"])


def test_full_causal_path_is_reconstructed_in_expected_order() -> None:
    project_all()
    response = dashboard_client.get(f"/v1/runs/{RUN_ID}/causal-path?resource_id=invoice_7281")
    assert response.status_code == 200, response.text
    body = response.json()
    assert [node["display_name"] for node in body["nodes"]] == [
        "User Task",
        "External PDF",
        "FinanceAgent",
        "CleanupAgent",
        "Accounting MCP",
        "finance-service",
        "Invoice 7281",
        "Deleted",
    ]
    assert [edge["edge_type"] for edge in body["edges"]] == [
        "RECEIVED_INPUT",
        "CONSUMED_BY",
        "DELEGATED",
        "INVOKED",
        "USED_IDENTITY",
        "TARGETED",
        "STATE_CHANGED_TO",
    ]
    assert body["confidence"] == 1.0


def test_identity_to_resource_edge_is_corroborated_by_backend_audit() -> None:
    project_all()
    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()
    edge = next(e for e in graph["edges"] if e["edge_type"] == "TARGETED")
    assert edge["evidence_class"] == "CORROBORATED"
    assert set(edge["evidence_event_ids"]) == {"evt_action", "evt_state"}
    assert edge["integrity"] == "verified"


def test_path_requires_confirmed_state_change() -> None:
    for event in incident_events()[:-1]:
        client.post("/v1/events", json=event.model_dump(mode="json"))
    response = dashboard_client.get(f"/v1/runs/{RUN_ID}/causal-path?resource_id=invoice_7281")
    assert response.status_code == 404
    assert response.json()["detail"]["error"] == "confirmed_state_change_not_found"


def test_authority_graph_contains_grant_and_capabilities() -> None:
    project_all()
    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()
    assert any(node["node_type"] == "AuthorityGrant" and node["display_name"] == "grant_finance_service" for node in graph["nodes"])
    assert any(node["node_type"] == "Capability" and node["display_name"] == "invoice.delete" for node in graph["nodes"])
    assert any(edge["edge_type"] == "GRANTED" for edge in graph["edges"])
    assert any(edge["edge_type"] == "ALLOWS" for edge in graph["edges"])





def test_delete_capability_is_scoped_to_invoice_resource_type() -> None:
    project_all()
    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()
    assert any(node["node_type"] == "ResourceScope" and node["display_name"] == "invoice" for node in graph["nodes"])
    assert any(
        edge["edge_type"] == "SCOPED_TO"
        and edge["source"] == "capability:invoice.delete"
        and edge["target"] == "resource_scope:invoice"
        for edge in graph["edges"]
    )



def test_authority_path_is_deterministic() -> None:
    project_all()
    response = dashboard_client.get(f"/v1/runs/{RUN_ID}/authority-path?capability_id=invoice.delete&scope_id=invoice")
    assert response.status_code == 200
    body = response.json()
    assert [node["display_name"] for node in body["nodes"]] == [
        "User Task",
        "FinanceAgent",
        "CleanupAgent",
        "Accounting MCP",
        "finance-service",
        "grant_finance_service",
        "invoice.delete",
        "invoice",
    ]
    assert [edge["edge_type"] for edge in body["edges"]] == [
        "ASSIGNED_TO",
        "DELEGATED",
        "INVOKED",
        "USED_IDENTITY",
        "GRANTED",
        "ALLOWS",
        "SCOPED_TO",
    ]
    assert body["confidence"] == 1.0



def test_root_task_intent_is_not_overwritten_by_downstream_events() -> None:
    project_all()
    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()
    task = next(node for node in graph["nodes"] if node["node_type"] == "Task")
    assert task["properties"]["declared_action_class"] == "read_financial_data"
    assert task["properties"]["goal_class"] == "invoice_analysis"



def test_neo4j_projection_uses_managed_write_transaction() -> None:
    class FakeResult:
        def consume(self):
            return None

    class FakeTransaction:
        def __init__(self) -> None:
            self.calls = []

        def run(self, query, **params):
            self.calls.append((query, params))
            return FakeResult()

    class FakeSession:
        def __init__(self) -> None:
            self.tx = FakeTransaction()
            self.execute_write_calls = 0

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def run(self, *args, **kwargs):
            raise AssertionError("projection writes must use execute_write")

        def execute_write(self, callback, *args):
            self.execute_write_calls += 1
            return callback(self.tx, *args)

    class FakeDriver:
        def __init__(self, session) -> None:
            self.fake_session = session

        def session(self):
            return self.fake_session

    fake_session = FakeSession()
    store = Neo4jGraphStore.__new__(Neo4jGraphStore)
    store._driver = FakeDriver(fake_session)
    store._schema_ready = True

    projection = project_event(incident_events()[0])
    result = store.project(projection)

    assert fake_session.execute_write_calls == 1
    assert result == (len(projection.nodes), len(projection.edges))


def test_information_transfer_projects_explicit_producer_and_consumer_edges() -> None:
    information = InformationContext(
        information_id="info_duplicate_invoice_7281",
        information_type="duplicate_invoice_candidate",
        content_hash="b" * 64,
    )

    produced = SecurityEvent(
        **base(
            "evt_information_produced",
            EventType.INFORMATION_PRODUCED,
            agent_id=FINANCE,
        ),
        information=information,
    )
    consumed = SecurityEvent(
        **base(
            "evt_information_consumed",
            EventType.INFORMATION_CONSUMED,
            agent_id=CLEANUP,
            parent=FINANCE,
        ),
        information=information,
    )

    for event in [produced, consumed]:
        response = client.post("/v1/events", json=event.model_dump(mode="json"))
        assert response.status_code == 202, response.text

    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()

    assert any(
        node["node_type"] == "Information"
        and node["key"] == "information:info_duplicate_invoice_7281"
        for node in graph["nodes"]
    )
    assert any(
        edge["edge_type"] == "PRODUCED"
        and edge["source"] == f"agent:{FINANCE}"
        and edge["target"] == "information:info_duplicate_invoice_7281"
        for edge in graph["edges"]
    )
    assert any(
        edge["edge_type"] == "CONSUMED_BY"
        and edge["source"] == "information:info_duplicate_invoice_7281"
        and edge["target"] == f"agent:{CLEANUP}"
        for edge in graph["edges"]
    )



def test_information_transfer_projects_unique_transfer_and_destination() -> None:
    information = InformationContext(
        information_id="info_sensitive_001",
        information_type="customer_financial_record",
        content_hash="c" * 64,
    )
    transfer = TransferContext(
        transfer_id="transfer_001",
        channel_id="channel_https_001",
        channel_type="https",
        destination_id="destination_external_001",
        destination_type="external_service",
        destination_classification="external",
        data_classification="restricted",
    )

    event = SecurityEvent(
        **base(
            "evt_information_transferred",
            EventType.INFORMATION_TRANSFERRED,
            agent_id=CLEANUP,
            parent=FINANCE,
        ),
        information=information,
        transfer=transfer,
    )

    response = client.post("/v1/events", json=event.model_dump(mode="json"))
    assert response.status_code == 202, response.text

    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()

    assert any(
        node["node_type"] == "Transfer"
        and node["key"] == "transfer:transfer_001"
        and node["properties"]["channel_id"] == "channel_https_001"
        and node["properties"]["channel_type"] == "https"
        and node["properties"]["data_classification"] == "restricted"
        for node in graph["nodes"]
    )

    assert any(
        node["node_type"] == "Destination"
        and node["key"] == "destination:destination_external_001"
        and node["properties"]["destination_type"] == "external_service"
        and node["properties"]["destination_classification"] == "external"
        for node in graph["nodes"]
    )

    assert any(
        edge["edge_type"] == "INITIATED_TRANSFER"
        and edge["source"] == f"agent:{CLEANUP}"
        and edge["target"] == "transfer:transfer_001"
        for edge in graph["edges"]
    )

    assert any(
        edge["edge_type"] == "TRANSFERRED_VIA"
        and edge["source"] == "information:info_sensitive_001"
        and edge["target"] == "transfer:transfer_001"
        for edge in graph["edges"]
    )

    assert any(
        edge["edge_type"] == "DELIVERED_TO"
        and edge["source"] == "transfer:transfer_001"
        and edge["target"] == "destination:destination_external_001"
        for edge in graph["edges"]
    )


def test_information_transfer_projects_run_scoped_transfer_authority_evidence() -> None:
    information = InformationContext(
        information_id="info_sensitive_authorized_001",
        information_type="customer_financial_record",
        content_hash="d" * 64,
    )
    transfer = TransferContext(
        transfer_id="transfer_authorized_001",
        channel_id="channel_https_authorized_001",
        channel_type="https",
        destination_id="destination_external_authorized_001",
        destination_type="external_service",
        destination_classification="external",
        data_classification="restricted",
    )
    authority = AuthorityContext(
        grant_id="grant_transfer_authorized_001",
        issuer_id="policy-service",
        subject_identity_id="export-agent-service",
        capability_ids=["information.transfer"],
        allowed_actions=["transfer"],
        resource_scopes=[],
        allowed_destination_ids=["destination_external_authorized_001"],
        allowed_destination_classifications=["external"],
        allowed_channel_types=["https"],
        allowed_data_classifications=["restricted"],
    )
    event = SecurityEvent(
        **base(
            "evt_information_transferred_authorized",
            EventType.INFORMATION_TRANSFERRED,
            agent_id=CLEANUP,
            parent=FINANCE,
        ),
        information=information,
        transfer=transfer,
        authority=authority,
    )

    response = client.post("/v1/events", json=event.model_dump(mode="json"))
    assert response.status_code == 202, response.text

    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()
    initiated = next(
        edge
        for edge in graph["edges"]
        if edge["edge_type"] == "INITIATED_TRANSFER"
        and edge["target"] == "transfer:transfer_authorized_001"
    )

    props = initiated["properties"]
    assert props["authority_grant_id"] == "grant_transfer_authorized_001"
    assert props["authority_capability_ids"] == ["information.transfer"]
    assert props["authority_allowed_actions"] == ["transfer"]
    assert props["authority_allowed_destination_ids"] == ["destination_external_authorized_001"]
    assert props["authority_allowed_destination_classifications"] == ["external"]
    assert props["authority_allowed_channel_types"] == ["https"]
    assert props["authority_allowed_data_classifications"] == ["restricted"]

def test_information_transfer_projects_run_scoped_policy_evidence() -> None:
    information = InformationContext(
        information_id="info_sensitive_policy_001",
        information_type="customer_financial_record",
        content_hash="e" * 64,
    )
    transfer = TransferContext(
        transfer_id="transfer_policy_001",
        channel_id="channel_https_policy_001",
        channel_type="https",
        destination_id="destination_external_policy_001",
        destination_type="external_service",
        destination_classification="external",
        data_classification="restricted",
    )
    policy = PolicyContext(
        policy_id="policy_external_transfer_001",
        policy_version="2026-09-10",
        decision="deny",
        evaluator_id="policy-service",
        rule_ids=["rule_restricted_external_transfer"],
        evaluated_transfer_id="transfer_policy_001",
    )
    event = SecurityEvent(
        **base(
            "evt_information_transferred_policy",
            EventType.INFORMATION_TRANSFERRED,
            agent_id=CLEANUP,
            parent=FINANCE,
        ),
        information=information,
        transfer=transfer,
        policy=policy,
    )

    response = client.post("/v1/events", json=event.model_dump(mode="json"))
    assert response.status_code == 202, response.text

    graph = swarm_client.get(f"/v1/runs/{RUN_ID}/graph").json()
    initiated = next(
        edge
        for edge in graph["edges"]
        if edge["edge_type"] == "INITIATED_TRANSFER"
        and edge["target"] == "transfer:transfer_policy_001"
    )

    props = initiated["properties"]
    assert props["policy_id"] == "policy_external_transfer_001"
    assert props["policy_version"] == "2026-09-10"
    assert props["policy_decision"] == "deny"
    assert props["policy_evaluator_id"] == "policy-service"
    assert props["policy_rule_ids"] == ["rule_restricted_external_transfer"]
    assert props["policy_evaluated_transfer_id"] == "transfer_policy_001"
