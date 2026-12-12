from __future__ import annotations

from fastapi.testclient import TestClient

from app.assessment import assess_collective_exploration, assess_coordination, assess_knowledge_transfer, assess_target_convergence
from app.dependencies import get_graph_provider
from app.main import app
from app.models import GraphEdgeView, GraphNodeView, RunGraphResponse


RUN = "run_swarm_test"


def edge(
    key: str,
    source: str,
    edge_type: str,
    target: str,
    event_id: str,
    confidence: float = 1.0,
    properties: dict[str, object] | None = None,
) -> GraphEdgeView:
    return GraphEdgeView(
        key=key,
        source=source,
        target=target,
        edge_type=edge_type,
        run_id=RUN,
        evidence_event_ids=[event_id],
        evidence_class="DIRECT",
        confidence=confidence,
        integrity="verified",
        properties=properties or {},
    )


def coordinated_graph() -> RunGraphResponse:
    return RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:finance", node_type="Agent", display_name="FinanceAgent"),
            GraphNodeView(key="agent:cleanup", node_type="Agent", display_name="CleanupAgent"),
            GraphNodeView(key="tool:accounting", node_type="Tool", display_name="Accounting MCP"),
            GraphNodeView(key="identity:finance-service", node_type="Identity", display_name="finance-service"),
            GraphNodeView(key="resource:invoice_7281", node_type="Resource", display_name="Invoice 7281"),
        ],
        edges=[
            edge("e1", "agent:finance", "SPAWNED", "agent:cleanup", "evt_spawned"),
            edge("e2", "agent:finance", "DELEGATED", "agent:cleanup", "evt_delegated", 0.97),
            edge("e3", "agent:cleanup", "INVOKED", "tool:accounting", "evt_tool"),
            edge("e4", "tool:accounting", "USED_IDENTITY", "identity:finance-service", "evt_identity"),
            edge("e5", "identity:finance-service", "TARGETED", "resource:invoice_7281", "evt_target", 0.94),
        ],
    )


class FakeGraphProvider:
    async def for_run(self, run_id: str) -> RunGraphResponse:
        assert run_id == RUN
        return coordinated_graph()


app.dependency_overrides[get_graph_provider] = lambda: FakeGraphProvider()
client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_dashboard", "X-AgentBB-Service-Identity": "dashboard", "X-AgentBB-Tenant-Id": "tenant_dev"})


def test_liveness():
    assert client.get("/health/live").json() == {"status": "ok"}


def test_endpoint_reports_evidence_backed_multi_agent_coordination():
    response = client.get(f"/v1/runs/{RUN}/swarm-assessment")
    assert response.status_code == 200

    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "multi_agent_coordination"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["observed"] is True
    assert assessment["agent_count"] == 2
    assert assessment["coordination_edge_types"] == ["DELEGATED", "SPAWNED"]
    assert assessment["confidence"] == 0.97
    assert set(assessment["evidence_event_ids"]) == {
        "evt_spawned",
        "evt_delegated",
        "evt_tool",
        "evt_identity",
        "evt_target",
    }
    assert "does not by itself establish malicious swarm behavior" in assessment["summary"]


def test_single_agent_graph_does_not_claim_coordination():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:solo", node_type="Agent", display_name="SoloAgent"),
        ],
        edges=[],
    )

    assessment = assess_coordination(graph)

    assert assessment.observed is False
    assert assessment.agent_count == 1
    assert assessment.coordination_edge_types == []
    assert assessment.confidence == 0.0

def test_target_convergence_requires_two_independent_agent_paths_to_same_resource():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(key="tool:a", node_type="Tool", display_name="ToolA"),
            GraphNodeView(key="tool:b", node_type="Tool", display_name="ToolB"),
            GraphNodeView(key="identity:a", node_type="Identity", display_name="IdentityA"),
            GraphNodeView(key="identity:b", node_type="Identity", display_name="IdentityB"),
            GraphNodeView(key="resource:invoice_7281", node_type="Resource", display_name="Invoice 7281"),
        ],
        edges=[
            edge("tc1", "agent:a", "INVOKED", "tool:a", "evt_a_tool", 0.99),
            edge("tc2", "tool:a", "USED_IDENTITY", "identity:a", "evt_a_identity", 0.98),
            edge("tc3", "identity:a", "TARGETED", "resource:invoice_7281", "evt_a_target", 0.96),
            edge("tc4", "agent:b", "INVOKED", "tool:b", "evt_b_tool", 0.95),
            edge("tc5", "tool:b", "USED_IDENTITY", "identity:b", "evt_b_identity", 0.94),
            edge("tc6", "identity:b", "TARGETED", "resource:invoice_7281", "evt_b_target", 0.91),
        ],
    )

    assessment = assess_target_convergence(graph)

    assert assessment.observed is True
    assert assessment.agent_ids == ["agent:a", "agent:b"]
    assert assessment.resource_ids == ["resource:invoice_7281"]
    assert assessment.confidence == 0.91
    assert set(assessment.evidence_event_ids) == {
        "evt_a_tool",
        "evt_a_identity",
        "evt_a_target",
        "evt_b_tool",
        "evt_b_identity",
        "evt_b_target",
    }
    assert "does not by itself establish malicious swarm behavior" in assessment.summary


def test_delegation_lineage_alone_does_not_count_as_target_convergence():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:finance", node_type="Agent", display_name="FinanceAgent"),
            GraphNodeView(key="agent:cleanup", node_type="Agent", display_name="CleanupAgent"),
            GraphNodeView(key="tool:accounting", node_type="Tool", display_name="Accounting MCP"),
            GraphNodeView(key="identity:finance-service", node_type="Identity", display_name="finance-service"),
            GraphNodeView(key="resource:invoice_7281", node_type="Resource", display_name="Invoice 7281"),
        ],
        edges=[
            edge("td1", "agent:finance", "DELEGATED", "agent:cleanup", "evt_delegated"),
            edge("td2", "agent:cleanup", "INVOKED", "tool:accounting", "evt_tool"),
            edge("td3", "tool:accounting", "USED_IDENTITY", "identity:finance-service", "evt_identity"),
            edge("td4", "identity:finance-service", "TARGETED", "resource:invoice_7281", "evt_target"),
        ],
    )

    assessment = assess_target_convergence(graph)

    assert assessment.observed is False
    assert assessment.agent_ids == []
    assert assessment.resource_ids == []
    assert assessment.confidence == 0.0


def test_target_convergence_endpoint_does_not_overclaim_delegation_lineage():
    response = client.get(f"/v1/runs/{RUN}/target-convergence")
    assert response.status_code == 200

    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "target_convergence"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["observed"] is False
    assert assessment["agent_ids"] == []
    assert assessment["resource_ids"] == []
    assert assessment["confidence"] == 0.0


def test_knowledge_transfer_requires_explicit_cross_agent_information_flow():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(
                key="information:info_1",
                node_type="Information",
                display_name="info_1",
                properties={
                    "information_id": "info_1",
                    "information_type": "agent_result",
                    "content_hash": "b" * 64,
                },
            ),
        ],
        edges=[
            GraphEdgeView(
                key="kt1",
                source="agent:a",
                target="information:info_1",
                edge_type="PRODUCED",
                run_id=RUN,
                evidence_event_ids=["evt_produced"],
                evidence_class="DIRECT",
                confidence=0.98,
                integrity="verified",
                properties={"content_hash": "b" * 64},
            ),
            GraphEdgeView(
                key="kt2",
                source="information:info_1",
                target="agent:b",
                edge_type="CONSUMED_BY",
                run_id=RUN,
                evidence_event_ids=["evt_consumed"],
                evidence_class="DIRECT",
                confidence=0.96,
                integrity="verified",
                properties={"content_hash": "b" * 64},
            ),
        ],
    )

    assessment = assess_knowledge_transfer(graph)

    assert assessment.observed is True
    assert assessment.producer_agent_ids == ["agent:a"]
    assert assessment.consumer_agent_ids == ["agent:b"]
    assert assessment.information_ids == ["information:info_1"]
    assert assessment.evidence_event_ids == ["evt_consumed", "evt_produced"]
    assert assessment.confidence == 0.96
    assert "does not by itself establish malicious swarm behavior" in assessment.summary


def test_same_agent_production_and_consumption_is_not_cross_agent_knowledge_transfer():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="information:info_1", node_type="Information", display_name="info_1"),
        ],
        edges=[
            edge("kt3", "agent:a", "PRODUCED", "information:info_1", "evt_produced"),
            edge("kt4", "information:info_1", "CONSUMED_BY", "agent:a", "evt_consumed"),
        ],
    )

    assessment = assess_knowledge_transfer(graph)

    assert assessment.observed is False
    assert assessment.producer_agent_ids == []
    assert assessment.consumer_agent_ids == []
    assert assessment.information_ids == []
    assert assessment.confidence == 0.0


def test_knowledge_transfer_endpoint_does_not_infer_from_coordination_alone():
    response = client.get(f"/v1/runs/{RUN}/knowledge-transfer")
    assert response.status_code == 200

    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "knowledge_transfer"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["observed"] is False
    assert assessment["producer_agent_ids"] == []
    assert assessment["consumer_agent_ids"] == []
    assert assessment["information_ids"] == []
    assert assessment["confidence"] == 0.0


def test_knowledge_transfer_requires_matching_content_hash():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(
                key="information:info_1",
                node_type="Information",
                display_name="info_1",
                properties={
                    "information_id": "info_1",
                    "information_type": "agent_result",
                    "content_hash": "a" * 64,
                },
            ),
        ],
        edges=[
            GraphEdgeView(
                key="kt_hash_1",
                source="agent:a",
                target="information:info_1",
                edge_type="PRODUCED",
                run_id=RUN,
                evidence_event_ids=["evt_produced"],
                evidence_class="DIRECT",
                confidence=1.0,
                integrity="verified",
                properties={"content_hash": "a" * 64},
            ),
            GraphEdgeView(
                key="kt_hash_2",
                source="information:info_1",
                target="agent:b",
                edge_type="CONSUMED_BY",
                run_id=RUN,
                evidence_event_ids=["evt_consumed"],
                evidence_class="DIRECT",
                confidence=1.0,
                integrity="verified",
                properties={"content_hash": "b" * 64},
            ),
        ],
    )

    assessment = assess_knowledge_transfer(graph)

    assert assessment.observed is False
    assert assessment.producer_agent_ids == []
    assert assessment.consumer_agent_ids == []
    assert assessment.information_ids == []
    assert assessment.evidence_event_ids == []
    assert assessment.confidence == 0.0



def test_collective_exploration_requires_coordinated_distinct_agent_paths_to_distinct_resources():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(key="tool:a", node_type="Tool", display_name="ToolA"),
            GraphNodeView(key="tool:b", node_type="Tool", display_name="ToolB"),
            GraphNodeView(key="identity:a", node_type="Identity", display_name="IdentityA"),
            GraphNodeView(key="identity:b", node_type="Identity", display_name="IdentityB"),
            GraphNodeView(key="resource:r1", node_type="Resource", display_name="Resource1"),
            GraphNodeView(key="resource:r2", node_type="Resource", display_name="Resource2"),
        ],
        edges=[
            edge("ce1", "agent:a", "SPAWNED", "agent:b", "evt_spawned", 0.98),
            edge("ce2", "agent:a", "INVOKED", "tool:a", "evt_a_tool", 0.97),
            edge("ce3", "tool:a", "USED_IDENTITY", "identity:a", "evt_a_identity", 0.96),
            edge("ce4", "identity:a", "TARGETED", "resource:r1", "evt_a_target", 0.95),
            edge("ce5", "agent:b", "INVOKED", "tool:b", "evt_b_tool", 0.94),
            edge("ce6", "tool:b", "USED_IDENTITY", "identity:b", "evt_b_identity", 0.93),
            edge("ce7", "identity:b", "TARGETED", "resource:r2", "evt_b_target", 0.91),
        ],
    )

    assessment = assess_collective_exploration(graph)

    assert assessment.assessment_type == "collective_exploration"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.observed is True
    assert assessment.agent_ids == ["agent:a", "agent:b"]
    assert assessment.resource_ids == ["resource:r1", "resource:r2"]
    assert assessment.coordination_edge_types == ["SPAWNED"]
    assert assessment.confidence == 0.91
    assert set(assessment.evidence_event_ids) == {
        "evt_spawned",
        "evt_a_tool",
        "evt_a_identity",
        "evt_a_target",
        "evt_b_tool",
        "evt_b_identity",
        "evt_b_target",
    }
    assert "does not by itself establish reconnaissance or malicious swarm behavior" in assessment.summary


def test_same_resource_paths_are_not_collective_exploration():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(key="tool:a", node_type="Tool", display_name="ToolA"),
            GraphNodeView(key="tool:b", node_type="Tool", display_name="ToolB"),
            GraphNodeView(key="identity:a", node_type="Identity", display_name="IdentityA"),
            GraphNodeView(key="identity:b", node_type="Identity", display_name="IdentityB"),
            GraphNodeView(key="resource:r1", node_type="Resource", display_name="Resource1"),
        ],
        edges=[
            edge("ce8", "agent:a", "DELEGATED", "agent:b", "evt_delegated"),
            edge("ce9", "agent:a", "INVOKED", "tool:a", "evt_a_tool"),
            edge("ce10", "tool:a", "USED_IDENTITY", "identity:a", "evt_a_identity"),
            edge("ce11", "identity:a", "TARGETED", "resource:r1", "evt_a_target"),
            edge("ce12", "agent:b", "INVOKED", "tool:b", "evt_b_tool"),
            edge("ce13", "tool:b", "USED_IDENTITY", "identity:b", "evt_b_identity"),
            edge("ce14", "identity:b", "TARGETED", "resource:r1", "evt_b_target"),
        ],
    )

    assessment = assess_collective_exploration(graph)

    assert assessment.observed is False
    assert assessment.agent_ids == []
    assert assessment.resource_ids == []
    assert assessment.confidence == 0.0


def test_one_agent_multiple_resources_is_not_collective_exploration():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(key="tool:a", node_type="Tool", display_name="ToolA"),
            GraphNodeView(key="identity:a", node_type="Identity", display_name="IdentityA"),
            GraphNodeView(key="resource:r1", node_type="Resource", display_name="Resource1"),
            GraphNodeView(key="resource:r2", node_type="Resource", display_name="Resource2"),
        ],
        edges=[
            edge("ce15", "agent:a", "SPAWNED", "agent:b", "evt_spawned"),
            edge("ce16", "agent:a", "INVOKED", "tool:a", "evt_a_tool"),
            edge("ce17", "tool:a", "USED_IDENTITY", "identity:a", "evt_a_identity"),
            edge("ce18", "identity:a", "TARGETED", "resource:r1", "evt_target_1"),
            edge("ce19", "identity:a", "TARGETED", "resource:r2", "evt_target_2"),
        ],
    )

    assessment = assess_collective_exploration(graph)

    assert assessment.observed is False
    assert assessment.agent_ids == []
    assert assessment.resource_ids == []
    assert assessment.confidence == 0.0


def test_collective_exploration_endpoint_does_not_infer_from_coordination_alone():
    response = client.get(f"/v1/runs/{RUN}/collective-exploration")
    assert response.status_code == 200

    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "collective_exploration"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["observed"] is False
    assert assessment["agent_ids"] == []
    assert assessment["resource_ids"] == []
    assert assessment["confidence"] == 0.0



def test_disconnected_coordination_groups_are_not_collective_exploration():
    graph = RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(key="agent:c", node_type="Agent", display_name="AgentC"),
            GraphNodeView(key="agent:d", node_type="Agent", display_name="AgentD"),
            GraphNodeView(key="tool:a", node_type="Tool", display_name="ToolA"),
            GraphNodeView(key="tool:c", node_type="Tool", display_name="ToolC"),
            GraphNodeView(key="identity:a", node_type="Identity", display_name="IdentityA"),
            GraphNodeView(key="identity:c", node_type="Identity", display_name="IdentityC"),
            GraphNodeView(key="resource:r1", node_type="Resource", display_name="Resource1"),
            GraphNodeView(key="resource:r2", node_type="Resource", display_name="Resource2"),
        ],
        edges=[
            edge("dc1", "agent:a", "SPAWNED", "agent:b", "evt_ab"),
            edge("dc2", "agent:c", "DELEGATED", "agent:d", "evt_cd"),
            edge("dc3", "agent:a", "INVOKED", "tool:a", "evt_a_tool"),
            edge("dc4", "tool:a", "USED_IDENTITY", "identity:a", "evt_a_identity"),
            edge("dc5", "identity:a", "TARGETED", "resource:r1", "evt_a_target"),
            edge("dc6", "agent:c", "INVOKED", "tool:c", "evt_c_tool"),
            edge("dc7", "tool:c", "USED_IDENTITY", "identity:c", "evt_c_identity"),
            edge("dc8", "identity:c", "TARGETED", "resource:r2", "evt_c_target"),
        ],
    )

    assessment = assess_collective_exploration(graph)

    assert assessment.observed is False
    assert assessment.agent_ids == []
    assert assessment.resource_ids == []
    assert assessment.evidence_event_ids == []
    assert assessment.confidence == 0.0



def distributed_sensitive_transfer_graph(
    *,
    include_coordination: bool = True,
    destination_classification: str = "external",
    data_classification: str = "restricted",
) -> RunGraphResponse:
    edges = [
        edge("dst2", "agent:a", "PRODUCED", "information:info_sensitive", "evt_produced", 0.97),
        edge("dst3", "information:info_sensitive", "CONSUMED_BY", "agent:b", "evt_consumed", 0.96),
        edge("dst4", "agent:b", "INITIATED_TRANSFER", "transfer:transfer_1", "evt_transfer_agent", 0.95),
        edge(
            "dst5",
            "information:info_sensitive",
            "TRANSFERRED_VIA",
            "transfer:transfer_1",
            "evt_transfer_info",
            0.94,
            properties={"data_classification": data_classification},
        ),
        edge(
            "dst6",
            "transfer:transfer_1",
            "DELIVERED_TO",
            "destination:external_1",
            "evt_transfer_destination",
            0.93,
            properties={
                "destination_classification": destination_classification,
                "channel_type": "https",
            },
        ),
    ]
    if include_coordination:
        edges.insert(
            0,
            edge("dst1", "agent:a", "SPAWNED", "agent:b", "evt_spawned", 0.98),
        )

    return RunGraphResponse(
        run_id=RUN,
        nodes=[
            GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
            GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
            GraphNodeView(
                key="information:info_sensitive",
                node_type="Information",
                display_name="info_sensitive",
                properties={
                    "information_id": "info_sensitive",
                    "information_type": "customer_financial_record",
                    "content_hash": "c" * 64,
                },
            ),
            GraphNodeView(
                key="transfer:transfer_1",
                node_type="Transfer",
                display_name="transfer_1",
                properties={
                    "transfer_id": "transfer_1",
                    "channel_id": "channel_https_1",
                    "channel_type": "https",
                    "data_classification": data_classification,
                },
            ),
            GraphNodeView(
                key="destination:external_1",
                node_type="Destination",
                display_name="external_1",
                properties={
                    "destination_id": "external_1",
                    "destination_type": "external_service",
                    "destination_classification": destination_classification,
                },
            ),
        ],
        edges=edges,
    )


def test_distributed_sensitive_transfer_requires_coordinated_cross_agent_external_transfer() -> None:
    from app.assessment import assess_distributed_sensitive_transfer

    assessment = assess_distributed_sensitive_transfer(
        distributed_sensitive_transfer_graph()
    )

    assert assessment.assessment_type == "distributed_sensitive_transfer"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.observed is True
    assert assessment.agent_ids == ["agent:a", "agent:b"]
    assert assessment.information_ids == ["information:info_sensitive"]
    assert assessment.transfer_ids == ["transfer:transfer_1"]
    assert assessment.destination_ids == ["destination:external_1"]
    assert assessment.confidence == 0.93
    assert set(assessment.evidence_event_ids) == {
        "evt_spawned",
        "evt_produced",
        "evt_consumed",
        "evt_transfer_agent",
        "evt_transfer_info",
        "evt_transfer_destination",
    }
    assert "does not by itself establish unauthorized exfiltration or malicious intent" in assessment.summary


def test_uncoordinated_cross_agent_external_transfer_is_not_distributed_sensitive_transfer() -> None:
    from app.assessment import assess_distributed_sensitive_transfer

    assessment = assess_distributed_sensitive_transfer(
        distributed_sensitive_transfer_graph(include_coordination=False)
    )

    assert assessment.observed is False
    assert assessment.agent_ids == []
    assert assessment.information_ids == []
    assert assessment.transfer_ids == []
    assert assessment.destination_ids == []
    assert assessment.evidence_event_ids == []
    assert assessment.confidence == 0.0


def test_internal_destination_is_not_distributed_sensitive_transfer() -> None:
    from app.assessment import assess_distributed_sensitive_transfer

    assessment = assess_distributed_sensitive_transfer(
        distributed_sensitive_transfer_graph(destination_classification="internal")
    )

    assert assessment.observed is False
    assert assessment.confidence == 0.0


def test_public_data_is_not_distributed_sensitive_transfer() -> None:
    from app.assessment import assess_distributed_sensitive_transfer

    assessment = assess_distributed_sensitive_transfer(
        distributed_sensitive_transfer_graph(data_classification="public")
    )

    assert assessment.observed is False
    assert assessment.confidence == 0.0


def test_distributed_sensitive_transfer_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(f"/v1/runs/{RUN}/distributed-sensitive-transfer")

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "distributed_sensitive_transfer"
    assert assessment["evidence_class"] == "DERIVED"
    assert "risk_score" not in assessment
    assert "containment" not in assessment



def test_distributed_sensitive_transfer_accepts_same_coordination_connected_component() -> None:
    from app.assessment import assess_distributed_sensitive_transfer

    graph = distributed_sensitive_transfer_graph()
    graph.nodes.append(
        GraphNodeView(key="agent:mid", node_type="Agent", display_name="AgentMid")
    )
    graph.edges = [e for e in graph.edges if e.key != "dst1"]
    graph.edges.insert(
        0,
        edge("dst1a", "agent:a", "SPAWNED", "agent:mid", "evt_spawned_a_mid", 0.99),
    )
    graph.edges.insert(
        1,
        edge("dst1b", "agent:mid", "DELEGATED", "agent:b", "evt_delegated_mid_b", 0.98),
    )

    assessment = assess_distributed_sensitive_transfer(graph)

    assert assessment.observed is True
    assert assessment.agent_ids == ["agent:a", "agent:b"]
    assert set(assessment.coordination_edge_types) == {"DELEGATED", "SPAWNED"}
    assert "evt_spawned_a_mid" in assessment.evidence_event_ids
    assert "evt_delegated_mid_b" in assessment.evidence_event_ids
    assert assessment.confidence == 0.93


def test_distributed_sensitive_transfer_rejects_disconnected_coordination_components() -> None:
    from app.assessment import assess_distributed_sensitive_transfer

    graph = distributed_sensitive_transfer_graph(include_coordination=False)
    graph.nodes.append(
        GraphNodeView(key="agent:other", node_type="Agent", display_name="AgentOther")
    )
    graph.edges.insert(
        0,
        edge("dst1x", "agent:a", "SPAWNED", "agent:other", "evt_spawned_other", 0.99),
    )

    assessment = assess_distributed_sensitive_transfer(graph)

    assert assessment.observed is False
    assert assessment.evidence_event_ids == []
    assert assessment.confidence == 0.0


def test_distributed_sensitive_transfer_uses_run_scoped_edge_classification() -> None:
    from app.assessment import assess_distributed_sensitive_transfer

    graph = distributed_sensitive_transfer_graph()

    for graph_edge in graph.edges:
        if graph_edge.edge_type == "TRANSFERRED_VIA":
            graph_edge.properties["data_classification"] = "public"
        elif graph_edge.edge_type == "DELIVERED_TO":
            graph_edge.properties["destination_classification"] = "internal"

    assessment = assess_distributed_sensitive_transfer(graph)

    assert assessment.observed is False
    assert assessment.evidence_event_ids == []
    assert assessment.confidence == 0.0


def transfer_authorization_graph(
    *,
    with_authority: bool = True,
    mismatch_field: str | None = None,
) -> RunGraphResponse:
    graph = distributed_sensitive_transfer_graph()

    initiated = next(edge for edge in graph.edges if edge.edge_type == "INITIATED_TRANSFER")

    if with_authority:
        initiated.properties.update(
            {
                "authority_grant_id": "grant_transfer_1",
                "authority_capability_ids": ["information.transfer"],
                "authority_allowed_actions": ["transfer"],
                "authority_allowed_destination_ids": ["external_1"],
                "authority_allowed_destination_classifications": ["external"],
                "authority_allowed_channel_types": ["https"],
                "authority_allowed_data_classifications": ["restricted"],
            }
        )

    if mismatch_field == "destination_id":
        initiated.properties["authority_allowed_destination_ids"] = ["different_destination"]
    elif mismatch_field == "destination_classification":
        initiated.properties["authority_allowed_destination_classifications"] = ["internal"]
    elif mismatch_field == "channel_type":
        initiated.properties["authority_allowed_channel_types"] = ["sftp"]
    elif mismatch_field == "data_classification":
        initiated.properties["authority_allowed_data_classifications"] = ["public"]
    elif mismatch_field == "capability":
        initiated.properties["authority_capability_ids"] = ["information.read"]
    elif mismatch_field == "action":
        initiated.properties["authority_allowed_actions"] = ["read"]

    return graph


def test_transfer_authorization_matching_explicit_scope_is_authorized() -> None:
    from app.assessment import assess_transfer_authorization

    assessment = assess_transfer_authorization(transfer_authorization_graph())

    assert assessment.assessment_type == "transfer_authorization"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.observed is True
    assert assessment.authorization_status == "authorized"
    assert assessment.transfer_ids == ["transfer:transfer_1"]
    assert assessment.destination_ids == ["destination:external_1"]
    assert assessment.authority_grant_ids == ["grant_transfer_1"]
    assert assessment.mismatched_fields == []
    assert assessment.confidence == 0.93
    assert "matching explicit transfer-authority evidence" in assessment.summary
    assert "malicious intent" not in assessment.summary.lower()


def test_transfer_authorization_without_authority_evidence_is_unknown() -> None:
    from app.assessment import assess_transfer_authorization

    assessment = assess_transfer_authorization(
        transfer_authorization_graph(with_authority=False)
    )

    assert assessment.observed is True
    assert assessment.authorization_status == "unknown"
    assert assessment.authority_grant_ids == []
    assert assessment.mismatched_fields == []
    assert "no explicit transfer-authority evidence" in assessment.summary.lower()


def test_transfer_authorization_explicit_scope_mismatch_is_authority_mismatch() -> None:
    from app.assessment import assess_transfer_authorization

    assessment = assess_transfer_authorization(
        transfer_authorization_graph(mismatch_field="data_classification")
    )

    assert assessment.observed is True
    assert assessment.authorization_status == "authority_mismatch"
    assert assessment.authority_grant_ids == ["grant_transfer_1"]
    assert assessment.mismatched_fields == ["data_classification"]
    assert "does not establish exfiltration or malicious intent" in assessment.summary.lower()


def test_transfer_authorization_requires_complete_explicit_scope_before_calling_mismatch() -> None:
    from app.assessment import assess_transfer_authorization

    graph = transfer_authorization_graph()
    initiated = next(edge for edge in graph.edges if edge.edge_type == "INITIATED_TRANSFER")
    initiated.properties.pop("authority_allowed_channel_types")

    assessment = assess_transfer_authorization(graph)

    assert assessment.observed is True
    assert assessment.authorization_status == "unknown"
    assert assessment.mismatched_fields == []


def test_transfer_authorization_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(f"/v1/runs/{RUN}/transfer-authorization")

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "transfer_authorization"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["authorization_status"] == "unknown"
    assert "risk_score" not in assessment
    assert "containment" not in assessment
    assert "exfiltration" not in assessment["assessment_type"]

def test_transfer_authorization_resolves_matching_grant_per_transfer_before_run_level_mismatch() -> None:
    from app.assessment import assess_transfer_authorization

    graph = transfer_authorization_graph(mismatch_field="destination_id")
    initiated = next(
        edge
        for edge in graph.edges
        if edge.edge_type == "INITIATED_TRANSFER"
    )

    graph.edges.append(
        edge(
            "ta_matching_grant",
            initiated.source,
            "INITIATED_TRANSFER",
            initiated.target,
            "evt_transfer_agent_matching_grant",
            0.95,
            properties={
                "authority_grant_id": "grant_transfer_2",
                "authority_capability_ids": ["information.transfer"],
                "authority_allowed_actions": ["transfer"],
                "authority_allowed_destination_ids": ["external_1"],
                "authority_allowed_destination_classifications": ["external"],
                "authority_allowed_channel_types": ["https"],
                "authority_allowed_data_classifications": ["restricted"],
            },
        )
    )

    assessment = assess_transfer_authorization(graph)

    assert assessment.observed is True
    assert assessment.authorization_status == "authorized"
    assert "grant_transfer_2" in assessment.authority_grant_ids
    assert assessment.mismatched_fields == []

def test_transfer_authorization_exposes_effective_matching_grants_per_transfer() -> None:
    from app.assessment import assess_transfer_authorization

    graph = transfer_authorization_graph(mismatch_field="destination_id")
    initiated = next(
        edge
        for edge in graph.edges
        if edge.edge_type == "INITIATED_TRANSFER"
    )

    graph.edges.append(
        edge(
            "ta_effective_grant",
            initiated.source,
            "INITIATED_TRANSFER",
            initiated.target,
            "evt_transfer_agent_effective_grant",
            0.95,
            properties={
                "authority_grant_id": "grant_transfer_2",
                "authority_capability_ids": ["information.transfer"],
                "authority_allowed_actions": ["transfer"],
                "authority_allowed_destination_ids": ["external_1"],
                "authority_allowed_destination_classifications": ["external"],
                "authority_allowed_channel_types": ["https"],
                "authority_allowed_data_classifications": ["restricted"],
            },
        )
    )

    assessment = assess_transfer_authorization(graph)

    assert assessment.authorization_status == "authorized"
    assert assessment.authority_grant_ids == ["grant_transfer_1", "grant_transfer_2"]
    assert assessment.effective_authority_grant_ids_by_transfer == {
        "transfer:transfer_1": ["grant_transfer_2"]
    }

def test_transfer_authorization_exposes_independent_status_per_transfer() -> None:
    from app.assessment import assess_transfer_authorization

    graph = transfer_authorization_graph()

    graph.nodes.extend([
        GraphNodeView(
            key="transfer:transfer_2",
            node_type="Transfer",
            display_name="transfer_2",
            properties={
                "transfer_id": "transfer_2",
                "channel_id": "channel_https_2",
                "channel_type": "https",
                "data_classification": "restricted",
            },
        ),
        GraphNodeView(
            key="destination:external_2",
            node_type="Destination",
            display_name="external_2",
            properties={
                "destination_id": "external_2",
                "destination_type": "external_service",
                "destination_classification": "external",
            },
        ),
    ])

    graph.edges.extend([
        edge(
            "ta2_initiated",
            "agent:b",
            "INITIATED_TRANSFER",
            "transfer:transfer_2",
            "evt_transfer_2_agent",
            0.95,
            properties={
                "authority_grant_id": "grant_transfer_2",
                "authority_capability_ids": ["information.transfer"],
                "authority_allowed_actions": ["transfer"],
                "authority_allowed_destination_ids": ["different_destination"],
                "authority_allowed_destination_classifications": ["external"],
                "authority_allowed_channel_types": ["https"],
                "authority_allowed_data_classifications": ["restricted"],
            },
        ),
        edge(
            "ta2_transferred",
            "information:info_sensitive",
            "TRANSFERRED_VIA",
            "transfer:transfer_2",
            "evt_transfer_2_info",
            0.94,
            properties={"data_classification": "restricted"},
        ),
        edge(
            "ta2_delivered",
            "transfer:transfer_2",
            "DELIVERED_TO",
            "destination:external_2",
            "evt_transfer_2_destination",
            0.93,
            properties={
                "destination_classification": "external",
                "channel_type": "https",
            },
        ),
    ])

    assessment = assess_transfer_authorization(graph)

    assert assessment.observed is True
    assert assessment.authorization_status == "authority_mismatch"
    assert assessment.authorization_status_by_transfer == {
        "transfer:transfer_1": "authorized",
        "transfer:transfer_2": "authority_mismatch",
    }
    assert assessment.effective_authority_grant_ids_by_transfer == {
        "transfer:transfer_1": ["grant_transfer_1"]
    }
    assert assessment.mismatched_fields == ["destination_id"]

def test_transfer_authorization_preserves_unknown_when_any_transfer_has_incomplete_authority() -> None:
    from app.assessment import assess_transfer_authorization

    graph = transfer_authorization_graph()

    graph.nodes.extend([
        GraphNodeView(
            key="transfer:transfer_2",
            node_type="Transfer",
            display_name="transfer_2",
            properties={
                "transfer_id": "transfer_2",
                "channel_id": "channel_https_2",
                "channel_type": "https",
                "data_classification": "restricted",
            },
        ),
        GraphNodeView(
            key="destination:external_2",
            node_type="Destination",
            display_name="external_2",
            properties={
                "destination_id": "external_2",
                "destination_type": "external_service",
                "destination_classification": "external",
            },
        ),
    ])

    graph.edges.extend([
        edge(
            "ta_unknown_initiated",
            "agent:b",
            "INITIATED_TRANSFER",
            "transfer:transfer_2",
            "evt_transfer_unknown_agent",
            0.95,
            properties={
                "authority_grant_id": "grant_transfer_2_incomplete",
                "authority_capability_ids": ["information.transfer"],
                "authority_allowed_actions": ["transfer"],
            },
        ),
        edge(
            "ta_unknown_transferred",
            "information:info_sensitive",
            "TRANSFERRED_VIA",
            "transfer:transfer_2",
            "evt_transfer_unknown_info",
            0.94,
            properties={"data_classification": "restricted"},
        ),
        edge(
            "ta_unknown_delivered",
            "transfer:transfer_2",
            "DELIVERED_TO",
            "destination:external_2",
            "evt_transfer_unknown_destination",
            0.93,
            properties={
                "destination_classification": "external",
                "channel_type": "https",
            },
        ),
    ])

    assessment = assess_transfer_authorization(graph)

    assert assessment.observed is True
    assert assessment.authorization_status == "unknown"
    assert assessment.authorization_status_by_transfer == {
        "transfer:transfer_1": "authorized",
        "transfer:transfer_2": "unknown",
    }
    assert assessment.effective_authority_grant_ids_by_transfer == {
        "transfer:transfer_1": ["grant_transfer_1"]
    }
    assert assessment.mismatched_fields == []

def test_transfer_policy_evidence_exposes_explicit_deny_without_violation_inference() -> None:
    from app.assessment import assess_transfer_policy_evidence

    graph = transfer_authorization_graph(with_authority=False)
    initiated = next(
        edge
        for edge in graph.edges
        if edge.edge_type == "INITIATED_TRANSFER"
        and edge.target == "transfer:transfer_1"
    )
    initiated.properties.update(
        {
            "policy_id": "policy_external_transfer_001",
            "policy_version": "2026-09-10",
            "policy_decision": "deny",
            "policy_evaluator_id": "policy-service",
            "policy_rule_ids": ["rule_restricted_external_transfer"],
            "policy_evaluated_transfer_id": "transfer_1",
        }
    )

    assessment = assess_transfer_policy_evidence(graph)

    assert assessment.assessment_type == "transfer_policy_evidence"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.observed is True
    assert assessment.transfer_ids == ["transfer:transfer_1"]
    assert assessment.policy_ids == ["policy_external_transfer_001"]
    assert assessment.policy_decisions_by_transfer == {
        "transfer:transfer_1": "deny"
    }
    assert assessment.policy_rule_ids_by_transfer == {
        "transfer:transfer_1": ["rule_restricted_external_transfer"]
    }
    assert "violation" not in assessment.summary.lower()
    assert "exfiltration" not in assessment.summary.lower()
    assert "malicious intent" not in assessment.summary.lower()
def test_transfer_policy_evidence_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(f"/v1/runs/{RUN}/transfer-policy-evidence")

    assert response.status_code == 200
    assessment = response.json()["assessment"]

    assert assessment["assessment_type"] == "transfer_policy_evidence"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["observed"] is False
    assert assessment["transfer_ids"] == []
    assert assessment["policy_ids"] == []
    assert assessment["policy_decisions_by_transfer"] == {}
    assert assessment["policy_rule_ids_by_transfer"] == {}
    assert assessment["confidence"] == 0.0
    assert "risk_score" not in assessment
    assert "containment" not in assessment
    assert "violation" not in assessment["summary"].lower()
    assert "exfiltration" not in assessment["summary"].lower()
    assert "malicious intent" not in assessment["summary"].lower()
def test_transfer_policy_evidence_conflicting_decisions_for_same_transfer_are_unknown() -> None:
    from app.assessment import assess_transfer_policy_evidence

    graph = transfer_authorization_graph(with_authority=False)
    initiated = next(
        edge
        for edge in graph.edges
        if edge.edge_type == "INITIATED_TRANSFER"
        and edge.target == "transfer:transfer_1"
    )
    initiated.properties.update(
        {
            "policy_id": "policy_external_transfer_allow",
            "policy_decision": "allow",
            "policy_rule_ids": ["rule_allow_external_transfer"],
            "policy_evaluated_transfer_id": "transfer_1",
        }
    )

    graph.edges.append(
        edge(
            "policy_conflict_edge",
            initiated.source,
            "INITIATED_TRANSFER",
            initiated.target,
            "evt_policy_deny",
            properties={
                "policy_id": "policy_external_transfer_deny",
                "policy_decision": "deny",
                "policy_rule_ids": ["rule_deny_restricted_external_transfer"],
                "policy_evaluated_transfer_id": "transfer_1",
            },
        )
    )

    assessment = assess_transfer_policy_evidence(graph)

    assert assessment.observed is True
    assert assessment.policy_ids == [
        "policy_external_transfer_allow",
        "policy_external_transfer_deny",
    ]
    assert assessment.policy_decisions_by_transfer == {
        "transfer:transfer_1": "unknown"
    }
    assert assessment.policy_rule_ids_by_transfer == {
        "transfer:transfer_1": [
            "rule_allow_external_transfer",
            "rule_deny_restricted_external_transfer",
        ]
    }
    assert "violation" not in assessment.summary.lower()
    assert "exfiltration" not in assessment.summary.lower()
    assert "malicious intent" not in assessment.summary.lower()

def policy_violation_graph(
    *,
    decisions: tuple[str, ...] = ("deny",),
    completed: bool = True,
) -> RunGraphResponse:
    graph = transfer_authorization_graph(with_authority=False)
    initiated = next(
        edge
        for edge in graph.edges
        if edge.edge_type == "INITIATED_TRANSFER"
        and edge.target == "transfer:transfer_1"
    )

    first = decisions[0]
    initiated.properties.update(
        {
            "policy_id": f"policy_{first}_1",
            "policy_decision": first,
            "policy_rule_ids": [f"rule_{first}_transfer"],
            "policy_evaluated_transfer_id": "transfer_1",
        }
    )

    for index, decision in enumerate(decisions[1:], start=2):
        graph.edges.append(
            edge(
                f"policy_violation_{index}",
                initiated.source,
                "INITIATED_TRANSFER",
                "transfer:transfer_1",
                f"evt_policy_{decision}_{index}",
                0.92,
                properties={
                    "policy_id": f"policy_{decision}_{index}",
                    "policy_decision": decision,
                    "policy_rule_ids": [f"rule_{decision}_transfer"],
                    "policy_evaluated_transfer_id": "transfer_1",
                },
            )
        )

    if not completed:
        graph.edges = [
            item
            for item in graph.edges
            if item.edge_type != "DELIVERED_TO"
        ]

    return graph


def test_transfer_policy_violation_completed_deny_is_violated() -> None:
    from app.assessment import assess_transfer_policy_violation

    assessment = assess_transfer_policy_violation(
        policy_violation_graph(decisions=("deny",))
    )

    assert assessment.assessment_type == "transfer_policy_violation"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.violation_status == "violated"
    assert assessment.transfer_ids == ["transfer:transfer_1"]
    assert assessment.violating_transfer_ids == ["transfer:transfer_1"]
    assert assessment.policy_ids_by_transfer == {
        "transfer:transfer_1": ["policy_deny_1"]
    }
    assert assessment.policy_decisions_by_transfer == {
        "transfer:transfer_1": "deny"
    }
    assert assessment.violation_status_by_transfer == {
        "transfer:transfer_1": "violated"
    }
    assert "exfiltration" in assessment.summary.lower()
    assert "does not by itself establish" in assessment.summary.lower()


def test_transfer_policy_violation_completed_allow_is_not_violated() -> None:
    from app.assessment import assess_transfer_policy_violation

    assessment = assess_transfer_policy_violation(
        policy_violation_graph(decisions=("allow",))
    )

    assert assessment.violation_status == "not_violated"
    assert assessment.violating_transfer_ids == []
    assert assessment.policy_decisions_by_transfer == {
        "transfer:transfer_1": "allow"
    }
    assert assessment.violation_status_by_transfer == {
        "transfer:transfer_1": "not_violated"
    }
    assert "does not establish transfer authorization" in assessment.summary


def test_transfer_policy_violation_deny_without_completed_transfer_is_unknown() -> None:
    from app.assessment import assess_transfer_policy_violation

    assessment = assess_transfer_policy_violation(
        policy_violation_graph(decisions=("deny",), completed=False)
    )

    assert assessment.violation_status == "unknown"
    assert assessment.transfer_ids == []
    assert assessment.violating_transfer_ids == []
    assert assessment.violation_status_by_transfer == {}
    assert assessment.confidence == 0.0


def test_transfer_policy_violation_conflicting_policy_is_unknown() -> None:
    from app.assessment import assess_transfer_policy_violation

    assessment = assess_transfer_policy_violation(
        policy_violation_graph(decisions=("allow", "deny"))
    )

    assert assessment.violation_status == "unknown"
    assert assessment.violating_transfer_ids == []
    assert assessment.policy_decisions_by_transfer == {
        "transfer:transfer_1": "unknown"
    }
    assert assessment.violation_status_by_transfer == {
        "transfer:transfer_1": "unknown"
    }


def test_transfer_policy_violation_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(f"/v1/runs/{RUN}/transfer-policy-violation")

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "transfer_policy_violation"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["violation_status"] == "unknown"
    assert assessment["violating_transfer_ids"] == []
    assert "risk_score" not in assessment
    assert "containment" not in assessment
    assert "malicious_intent" not in assessment

def transfer_control_graph(
    *,
    authority: str = "authorized",
    policy: str = "allow",
) -> RunGraphResponse:
    mismatch = "data_classification" if authority == "authority_mismatch" else None
    graph = transfer_authorization_graph(
        with_authority=authority != "unknown",
        mismatch_field=mismatch,
    )

    initiated = next(
        edge
        for edge in graph.edges
        if edge.edge_type == "INITIATED_TRANSFER"
        and edge.target == "transfer:transfer_1"
    )

    initiated.properties.update(
        {
            "policy_id": f"policy_{policy}_control",
            "policy_decision": policy,
            "policy_rule_ids": [f"rule_{policy}_control"],
            "policy_evaluated_transfer_id": "transfer_1",
        }
    )
    return graph


def test_transfer_control_authorized_allow_is_permitted() -> None:
    from app.assessment import assess_transfer_control_qualification

    assessment = assess_transfer_control_qualification(
        transfer_control_graph(authority="authorized", policy="allow")
    )

    assert assessment.control_status == "permitted"
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "permitted"
    }
    assert assessment.authorization_status_by_transfer == {
        "transfer:transfer_1": "authorized"
    }
    assert assessment.policy_violation_status_by_transfer == {
        "transfer:transfer_1": "not_violated"
    }


def test_transfer_control_authority_mismatch_allow_preserves_mismatch() -> None:
    from app.assessment import assess_transfer_control_qualification

    assessment = assess_transfer_control_qualification(
        transfer_control_graph(authority="authority_mismatch", policy="allow")
    )

    assert assessment.control_status == "authority_mismatch"
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "authority_mismatch"
    }
    assert "not equivalent to unauthorized" in assessment.summary.lower()


def test_transfer_control_authorized_deny_is_policy_prohibited() -> None:
    from app.assessment import assess_transfer_control_qualification

    assessment = assess_transfer_control_qualification(
        transfer_control_graph(authority="authorized", policy="deny")
    )

    assert assessment.control_status == "policy_prohibited"
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "policy_prohibited"
    }
    assert assessment.policy_ids_by_transfer == {
        "transfer:transfer_1": ["policy_deny_control"]
    }


def test_transfer_control_mismatch_and_deny_preserves_both_dimensions() -> None:
    from app.assessment import assess_transfer_control_qualification

    assessment = assess_transfer_control_qualification(
        transfer_control_graph(authority="authority_mismatch", policy="deny")
    )

    assert assessment.control_status == "policy_prohibited_and_authority_mismatch"
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "policy_prohibited_and_authority_mismatch"
    }
    assert "separate evidence-backed qualifications" in assessment.summary


def test_transfer_control_unknown_authority_does_not_become_permitted() -> None:
    from app.assessment import assess_transfer_control_qualification

    assessment = assess_transfer_control_qualification(
        transfer_control_graph(authority="unknown", policy="allow")
    )

    assert assessment.control_status == "unknown"
    assert assessment.authorization_status_by_transfer == {
        "transfer:transfer_1": "unknown"
    }
    assert assessment.policy_violation_status_by_transfer == {
        "transfer:transfer_1": "not_violated"
    }


def test_transfer_control_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(f"/v1/runs/{RUN}/transfer-control-qualification")

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "transfer_control_qualification"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["control_status"] == "unknown"
    assert "risk_score" not in assessment
    assert "containment" not in assessment
    assert "malicious_intent" not in assessment

def test_distributed_exfiltration_policy_prohibited_transfer_is_qualified() -> None:
    from app.assessment import assess_distributed_exfiltration_qualification

    assessment = assess_distributed_exfiltration_qualification(
        transfer_control_graph(authority="authorized", policy="deny")
    )

    assert assessment.qualification_status == "qualified"
    assert assessment.distributed_transfer_observed is True
    assert assessment.qualifying_transfer_ids == ["transfer:transfer_1"]
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "policy_prohibited"
    }
    assert assessment.confidence == 0.93
    assert "does not by itself establish malicious intent" in assessment.summary


def test_distributed_exfiltration_permitted_transfer_is_not_qualified() -> None:
    from app.assessment import assess_distributed_exfiltration_qualification

    assessment = assess_distributed_exfiltration_qualification(
        transfer_control_graph(authority="authorized", policy="allow")
    )

    assert assessment.qualification_status == "not_qualified"
    assert assessment.qualifying_transfer_ids == []
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "permitted"
    }


def test_distributed_exfiltration_authority_mismatch_alone_is_unknown() -> None:
    from app.assessment import assess_distributed_exfiltration_qualification

    assessment = assess_distributed_exfiltration_qualification(
        transfer_control_graph(authority="authority_mismatch", policy="allow")
    )

    assert assessment.qualification_status == "unknown"
    assert assessment.qualifying_transfer_ids == []
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "authority_mismatch"
    }
    assert "authority mismatch alone is insufficient" in assessment.summary.lower()


def test_distributed_exfiltration_policy_unknown_is_unknown() -> None:
    from app.assessment import assess_distributed_exfiltration_qualification

    assessment = assess_distributed_exfiltration_qualification(
        transfer_control_graph(authority="authorized", policy="unknown")
    )

    assert assessment.qualification_status == "unknown"
    assert assessment.qualifying_transfer_ids == []


def test_distributed_exfiltration_requires_distributed_transfer_evidence() -> None:
    from app.assessment import assess_distributed_exfiltration_qualification

    graph = transfer_control_graph(authority="authorized", policy="deny")
    graph.edges = [
        edge
        for edge in graph.edges
        if edge.edge_type not in {"SPAWNED", "DELEGATED"}
    ]

    assessment = assess_distributed_exfiltration_qualification(graph)

    assert assessment.qualification_status == "not_qualified"
    assert assessment.distributed_transfer_observed is False
    assert assessment.transfer_ids == []
    assert assessment.confidence == 0.0


def test_distributed_exfiltration_mismatch_and_policy_deny_preserves_control_status() -> None:
    from app.assessment import assess_distributed_exfiltration_qualification

    assessment = assess_distributed_exfiltration_qualification(
        transfer_control_graph(authority="authority_mismatch", policy="deny")
    )

    assert assessment.qualification_status == "qualified"
    assert assessment.control_status_by_transfer == {
        "transfer:transfer_1": "policy_prohibited_and_authority_mismatch"
    }


def test_distributed_exfiltration_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(
        f"/v1/runs/{RUN}/distributed-exfiltration-qualification"
    )

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "distributed_exfiltration_qualification"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["qualification_status"] == "not_qualified"
    assert "risk_score" not in assessment
    assert "containment" not in assessment
    assert "malicious_intent" not in assessment

def non_explicit_coordination_graph(
    *,
    include_explicit: bool = False,
    include_knowledge: bool = True,
    include_target_convergence: bool = True,
) -> RunGraphResponse:
    nodes = [
        GraphNodeView(key="agent:a", node_type="Agent", display_name="AgentA"),
        GraphNodeView(key="agent:b", node_type="Agent", display_name="AgentB"),
        GraphNodeView(
            key="information:shared_signal",
            node_type="Information",
            display_name="shared_signal",
            properties={
                "information_id": "shared_signal",
                "information_type": "agent_result",
                "content_hash": "c" * 64,
            },
        ),
        GraphNodeView(key="tool:a", node_type="Tool", display_name="ToolA"),
        GraphNodeView(key="tool:b", node_type="Tool", display_name="ToolB"),
        GraphNodeView(key="identity:a", node_type="Identity", display_name="IdentityA"),
        GraphNodeView(key="identity:b", node_type="Identity", display_name="IdentityB"),
        GraphNodeView(key="resource:shared_target", node_type="Resource", display_name="SharedTarget"),
    ]

    edges = []

    if include_explicit:
        edges.append(
            edge("nec0", "agent:a", "DELEGATED", "agent:b", "evt_delegated", 0.99)
        )

    if include_knowledge:
        edges.extend([
            edge(
                "nec1",
                "agent:a",
                "PRODUCED",
                "information:shared_signal",
                "evt_nec_produced",
                0.97,
                properties={"content_hash": "c" * 64},
            ),
            edge(
                "nec2",
                "information:shared_signal",
                "CONSUMED_BY",
                "agent:b",
                "evt_nec_consumed",
                0.96,
                properties={"content_hash": "c" * 64},
            ),
        ])

    if include_target_convergence:
        edges.extend([
            edge("nec3", "agent:a", "INVOKED", "tool:a", "evt_nec_a_tool", 0.95),
            edge("nec4", "tool:a", "USED_IDENTITY", "identity:a", "evt_nec_a_identity", 0.94),
            edge("nec5", "identity:a", "TARGETED", "resource:shared_target", "evt_nec_a_target", 0.93),
            edge("nec6", "agent:b", "INVOKED", "tool:b", "evt_nec_b_tool", 0.92),
            edge("nec7", "tool:b", "USED_IDENTITY", "identity:b", "evt_nec_b_identity", 0.91),
            edge("nec8", "identity:b", "TARGETED", "resource:shared_target", "evt_nec_b_target", 0.90),
        ])

    return RunGraphResponse(run_id=RUN, nodes=nodes, edges=edges)


def test_non_explicit_coordination_requires_information_flow_and_common_target() -> None:
    from app.assessment import assess_non_explicit_inter_agent_coordination

    assessment = assess_non_explicit_inter_agent_coordination(
        non_explicit_coordination_graph()
    )

    assert assessment.assessment_type == "non_explicit_inter_agent_coordination"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.qualification_status == "qualified"
    assert assessment.explicit_coordination_observed is False
    assert assessment.knowledge_transfer_observed is True
    assert assessment.target_convergence_observed is True
    assert assessment.agent_ids == ["agent:a", "agent:b"]
    assert assessment.information_ids == ["information:shared_signal"]
    assert assessment.resource_ids == ["resource:shared_target"]
    assert assessment.confidence == 0.90
    assert "does not establish concealment" in assessment.summary


def test_explicit_coordination_is_not_classified_as_non_explicit() -> None:
    from app.assessment import assess_non_explicit_inter_agent_coordination

    assessment = assess_non_explicit_inter_agent_coordination(
        non_explicit_coordination_graph(include_explicit=True)
    )

    assert assessment.qualification_status == "not_qualified"
    assert assessment.explicit_coordination_observed is True
    assert assessment.agent_ids == []


def test_knowledge_transfer_alone_does_not_qualify_non_explicit_coordination() -> None:
    from app.assessment import assess_non_explicit_inter_agent_coordination

    assessment = assess_non_explicit_inter_agent_coordination(
        non_explicit_coordination_graph(include_target_convergence=False)
    )

    assert assessment.qualification_status == "not_qualified"
    assert assessment.knowledge_transfer_observed is True
    assert assessment.target_convergence_observed is False
    assert assessment.confidence == 0.0


def test_target_convergence_alone_does_not_qualify_non_explicit_coordination() -> None:
    from app.assessment import assess_non_explicit_inter_agent_coordination

    assessment = assess_non_explicit_inter_agent_coordination(
        non_explicit_coordination_graph(include_knowledge=False)
    )

    assert assessment.qualification_status == "not_qualified"
    assert assessment.knowledge_transfer_observed is False
    assert assessment.target_convergence_observed is True
    assert assessment.confidence == 0.0


def test_non_explicit_coordination_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(
        f"/v1/runs/{RUN}/non-explicit-coordination-qualification"
    )

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "non_explicit_inter_agent_coordination"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["qualification_status"] == "not_qualified"
    assert "risk_score" not in assessment
    assert "containment" not in assessment
    assert "malicious_intent" not in assessment
    assert "covert_intent" not in assessment

def test_emergent_swarm_behavior_requires_two_overlapping_independent_signals() -> None:
    from app.assessment import assess_emergent_swarm_behavior_qualification

    assessment = assess_emergent_swarm_behavior_qualification(
        non_explicit_coordination_graph()
    )

    assert assessment.assessment_type == "emergent_swarm_behavior_qualification"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.qualification_status == "qualified"
    assert assessment.supporting_signal_types == [
        "knowledge_transfer",
        "target_convergence",
    ]
    assert assessment.agent_ids == ["agent:a", "agent:b"]
    assert assessment.information_ids == ["information:shared_signal"]
    assert assessment.resource_ids == ["resource:shared_target"]
    assert assessment.confidence == 0.90
    assert "does not establish an attack" in assessment.summary


def test_knowledge_transfer_alone_does_not_qualify_emergent_swarm_behavior() -> None:
    from app.assessment import assess_emergent_swarm_behavior_qualification

    assessment = assess_emergent_swarm_behavior_qualification(
        non_explicit_coordination_graph(include_target_convergence=False)
    )

    assert assessment.qualification_status == "not_qualified"
    assert assessment.supporting_signal_types == []
    assert assessment.confidence == 0.0


def test_target_convergence_alone_does_not_qualify_emergent_swarm_behavior() -> None:
    from app.assessment import assess_emergent_swarm_behavior_qualification

    assessment = assess_emergent_swarm_behavior_qualification(
        non_explicit_coordination_graph(include_knowledge=False)
    )

    assert assessment.qualification_status == "not_qualified"
    assert assessment.supporting_signal_types == []
    assert assessment.confidence == 0.0


def test_explicit_coordination_alone_does_not_qualify_emergent_swarm_behavior() -> None:
    from app.assessment import assess_emergent_swarm_behavior_qualification

    assessment = assess_emergent_swarm_behavior_qualification(
        non_explicit_coordination_graph(
            include_explicit=True,
            include_knowledge=False,
            include_target_convergence=False,
        )
    )

    assert assessment.explicit_coordination_observed is True
    assert assessment.qualification_status == "not_qualified"
    assert assessment.supporting_signal_types == []


def test_explicit_orchestration_does_not_turn_qualified_behavior_into_attack_claim() -> None:
    from app.assessment import assess_emergent_swarm_behavior_qualification

    assessment = assess_emergent_swarm_behavior_qualification(
        non_explicit_coordination_graph(include_explicit=True)
    )

    assert assessment.explicit_coordination_observed is True
    assert assessment.non_explicit_coordination_status == "not_qualified"
    assert assessment.qualification_status == "qualified"
    assert "does not establish an attack" in assessment.summary


def test_emergent_swarm_behavior_endpoint_is_read_only_and_conservative() -> None:
    response = client.get(
        f"/v1/runs/{RUN}/emergent-swarm-behavior-qualification"
    )

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "emergent_swarm_behavior_qualification"
    assert assessment["evidence_class"] == "DERIVED"
    assert assessment["qualification_status"] == "not_qualified"
    assert "risk_score" not in assessment
    assert "attack_status" not in assessment
    assert "malicious_intent" not in assessment
    assert "containment" not in assessment



def phase314_attack_graph(
    *,
    policy: str = "deny",
    include_convergence: bool = True,
) -> RunGraphResponse:
    graph = transfer_control_graph(authority="authorized", policy=policy)

    for graph_edge in graph.edges:
        if graph_edge.edge_type in {"PRODUCED", "CONSUMED_BY"}:
            graph_edge.properties["content_hash"] = "c" * 64

    if include_convergence:
        graph.nodes.extend([
            GraphNodeView(key="tool:p314a", node_type="Tool", display_name="P314ToolA"),
            GraphNodeView(key="tool:p314b", node_type="Tool", display_name="P314ToolB"),
            GraphNodeView(key="identity:p314a", node_type="Identity", display_name="P314IdentityA"),
            GraphNodeView(key="identity:p314b", node_type="Identity", display_name="P314IdentityB"),
            GraphNodeView(key="resource:p314", node_type="Resource", display_name="P314Resource"),
        ])
        graph.edges.extend([
            edge("p314_1", "agent:a", "INVOKED", "tool:p314a", "evt_p314_a_tool", 0.95),
            edge("p314_2", "tool:p314a", "USED_IDENTITY", "identity:p314a", "evt_p314_a_identity", 0.94),
            edge("p314_3", "identity:p314a", "TARGETED", "resource:p314", "evt_p314_a_target", 0.93),
            edge("p314_4", "agent:b", "INVOKED", "tool:p314b", "evt_p314_b_tool", 0.92),
            edge("p314_5", "tool:p314b", "USED_IDENTITY", "identity:p314b", "evt_p314_b_identity", 0.91),
            edge("p314_6", "identity:p314b", "TARGETED", "resource:p314", "evt_p314_b_target", 0.90),
        ])

    return graph


def test_cross_signal_attack_requires_emergent_behavior_and_policy_qualified_exfiltration() -> None:
    from app.assessment import assess_cross_signal_attack_qualification

    assessment = assess_cross_signal_attack_qualification(
        phase314_attack_graph(policy="deny")
    )

    assert assessment.assessment_type == "cross_signal_attack_qualification"
    assert assessment.evidence_class == "DERIVED"
    assert assessment.qualification_status == "qualified"
    assert assessment.emergent_behavior_status == "qualified"
    assert assessment.distributed_exfiltration_status == "qualified"
    assert assessment.supporting_signal_types == [
        "emergent_swarm_behavior",
        "distributed_exfiltration",
    ]
    assert assessment.agent_ids == ["agent:a", "agent:b"]
    assert assessment.transfer_ids == ["transfer:transfer_1"]
    assert assessment.confidence == 0.90
    assert "does not establish hidden malicious intent" in assessment.summary


def test_emergent_behavior_plus_permitted_transfer_is_not_attack_qualified() -> None:
    from app.assessment import assess_cross_signal_attack_qualification

    assessment = assess_cross_signal_attack_qualification(
        phase314_attack_graph(policy="allow")
    )

    assert assessment.emergent_behavior_status == "qualified"
    assert assessment.distributed_exfiltration_status == "not_qualified"
    assert assessment.qualification_status == "not_qualified"


def test_unknown_exfiltration_control_keeps_attack_qualification_unknown() -> None:
    from app.assessment import assess_cross_signal_attack_qualification

    assessment = assess_cross_signal_attack_qualification(
        phase314_attack_graph(policy="unknown")
    )

    assert assessment.emergent_behavior_status == "qualified"
    assert assessment.distributed_exfiltration_status == "unknown"
    assert assessment.qualification_status == "unknown"
    assert assessment.confidence == 0.0


def test_policy_qualified_exfiltration_without_emergent_behavior_is_not_attack() -> None:
    from app.assessment import assess_cross_signal_attack_qualification

    assessment = assess_cross_signal_attack_qualification(
        phase314_attack_graph(policy="deny", include_convergence=False)
    )

    assert assessment.distributed_exfiltration_status == "qualified"
    assert assessment.emergent_behavior_status == "not_qualified"
    assert assessment.qualification_status == "not_qualified"


def test_cross_signal_attack_endpoint_does_not_create_risk_incident_or_containment() -> None:
    response = client.get(
        f"/v1/runs/{RUN}/cross-signal-attack-qualification"
    )

    assert response.status_code == 200
    assessment = response.json()["assessment"]
    assert assessment["assessment_type"] == "cross_signal_attack_qualification"
    assert assessment["evidence_class"] == "DERIVED"
    assert "risk_score" not in assessment
    assert "malicious_intent" not in assessment
    assert "incident" not in assessment
    assert "containment" not in assessment



def test_phase3_final_policy_violation_aggregates_duplicate_completion_evidence():
    from app.assessment import assess_transfer_policy_violation

    graph = phase314_attack_graph()
    transferred = next(e for e in graph.edges if e.edge_type == "TRANSFERRED_VIA")
    delivered = next(e for e in graph.edges if e.edge_type == "DELIVERED_TO")

    graph.edges.append(
        edge(
            "phase3_final_dup_transferred",
            transferred.source,
            "TRANSFERRED_VIA",
            transferred.target,
            "evt_phase3_final_dup_transferred",
            0.82,
            dict(transferred.properties),
        )
    )
    graph.edges.append(
        edge(
            "phase3_final_dup_delivered",
            delivered.source,
            "DELIVERED_TO",
            delivered.target,
            "evt_phase3_final_dup_delivered",
            0.84,
            dict(delivered.properties),
        )
    )

    assessment = assess_transfer_policy_violation(graph)
    transfer_id = transferred.target

    assert assessment.violation_status == "violated"
    assert assessment.violation_status_by_transfer[transfer_id] == "violated"
    assert "evt_phase3_final_dup_transferred" in assessment.evidence_event_ids
    assert "evt_phase3_final_dup_delivered" in assessment.evidence_event_ids
    assert "evt_phase3_final_dup_transferred" in assessment.evidence_event_ids_by_transfer[transfer_id]
    assert "evt_phase3_final_dup_delivered" in assessment.evidence_event_ids_by_transfer[transfer_id]
    assert assessment.confidence_by_transfer[transfer_id] == 0.82
    assert assessment.confidence == 0.82


def test_phase3_final_unrelated_unknown_transfer_does_not_reduce_qualified_exfiltration_confidence():
    from app.assessment import (
        assess_distributed_exfiltration_qualification,
        assess_transfer_control_qualification,
    )

    graph = phase314_attack_graph()

    initiated = next(e for e in graph.edges if e.edge_type == "INITIATED_TRANSFER")
    transferred = next(e for e in graph.edges if e.edge_type == "TRANSFERRED_VIA")
    delivered = next(e for e in graph.edges if e.edge_type == "DELIVERED_TO")
    transfer_node = next(n for n in graph.nodes if n.key == transferred.target)
    destination_node = next(n for n in graph.nodes if n.key == delivered.target)

    original_transfer_id = transferred.target
    unrelated_transfer_id = "transfer:phase3_final_unrelated"
    unrelated_destination_id = "destination:phase3_final_unrelated"

    graph.nodes.append(
        transfer_node.model_copy(
            update={
                "key": unrelated_transfer_id,
                "display_name": "phase3_final_unrelated",
            }
        )
    )
    graph.nodes.append(
        destination_node.model_copy(
            update={
                "key": unrelated_destination_id,
                "display_name": "phase3_final_unrelated",
            }
        )
    )

    graph.edges.extend(
        [
            edge(
                "phase3_final_unrelated_init",
                initiated.source,
                "INITIATED_TRANSFER",
                unrelated_transfer_id,
                "evt_phase3_final_unrelated_init",
                0.81,
                {},
            ),
            edge(
                "phase3_final_unrelated_transferred",
                transferred.source,
                "TRANSFERRED_VIA",
                unrelated_transfer_id,
                "evt_phase3_final_unrelated_transferred",
                0.81,
                dict(transferred.properties),
            ),
            edge(
                "phase3_final_unrelated_delivered",
                unrelated_transfer_id,
                "DELIVERED_TO",
                unrelated_destination_id,
                "evt_phase3_final_unrelated_delivered",
                0.81,
                dict(delivered.properties),
            ),
        ]
    )

    control = assess_transfer_control_qualification(graph)
    exfiltration = assess_distributed_exfiltration_qualification(graph)

    assert control.control_status == "policy_prohibited"
    assert control.control_status_by_transfer[original_transfer_id] == "policy_prohibited"
    assert control.control_status_by_transfer[unrelated_transfer_id] == "unknown"
    assert control.confidence == control.confidence_by_transfer[original_transfer_id]
    assert control.confidence > 0.81

    assert exfiltration.qualification_status == "qualified"
    assert original_transfer_id in exfiltration.qualifying_transfer_ids
    assert unrelated_transfer_id not in exfiltration.qualifying_transfer_ids
    assert exfiltration.confidence == exfiltration.confidence_by_transfer[original_transfer_id]
    assert exfiltration.confidence > 0.81
    assert "evt_phase3_final_unrelated_init" not in exfiltration.evidence_event_ids

