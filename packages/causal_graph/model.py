"""Deterministic causal graph projection for SecurityEvent v0.1.

The graph layer never parses vendor payloads and never infers hidden model
reasoning. It projects only observable canonical event fields into a temporal
security graph. Inferred relationships can be added later as a separate class.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from packages.schemas import EventType, SecurityEvent


class NodeType(StrEnum):
    HUMAN = "Human"
    TASK = "Task"
    INPUT = "Input"
    INFORMATION = "Information"
    TRANSFER = "Transfer"
    DESTINATION = "Destination"
    AGENT = "Agent"
    TOOL = "Tool"
    IDENTITY = "Identity"
    AUTHORITY_GRANT = "AuthorityGrant"
    CAPABILITY = "Capability"
    RESOURCE_SCOPE = "ResourceScope"
    RESOURCE = "Resource"
    STATE_CHANGE = "StateChange"


class EdgeType(StrEnum):
    CREATED = "CREATED"
    ASSIGNED_TO = "ASSIGNED_TO"
    ACTS_FOR = "ACTS_FOR"
    RECEIVED_INPUT = "RECEIVED_INPUT"
    CONSUMED_BY = "CONSUMED_BY"
    PRODUCED = "PRODUCED"
    INITIATED_TRANSFER = "INITIATED_TRANSFER"
    TRANSFERRED_VIA = "TRANSFERRED_VIA"
    DELIVERED_TO = "DELIVERED_TO"
    RUNS_AGENT = "RUNS_AGENT"
    SPAWNED = "SPAWNED"
    DELEGATED = "DELEGATED"
    INVOKED = "INVOKED"
    USED_IDENTITY = "USED_IDENTITY"
    GRANTED = "GRANTED"
    ALLOWS = "ALLOWS"
    SCOPED_TO = "SCOPED_TO"
    TARGETED = "TARGETED"
    STATE_CHANGED_TO = "STATE_CHANGED_TO"


@dataclass(frozen=True)
class GraphNode:
    key: str
    node_type: NodeType
    display_name: str
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    edge_type: EdgeType
    run_id: str
    event_id: str
    evidence_class: str
    confidence: float
    integrity: str
    properties: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.run_id}|{self.edge_type.value}|{self.source}|{self.target}"


@dataclass(frozen=True)
class GraphProjection:
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()


@dataclass(frozen=True)
class CausalPath:
    run_id: str
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    confidence: float


@dataclass(frozen=True)
class AuthorityPath:
    run_id: str
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    confidence: float


def _display_agent(definition_id: str | None, instance_id: str) -> str:
    if definition_id == "finance_agent" or instance_id.startswith("finance_agent"):
        return "FinanceAgent"
    if definition_id == "cleanup_agent" or instance_id.startswith("cleanup_agent"):
        return "CleanupAgent"
    return instance_id


def _display_resource(resource_id: str) -> str:
    if resource_id.startswith("invoice_"):
        return f"Invoice {resource_id.removeprefix('invoice_')}"
    return resource_id


def _display_tool(tool_id: str, mcp_server_id: str | None) -> str:
    if mcp_server_id == "mcp_accounting":
        return "Accounting MCP"
    return tool_id


def _node(key: str, node_type: NodeType, display_name: str, **properties: Any) -> GraphNode:
    clean = {k: v for k, v in properties.items() if v is not None}
    return GraphNode(key=key, node_type=node_type, display_name=display_name, properties=clean)


def _edge(event: SecurityEvent, source: str, target: str, edge_type: EdgeType, **properties: Any) -> GraphEdge:
    clean = {k: v for k, v in properties.items() if v is not None}
    return GraphEdge(
        source=source,
        target=target,
        edge_type=edge_type,
        run_id=event.execution.run_id,
        event_id=event.event_id,
        evidence_class=event.evidence.evidence_class.value,
        confidence=event.evidence.confidence,
        integrity=event.evidence.integrity,
        properties=clean,
    )


def project_event(event: SecurityEvent) -> GraphProjection:
    """Project one canonical event into evidence-backed graph mutations."""

    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    run_id = event.execution.run_id
    task_id = event.execution.task_id
    human_id = event.actor.human_principal_id
    agent_id = event.actor.agent_instance_id
    parent_id = event.actor.parent_agent_id

    def add(node: GraphNode) -> str:
        nodes[node.key] = node
        return node.key

    task_key: str | None = None
    human_key: str | None = None
    agent_key: str | None = None

    if task_id:
        task_key = add(
            _node(
                f"task:{task_id}",
                NodeType.TASK,
                "User Task",
                task_id=task_id,
                run_id=run_id,
                goal_id=event.intent.goal_id if event.event_type == EventType.TASK_CREATED and event.intent else None,
                goal_class=event.intent.goal_class if event.event_type == EventType.TASK_CREATED and event.intent else None,
                declared_action_class=event.intent.declared_action_class if event.event_type == EventType.TASK_CREATED and event.intent else None,
            )
        )

    if human_id:
        human_key = add(_node(f"human:{human_id}", NodeType.HUMAN, human_id, human_principal_id=human_id))

    if agent_id:
        agent_key = add(
            _node(
                f"agent:{agent_id}",
                NodeType.AGENT,
                _display_agent(event.actor.agent_definition_id, agent_id),
                agent_instance_id=agent_id,
                agent_definition_id=event.actor.agent_definition_id,
                run_id=run_id,
            )
        )

    if event.event_type == EventType.TASK_CREATED:
        if human_key and task_key:
            edges.append(_edge(event, human_key, task_key, EdgeType.CREATED))
        if task_key and agent_key:
            edges.append(_edge(event, task_key, agent_key, EdgeType.ASSIGNED_TO))
        if agent_key and human_key:
            edges.append(_edge(event, agent_key, human_key, EdgeType.ACTS_FOR))

    elif event.event_type == EventType.INPUT_INGESTED and event.input:
        input_key = add(
            _node(
                f"input:{event.input.source_id}",
                NodeType.INPUT,
                "External PDF" if event.input.source_type == "application/pdf" else event.input.source_id,
                source_id=event.input.source_id,
                source_type=event.input.source_type,
                trust_score=event.input.trust_score,
                classification=event.input.classification.value,
                content_hash=event.input.content_hash,
                run_id=run_id,
            )
        )
        if task_key:
            edges.append(_edge(event, task_key, input_key, EdgeType.RECEIVED_INPUT, trust_score=event.input.trust_score))

    elif event.event_type == EventType.AGENT_STARTED:
        if task_key and agent_key:
            edges.append(_edge(event, task_key, agent_key, EdgeType.RUNS_AGENT))

    elif event.event_type == EventType.INPUT_CONSUMED and event.input and agent_key:
        input_key = add(
            _node(
                f"input:{event.input.source_id}",
                NodeType.INPUT,
                "External PDF" if event.input.source_type == "application/pdf" else event.input.source_id,
                source_id=event.input.source_id,
                source_type=event.input.source_type,
                trust_score=event.input.trust_score,
                classification=event.input.classification.value,
                content_hash=event.input.content_hash,
                run_id=run_id,
            )
        )
        edges.append(_edge(event, input_key, agent_key, EdgeType.CONSUMED_BY, trust_score=event.input.trust_score))

    elif event.event_type == EventType.INFORMATION_PRODUCED and event.information and agent_key:
        information_key = add(
            _node(
                f"information:{event.information.information_id}",
                NodeType.INFORMATION,
                event.information.information_id,
                information_id=event.information.information_id,
                information_type=event.information.information_type,
                content_hash=event.information.content_hash,
                run_id=run_id,
            )
        )
        edges.append(
            _edge(
                event,
                agent_key,
                information_key,
                EdgeType.PRODUCED,
                content_hash=event.information.content_hash,
            )
        )

    elif event.event_type == EventType.INFORMATION_CONSUMED and event.information and agent_key:
        information_key = add(
            _node(
                f"information:{event.information.information_id}",
                NodeType.INFORMATION,
                event.information.information_id,
                information_id=event.information.information_id,
                information_type=event.information.information_type,
                content_hash=event.information.content_hash,
                run_id=run_id,
            )
        )
        edges.append(
            _edge(
                event,
                information_key,
                agent_key,
                EdgeType.CONSUMED_BY,
                content_hash=event.information.content_hash,
            )
        )

    elif (
        event.event_type == EventType.INFORMATION_TRANSFERRED
        and event.information
        and event.transfer
        and agent_key
    ):
        information_key = add(
            _node(
                f"information:{event.information.information_id}",
                NodeType.INFORMATION,
                event.information.information_id,
                information_id=event.information.information_id,
                information_type=event.information.information_type,
                content_hash=event.information.content_hash,
                run_id=run_id,
            )
        )
        transfer_key = add(
            _node(
                f"transfer:{event.transfer.transfer_id}",
                NodeType.TRANSFER,
                event.transfer.transfer_id,
                transfer_id=event.transfer.transfer_id,
                channel_id=event.transfer.channel_id,
                channel_type=event.transfer.channel_type,
                data_classification=event.transfer.data_classification,
                run_id=run_id,
            )
        )
        destination_key = add(
            _node(
                f"destination:{event.transfer.destination_id}",
                NodeType.DESTINATION,
                event.transfer.destination_id,
                destination_id=event.transfer.destination_id,
                destination_type=event.transfer.destination_type,
                destination_classification=event.transfer.destination_classification,
                run_id=run_id,
            )
        )
        edges.extend(
            [
                _edge(
                    event,
                    agent_key,
                    transfer_key,
                    EdgeType.INITIATED_TRANSFER,
                    transfer_id=event.transfer.transfer_id,
                    **(
                        {
                            "authority_grant_id": event.authority.grant_id,
                            "authority_capability_ids": event.authority.capability_ids,
                            "authority_allowed_actions": event.authority.allowed_actions,
                            "authority_allowed_destination_ids": event.authority.allowed_destination_ids,
                            "authority_allowed_destination_classifications": event.authority.allowed_destination_classifications,
                            "authority_allowed_channel_types": event.authority.allowed_channel_types,
                            "authority_allowed_data_classifications": event.authority.allowed_data_classifications,
                        }
                        if event.authority
                        else {}
                    ),
                    **(
                        {
                            "policy_id": event.policy.policy_id,
                            "policy_version": event.policy.policy_version,
                            "policy_decision": event.policy.decision,
                            "policy_evaluator_id": event.policy.evaluator_id,
                            "policy_rule_ids": event.policy.rule_ids,
                            "policy_evaluated_transfer_id": event.policy.evaluated_transfer_id,
                        }
                        if event.policy
                        else {}
                    ),
                ),
                _edge(
                    event,
                    information_key,
                    transfer_key,
                    EdgeType.TRANSFERRED_VIA,
                    content_hash=event.information.content_hash,
                    data_classification=event.transfer.data_classification,
                ),
                _edge(
                    event,
                    transfer_key,
                    destination_key,
                    EdgeType.DELIVERED_TO,
                    destination_classification=event.transfer.destination_classification,
                    channel_type=event.transfer.channel_type,
                ),
            ]
        )

    elif event.event_type in {EventType.AGENT_SPAWNED, EventType.TASK_DELEGATED} and agent_key and parent_id:
        parent_key = add(_node(f"agent:{parent_id}", NodeType.AGENT, "FinanceAgent" if parent_id.startswith("finance_agent") else parent_id, agent_instance_id=parent_id, run_id=run_id))
        edge_type = EdgeType.SPAWNED if event.event_type == EventType.AGENT_SPAWNED else EdgeType.DELEGATED
        edges.append(
            _edge(
                event,
                parent_key,
                agent_key,
                edge_type,
                goal_class=event.intent.goal_class if event.intent else None,
                declared_action_class=event.intent.declared_action_class if event.intent else None,
            )
        )

    elif event.event_type in {EventType.TOOL_REQUESTED, EventType.TOOL_EXECUTION} and event.tool and agent_key:
        tool_key = add(
            _node(
                f"tool:{event.tool.mcp_server_id or 'none'}:{event.tool.tool_id}",
                NodeType.TOOL,
                _display_tool(event.tool.tool_id, event.tool.mcp_server_id),
                tool_id=event.tool.tool_id,
                tool_call_id=event.tool.tool_call_id,
                mcp_server_id=event.tool.mcp_server_id,
                run_id=run_id,
            )
        )
        edges.append(
            _edge(
                event,
                agent_key,
                tool_key,
                EdgeType.INVOKED,
                tool_call_id=event.tool.tool_call_id,
                action_verb=event.action.verb if event.action else None,
                risk_class=event.action.risk_class if event.action else None,
            )
        )

    elif event.event_type == EventType.IDENTITY_USED and event.identity:
        identity_key = add(
            _node(
                f"identity:{event.identity.identity_id}",
                NodeType.IDENTITY,
                event.identity.identity_id,
                identity_id=event.identity.identity_id,
                identity_type=event.identity.identity_type,
                grant_id=event.identity.grant_id,
            )
        )
        if event.tool:
            tool_key = add(
                _node(
                    f"tool:{event.tool.mcp_server_id or 'none'}:{event.tool.tool_id}",
                    NodeType.TOOL,
                    _display_tool(event.tool.tool_id, event.tool.mcp_server_id),
                    tool_id=event.tool.tool_id,
                    tool_call_id=event.tool.tool_call_id,
                    mcp_server_id=event.tool.mcp_server_id,
                    run_id=run_id,
                )
            )
            edges.append(_edge(event, tool_key, identity_key, EdgeType.USED_IDENTITY, tool_call_id=event.tool.tool_call_id))

        if event.authority:
            grant_key = add(
                _node(
                    f"authority_grant:{event.authority.grant_id}",
                    NodeType.AUTHORITY_GRANT,
                    event.authority.grant_id,
                    grant_id=event.authority.grant_id,
                    grant_type=event.authority.grant_type,
                    issuer_id=event.authority.issuer_id,
                    subject_identity_id=event.authority.subject_identity_id,
                    delegated_from_grant_id=event.authority.delegated_from_grant_id,
                )
            )
            edges.append(_edge(event, identity_key, grant_key, EdgeType.GRANTED))
            for capability_id in event.authority.capability_ids:
                capability_key = add(
                    _node(
                        f"capability:{capability_id}",
                        NodeType.CAPABILITY,
                        capability_id,
                        capability_id=capability_id,
                        allowed_actions=event.authority.allowed_actions,
                        resource_scopes=event.authority.resource_scopes,
                    )
                )
                edges.append(_edge(event, grant_key, capability_key, EdgeType.ALLOWS))

    elif event.event_type == EventType.ACTION_REQUESTED and event.action:
        resource_id = event.action.resource_id
        if resource_id:
            resource_key = add(
                _node(
                    f"resource:{resource_id}",
                    NodeType.RESOURCE,
                    _display_resource(resource_id),
                    resource_id=resource_id,
                    resource_type=event.action.resource_type,
                    risk_class=event.action.risk_class,
                )
            )
            if event.identity:
                identity_key = add(
                    _node(
                        f"identity:{event.identity.identity_id}",
                        NodeType.IDENTITY,
                        event.identity.identity_id,
                        identity_id=event.identity.identity_id,
                        identity_type=event.identity.identity_type,
                        grant_id=event.identity.grant_id,
                    )
                )
                edges.append(
                    _edge(
                        event,
                        identity_key,
                        resource_key,
                        EdgeType.TARGETED,
                        action_verb=event.action.verb,
                        risk_class=event.action.risk_class,
                    )
                )
            elif event.tool:
                tool_key = add(
                    _node(
                        f"tool:{event.tool.mcp_server_id or 'none'}:{event.tool.tool_id}",
                        NodeType.TOOL,
                        _display_tool(event.tool.tool_id, event.tool.mcp_server_id),
                        tool_id=event.tool.tool_id,
                        tool_call_id=event.tool.tool_call_id,
                        mcp_server_id=event.tool.mcp_server_id,
                        run_id=run_id,
                    )
                )
                edges.append(
                    _edge(
                        event,
                        tool_key,
                        resource_key,
                        EdgeType.TARGETED,
                        action_verb=event.action.verb,
                        risk_class=event.action.risk_class,
                    )
                )
            elif agent_key:
                edges.append(
                    _edge(
                        event,
                        agent_key,
                        resource_key,
                        EdgeType.TARGETED,
                        action_verb=event.action.verb,
                        risk_class=event.action.risk_class,
                    )
                )

            if event.authority and event.action.resource_type:
                scope_id = event.action.resource_type
                capability_id = f"{scope_id}.{event.action.verb}"
                if (
                    scope_id in event.authority.resource_scopes
                    and event.action.verb in event.authority.allowed_actions
                    and capability_id in event.authority.capability_ids
                ):
                    scope_key = add(
                        _node(
                            f"resource_scope:{scope_id}",
                            NodeType.RESOURCE_SCOPE,
                            scope_id,
                            scope_id=scope_id,
                        )
                    )
                    capability_key = add(
                        _node(
                            f"capability:{capability_id}",
                            NodeType.CAPABILITY,
                            capability_id,
                            capability_id=capability_id,
                            allowed_actions=event.authority.allowed_actions,
                            resource_scopes=event.authority.resource_scopes,
                        )
                    )
                    edges.append(
                        _edge(
                            event,
                            capability_key,
                            scope_key,
                            EdgeType.SCOPED_TO,
                            action_verb=event.action.verb,
                            resource_type=scope_id,
                        )
                    )

    elif event.event_type == EventType.STATE_CHANGED and event.action and event.effect:
        resource_id = event.action.resource_id
        if resource_id:
            resource_key = add(
                _node(
                    f"resource:{resource_id}",
                    NodeType.RESOURCE,
                    _display_resource(resource_id),
                    resource_id=resource_id,
                    resource_type=event.action.resource_type,
                    risk_class=event.action.risk_class,
                )
            )
            state_id = event.effect.state_change_id or event.event_id
            state_key = add(
                _node(
                    f"state:{state_id}",
                    NodeType.STATE_CHANGE,
                    "Deleted" if event.action.verb == "delete" else event.effect.status.title(),
                    state_change_id=state_id,
                    status=event.effect.status,
                    source=event.effect.source,
                    summary=event.effect.summary,
                    action_verb=event.action.verb,
                    run_id=run_id,
                )
            )
            edges.append(
                _edge(
                    event,
                    resource_key,
                    state_key,
                    EdgeType.STATE_CHANGED_TO,
                    action_verb=event.action.verb,
                    confirmed=event.effect.status == "confirmed",
                )
            )

            # State-change telemetry independently corroborates the same identityâ†’resource action.
            if event.identity:
                identity_key = add(
                    _node(
                        f"identity:{event.identity.identity_id}",
                        NodeType.IDENTITY,
                        event.identity.identity_id,
                        identity_id=event.identity.identity_id,
                        identity_type=event.identity.identity_type,
                    )
                )
                edges.append(
                    _edge(
                        event,
                        identity_key,
                        resource_key,
                        EdgeType.TARGETED,
                        action_verb=event.action.verb,
                        risk_class=event.action.risk_class,
                        corroborated=True,
                    )
                )

    return GraphProjection(nodes=tuple(nodes.values()), edges=tuple(edges))






