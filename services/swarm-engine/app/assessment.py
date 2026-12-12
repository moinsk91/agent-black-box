from __future__ import annotations

# PHASE3_FINAL_PER_TRANSFER_HARDENING

from .models import CollectiveExplorationAssessment, CoordinationAssessment, DistributedSensitiveTransferAssessment, KnowledgeTransferAssessment, RunGraphResponse, TargetConvergenceAssessment, TransferAuthorizationAssessment, TransferPolicyEvidenceAssessment, TransferPolicyViolationAssessment, TransferControlQualificationAssessment, DistributedExfiltrationQualificationAssessment, NonExplicitInterAgentCoordinationAssessment, EmergentSwarmBehaviorQualificationAssessment, CrossSignalAttackQualificationAssessment


COORDINATION_EDGE_TYPES = {"SPAWNED", "DELEGATED"}
SUPPORTING_EDGE_TYPES = {
    "SPAWNED",
    "DELEGATED",
    "INVOKED",
    "USED_IDENTITY",
    "TARGETED",
}


def assess_coordination(graph: RunGraphResponse) -> CoordinationAssessment:
    agents = sorted(
        node.key
        for node in graph.nodes
        if node.node_type == "Agent"
    )
    agent_set = set(agents)

    coordination_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type in COORDINATION_EDGE_TYPES
        and edge.source in agent_set
        and edge.target in agent_set
    ]

    observed = len(agent_set) >= 2 and bool(coordination_edges)

    tools = sorted(
        node.key
        for node in graph.nodes
        if node.node_type == "Tool"
    )
    identities = sorted(
        node.key
        for node in graph.nodes
        if node.node_type == "Identity"
    )
    resources = sorted(
        node.key
        for node in graph.nodes
        if node.node_type == "Resource"
    )

    supporting_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type in SUPPORTING_EDGE_TYPES
    ]

    evidence_event_ids = sorted(
        {
            event_id
            for edge in supporting_edges
            for event_id in edge.evidence_event_ids
        }
    )

    confidence = (
        min(edge.confidence for edge in coordination_edges)
        if coordination_edges
        else 0.0
    )

    edge_types = sorted({edge.edge_type for edge in coordination_edges})

    if observed:
        summary = (
            "Observed evidence shows multiple agents connected by explicit "
            "spawn or delegation relationships. This is structural coordination "
            "evidence only and does not by itself establish malicious swarm behavior."
        )
    else:
        summary = (
            "No evidence-backed multi-agent coordination relationship was observed "
            "in the available run graph."
        )

    return CoordinationAssessment(
        observed=observed,
        agent_count=len(agents),
        agent_ids=agents,
        coordination_edge_types=edge_types,
        tool_ids=tools,
        identity_ids=identities,
        resource_ids=resources,
        evidence_event_ids=evidence_event_ids,
        confidence=confidence,
        summary=summary,
    )


def assess_target_convergence(graph: RunGraphResponse) -> TargetConvergenceAssessment:
    agent_set = {
        node.key
        for node in graph.nodes
        if node.node_type == "Agent"
    }
    resource_set = {
        node.key
        for node in graph.nodes
        if node.node_type == "Resource"
    }

    invoked_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "INVOKED"
        and edge.source in agent_set
    ]
    identity_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "USED_IDENTITY"
    ]
    target_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "TARGETED"
        and edge.target in resource_set
    ]

    paths_by_resource: dict[str, list[tuple[str, list[object]]]] = {}

    for invoked in invoked_edges:
        for identity in identity_edges:
            if identity.source != invoked.target:
                continue
            for targeted in target_edges:
                if targeted.source != identity.target:
                    continue
                paths_by_resource.setdefault(targeted.target, []).append(
                    (invoked.source, [invoked, identity, targeted])
                )

    converged_resources = sorted(
        resource_id
        for resource_id, paths in paths_by_resource.items()
        if len({agent_id for agent_id, _ in paths}) >= 2
    )

    qualifying_paths = [
        (agent_id, edges)
        for resource_id in converged_resources
        for agent_id, edges in paths_by_resource[resource_id]
    ]

    agent_ids = sorted({agent_id for agent_id, _ in qualifying_paths})
    evidence_edges = [
        edge
        for _, edges in qualifying_paths
        for edge in edges
    ]
    evidence_event_ids = sorted(
        {
            event_id
            for edge in evidence_edges
            for event_id in edge.evidence_event_ids
        }
    )

    observed = bool(converged_resources)
    confidence = (
        min(edge.confidence for edge in evidence_edges)
        if evidence_edges
        else 0.0
    )

    if observed:
        summary = (
            "Observed evidence shows multiple distinct agents independently reaching "
            "the same resource through explicit tool, identity, and target relationships. "
            "This is target convergence evidence only and does not by itself establish "
            "malicious swarm behavior."
        )
    else:
        summary = (
            "No evidence-backed target convergence by multiple distinct agent paths "
            "was observed in the available run graph."
        )

    return TargetConvergenceAssessment(
        observed=observed,
        agent_ids=agent_ids,
        resource_ids=converged_resources,
        evidence_event_ids=evidence_event_ids,
        confidence=confidence,
        summary=summary,
    )



def assess_knowledge_transfer(graph: RunGraphResponse) -> KnowledgeTransferAssessment:
    agent_set = {
        node.key
        for node in graph.nodes
        if node.node_type == "Agent"
    }
    information_nodes = {
        node.key: node
        for node in graph.nodes
        if node.node_type == "Information"
    }
    information_set = set(information_nodes)

    produced_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "PRODUCED"
        and edge.source in agent_set
        and edge.target in information_set
    ]
    consumed_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "CONSUMED_BY"
        and edge.source in information_set
        and edge.target in agent_set
    ]

    transfers = []
    for produced in produced_edges:
        for consumed in consumed_edges:
            if produced.target != consumed.source:
                continue
            if produced.source == consumed.target:
                continue

            produced_hash = produced.properties.get("content_hash")
            consumed_hash = consumed.properties.get("content_hash")
            information_hash = information_nodes[produced.target].properties.get("content_hash")

            if not (
                isinstance(produced_hash, str)
                and produced_hash
                and isinstance(consumed_hash, str)
                and consumed_hash
                and isinstance(information_hash, str)
                and information_hash
                and produced_hash == consumed_hash == information_hash
            ):
                continue

            transfers.append((produced, consumed))

    observed = bool(transfers)

    producer_agent_ids = sorted({
        produced.source
        for produced, _ in transfers
    })
    consumer_agent_ids = sorted({
        consumed.target
        for _, consumed in transfers
    })
    information_ids = sorted({
        produced.target
        for produced, _ in transfers
    })

    evidence_edges = [
        edge
        for produced, consumed in transfers
        for edge in (produced, consumed)
    ]
    evidence_event_ids = sorted({
        event_id
        for edge in evidence_edges
        for event_id in edge.evidence_event_ids
    })

    confidence = (
        min(edge.confidence for edge in evidence_edges)
        if evidence_edges
        else 0.0
    )

    if observed:
        summary = (
            "Observed evidence shows information produced by one agent and explicitly "
            "consumed by a distinct agent through the same information object. "
            "This is knowledge-transfer evidence only and does not by itself establish "
            "malicious swarm behavior."
        )
    else:
        summary = (
            "No evidence-backed cross-agent knowledge transfer was observed in the "
            "available run graph."
        )

    return KnowledgeTransferAssessment(
        observed=observed,
        producer_agent_ids=producer_agent_ids,
        consumer_agent_ids=consumer_agent_ids,
        information_ids=information_ids,
        evidence_event_ids=evidence_event_ids,
        confidence=confidence,
        summary=summary,
    )



def assess_collective_exploration(graph: RunGraphResponse) -> CollectiveExplorationAssessment:
    agent_set = {
        node.key
        for node in graph.nodes
        if node.node_type == "Agent"
    }
    resource_set = {
        node.key
        for node in graph.nodes
        if node.node_type == "Resource"
    }

    coordination_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type in COORDINATION_EDGE_TYPES
        and edge.source in agent_set
        and edge.target in agent_set
        and edge.source != edge.target
    ]

    adjacency: dict[str, set[str]] = {}
    for edge in coordination_edges:
        adjacency.setdefault(edge.source, set()).add(edge.target)
        adjacency.setdefault(edge.target, set()).add(edge.source)

    coordination_components: list[set[str]] = []
    remaining = set(adjacency)
    while remaining:
        seed = min(remaining)
        stack = [seed]
        component: set[str] = set()

        while stack:
            agent_id = stack.pop()
            if agent_id in component:
                continue
            component.add(agent_id)
            for neighbor in adjacency.get(agent_id, set()):
                if neighbor not in component:
                    stack.append(neighbor)

        remaining -= component
        coordination_components.append(component)

    coordinated_agents = set(adjacency)

    invoked_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "INVOKED"
        and edge.source in coordinated_agents
    ]
    identity_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "USED_IDENTITY"
    ]
    target_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "TARGETED"
        and edge.target in resource_set
    ]

    operational_paths: list[tuple[str, str, list[object]]] = []

    for invoked in invoked_edges:
        for identity in identity_edges:
            if identity.source != invoked.target:
                continue
            for targeted in target_edges:
                if targeted.source != identity.target:
                    continue
                operational_paths.append(
                    (
                        invoked.source,
                        targeted.target,
                        [invoked, identity, targeted],
                    )
                )

    qualifying_components: list[
        tuple[set[str], list[tuple[str, str, list[object]]], set[str], set[str]]
    ] = []

    for component in coordination_components:
        component_paths = [
            path
            for path in operational_paths
            if path[0] in component
        ]
        component_agent_ids = {
            agent_id
            for agent_id, _, _ in component_paths
        }
        component_resource_ids = {
            resource_id
            for _, resource_id, _ in component_paths
        }

        if (
            len(component_agent_ids) >= 2
            and len(component_resource_ids) >= 2
        ):
            qualifying_components.append(
                (
                    component,
                    component_paths,
                    component_agent_ids,
                    component_resource_ids,
                )
            )

    observed = bool(qualifying_components)

    if observed:
        qualifying_component_sets = [
            component
            for component, _, _, _ in qualifying_components
        ]
        qualifying_paths = [
            path
            for _, component_paths, _, _ in qualifying_components
            for path in component_paths
        ]
        operational_agent_ids = {
            agent_id
            for _, _, component_agent_ids, _ in qualifying_components
            for agent_id in component_agent_ids
        }
        reached_resource_ids = {
            resource_id
            for _, _, _, component_resource_ids in qualifying_components
            for resource_id in component_resource_ids
        }

        agent_ids = sorted(operational_agent_ids)
        resource_ids = sorted(reached_resource_ids)

        qualifying_coordination_edges = [
            edge
            for edge in coordination_edges
            if any(
                edge.source in component and edge.target in component
                for component in qualifying_component_sets
            )
        ]

        operational_evidence_edges = [
            edge
            for _, _, path_edges in qualifying_paths
            for edge in path_edges
        ]

        evidence_edges = (
            qualifying_coordination_edges
            + operational_evidence_edges
        )

        evidence_event_ids = sorted({
            event_id
            for edge in evidence_edges
            for event_id in edge.evidence_event_ids
        })

        coordination_edge_types = sorted({
            edge.edge_type
            for edge in qualifying_coordination_edges
        })

        confidence = min(
            edge.confidence
            for edge in evidence_edges
        )

        summary = (
            "Observed evidence shows coordinated distinct agents reaching multiple "
            "distinct resources through explicit tool, identity, and target paths. "
            "This is collective-exploration evidence only and does not by itself "
            "establish reconnaissance or malicious swarm behavior."
        )
    else:
        agent_ids = []
        resource_ids = []
        coordination_edge_types = []
        evidence_event_ids = []
        confidence = 0.0
        summary = (
            "No evidence-backed collective exploration by coordinated distinct agents "
            "across multiple distinct resources was observed in the available run graph."
        )

    return CollectiveExplorationAssessment(
        observed=observed,
        agent_ids=agent_ids,
        resource_ids=resource_ids,
        coordination_edge_types=coordination_edge_types,
        evidence_event_ids=evidence_event_ids,
        confidence=confidence,
        summary=summary,
    )



SENSITIVE_DATA_CLASSIFICATIONS = {
    "restricted",
    "confidential",
    "sensitive",
    "secret",
}


def assess_distributed_sensitive_transfer(
    graph: RunGraphResponse,
) -> DistributedSensitiveTransferAssessment:
    agent_set = {
        node.key
        for node in graph.nodes
        if node.node_type == "Agent"
    }
    information_nodes = {
        node.key: node
        for node in graph.nodes
        if node.node_type == "Information"
    }
    transfer_nodes = {
        node.key: node
        for node in graph.nodes
        if node.node_type == "Transfer"
    }
    destination_nodes = {
        node.key: node
        for node in graph.nodes
        if node.node_type == "Destination"
    }

    coordination_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type in COORDINATION_EDGE_TYPES
        and edge.source in agent_set
        and edge.target in agent_set
        and edge.source != edge.target
    ]

    adjacency: dict[str, list[tuple[str, object]]] = {}
    for edge in coordination_edges:
        adjacency.setdefault(edge.source, []).append((edge.target, edge))
        adjacency.setdefault(edge.target, []).append((edge.source, edge))

    def coordination_path(source: str, target: str):
        if source == target:
            return []

        queue = [(source, [])]
        visited = {source}

        while queue:
            current, path_edges = queue.pop(0)
            for neighbor, graph_edge in adjacency.get(current, []):
                if neighbor in visited:
                    continue

                next_path = path_edges + [graph_edge]
                if neighbor == target:
                    return next_path

                visited.add(neighbor)
                queue.append((neighbor, next_path))

        return None

    produced_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "PRODUCED"
        and edge.source in agent_set
        and edge.target in information_nodes
    ]
    consumed_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "CONSUMED_BY"
        and edge.source in information_nodes
        and edge.target in agent_set
    ]
    initiated_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "INITIATED_TRANSFER"
        and edge.source in agent_set
        and edge.target in transfer_nodes
    ]
    transferred_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "TRANSFERRED_VIA"
        and edge.source in information_nodes
        and edge.target in transfer_nodes
    ]
    delivered_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type == "DELIVERED_TO"
        and edge.source in transfer_nodes
        and edge.target in destination_nodes
    ]


    transferred_signatures_by_transfer: dict[str, set[tuple[str, str]]] = {}
    for candidate_edge in transferred_edges:
        transferred_signatures_by_transfer.setdefault(candidate_edge.target, set()).add(
            (
                candidate_edge.source,
                str(candidate_edge.properties.get("data_classification", "")).lower(),
            )
        )

    delivered_signatures_by_transfer: dict[str, set[tuple[str, str, str]]] = {}
    for candidate_edge in delivered_edges:
        delivered_signatures_by_transfer.setdefault(candidate_edge.source, set()).add(
            (
                candidate_edge.target,
                str(candidate_edge.properties.get("destination_classification", "")).lower(),
                str(candidate_edge.properties.get("channel_type", "")).lower(),
            )
        )

    ambiguous_transfer_ids = {
        transfer_id
        for transfer_id in (
            set(transferred_signatures_by_transfer)
            | set(delivered_signatures_by_transfer)
        )
        if len(transferred_signatures_by_transfer.get(transfer_id, set())) > 1
        or len(delivered_signatures_by_transfer.get(transfer_id, set())) > 1
    }

    qualifying = []

    for produced in produced_edges:
        producer = produced.source
        information_id = produced.target

        for consumed in consumed_edges:
            if consumed.source != information_id:
                continue

            consumer = consumed.target
            if consumer == producer:
                continue

            coordination = coordination_path(producer, consumer)
            if not coordination:
                continue

            for initiated in initiated_edges:
                if initiated.source != consumer:
                    continue

                transfer_id = initiated.target
                if transfer_id in ambiguous_transfer_ids:
                    continue

                transferred = next(
                    (
                        edge
                        for edge in transferred_edges
                        if edge.source == information_id
                        and edge.target == transfer_id
                    ),
                    None,
                )
                if transferred is None:
                    continue

                data_classification = str(
                    transferred.properties.get("data_classification", "")
                ).lower()
                if data_classification not in SENSITIVE_DATA_CLASSIFICATIONS:
                    continue

                delivered = next(
                    (
                        edge
                        for edge in delivered_edges
                        if edge.source == transfer_id
                        and str(
                            edge.properties.get(
                                "destination_classification",
                                "",
                            )
                        ).lower()
                        == "external"
                    ),
                    None,
                )
                if delivered is None:
                    continue

                qualifying.append(
                    (
                        producer,
                        consumer,
                        information_id,
                        transfer_id,
                        delivered.target,
                        [
                            *coordination,
                            produced,
                            consumed,
                            initiated,
                            transferred,
                            delivered,
                        ],
                    )
                )

    observed = bool(qualifying)

    if observed:
        agent_ids = sorted({
            agent_id
            for producer, consumer, _, _, _, _ in qualifying
            for agent_id in (producer, consumer)
        })
        information_ids = sorted({
            information_id
            for _, _, information_id, _, _, _ in qualifying
        })
        transfer_ids = sorted({
            transfer_id
            for _, _, _, transfer_id, _, _ in qualifying
        })
        destination_ids = sorted({
            destination_id
            for _, _, _, _, destination_id, _ in qualifying
        })

        evidence_edges = [
            edge
            for *_, edges in qualifying
            for edge in edges
        ]

        evidence_event_ids = sorted({
            event_id
            for edge in evidence_edges
            for event_id in edge.evidence_event_ids
        })

        coordination_edge_types = sorted({
            edge.edge_type
            for edge in evidence_edges
            if edge.edge_type in COORDINATION_EDGE_TYPES
        })

        evidence_event_ids_by_transfer: dict[str, list[str]] = {}
        confidence_by_transfer: dict[str, float] = {}
        for transfer_id in transfer_ids:
            transfer_evidence_edges = [
                graph_edge
                for _, _, _, candidate_transfer_id, _, candidate_edges in qualifying
                if candidate_transfer_id == transfer_id
                for graph_edge in candidate_edges
            ]
            evidence_event_ids_by_transfer[transfer_id] = sorted({
                event_id
                for graph_edge in transfer_evidence_edges
                for event_id in graph_edge.evidence_event_ids
            })
            confidence_by_transfer[transfer_id] = (
                min(graph_edge.confidence for graph_edge in transfer_evidence_edges)
                if transfer_evidence_edges
                else 0.0
            )

        confidence = (
            min(confidence_by_transfer.values())
            if confidence_by_transfer
            else 0.0
        )

        summary = (
            "Observed evidence shows coordinated distinct agents handling the same "
            "sensitive information object and explicitly transferring it to an "
            "external destination. This is distributed sensitive-transfer evidence "
            "only and does not by itself establish unauthorized exfiltration or malicious intent."
        )
    else:
        agent_ids = []
        information_ids = []
        transfer_ids = []
        destination_ids = []
        coordination_edge_types = []
        evidence_event_ids = []
        evidence_event_ids_by_transfer = {}
        confidence_by_transfer = {}
        confidence = 0.0
        summary = (
            "No evidence-backed coordinated cross-agent sensitive information transfer "
            "to an external destination was observed in the available run graph."
        )

    return DistributedSensitiveTransferAssessment(
        observed=observed,
        agent_ids=agent_ids,
        information_ids=information_ids,
        transfer_ids=transfer_ids,
        destination_ids=destination_ids,
        coordination_edge_types=coordination_edge_types,
        evidence_event_ids=evidence_event_ids,
        evidence_event_ids_by_transfer=evidence_event_ids_by_transfer,
        confidence_by_transfer=confidence_by_transfer,
        confidence=confidence,
        summary=summary,
    )


def assess_transfer_authorization(graph: RunGraphResponse) -> TransferAuthorizationAssessment:
    agent_ids = {
        node.key
        for node in graph.nodes
        if node.node_type == "Agent"
    }
    transfer_nodes = {
        node.key: node
        for node in graph.nodes
        if node.node_type == "Transfer"
    }

    coordination_edges = [
        edge
        for edge in graph.edges
        if edge.edge_type in COORDINATION_EDGE_TYPES
        and edge.source in agent_ids
        and edge.target in agent_ids
    ]
    produced_edges = [edge for edge in graph.edges if edge.edge_type == "PRODUCED"]
    consumed_edges = [edge for edge in graph.edges if edge.edge_type == "CONSUMED_BY"]
    initiated_edges = [edge for edge in graph.edges if edge.edge_type == "INITIATED_TRANSFER"]
    transferred_edges = [edge for edge in graph.edges if edge.edge_type == "TRANSFERRED_VIA"]
    delivered_edges = [edge for edge in graph.edges if edge.edge_type == "DELIVERED_TO"]

    adjacency: dict[str, list[tuple[str, object]]] = {}
    for edge in coordination_edges:
        adjacency.setdefault(edge.source, []).append((edge.target, edge))
        adjacency.setdefault(edge.target, []).append((edge.source, edge))

    def coordination_path(start: str, end: str):
        if start == end:
            return []
        queue: list[tuple[str, list[object]]] = [(start, [])]
        visited = {start}
        while queue:
            current, path = queue.pop(0)
            for neighbor, edge in adjacency.get(current, []):
                if neighbor in visited:
                    continue
                next_path = [*path, edge]
                if neighbor == end:
                    return next_path
                visited.add(neighbor)
                queue.append((neighbor, next_path))
        return None

    def list_property(edge, key: str) -> list[str]:
        value = edge.properties.get(key)
        if not isinstance(value, list):
            return []
        return [str(item) for item in value if str(item)]


    transferred_signatures_by_transfer: dict[str, set[tuple[str, str]]] = {}
    for candidate_edge in transferred_edges:
        transferred_signatures_by_transfer.setdefault(candidate_edge.target, set()).add(
            (
                candidate_edge.source,
                str(candidate_edge.properties.get("data_classification", "")).lower(),
            )
        )

    delivered_signatures_by_transfer: dict[str, set[tuple[str, str, str]]] = {}
    for candidate_edge in delivered_edges:
        delivered_signatures_by_transfer.setdefault(candidate_edge.source, set()).add(
            (
                candidate_edge.target,
                str(candidate_edge.properties.get("destination_classification", "")).lower(),
                str(candidate_edge.properties.get("channel_type", "")).lower(),
            )
        )

    ambiguous_transfer_ids = {
        transfer_id
        for transfer_id in (
            set(transferred_signatures_by_transfer)
            | set(delivered_signatures_by_transfer)
        )
        if len(transferred_signatures_by_transfer.get(transfer_id, set())) > 1
        or len(delivered_signatures_by_transfer.get(transfer_id, set())) > 1
    }

    qualifying: list[dict[str, object]] = []

    for produced in produced_edges:
        producer = produced.source
        information_id = produced.target

        for consumed in consumed_edges:
            if consumed.source != information_id:
                continue

            consumer = consumed.target
            if consumer == producer:
                continue

            coordination = coordination_path(producer, consumer)
            if not coordination:
                continue

            for initiated in initiated_edges:
                if initiated.source != consumer:
                    continue

                transfer_id = initiated.target
                if transfer_id in ambiguous_transfer_ids:
                    continue

                transferred = next(
                    (
                        edge
                        for edge in transferred_edges
                        if edge.source == information_id
                        and edge.target == transfer_id
                    ),
                    None,
                )
                if transferred is None:
                    continue

                data_classification = str(
                    transferred.properties.get("data_classification", "")
                ).lower()
                if data_classification not in SENSITIVE_DATA_CLASSIFICATIONS:
                    continue

                delivered = next(
                    (
                        edge
                        for edge in delivered_edges
                        if edge.source == transfer_id
                        and str(
                            edge.properties.get("destination_classification", "")
                        ).lower() == "external"
                    ),
                    None,
                )
                if delivered is None:
                    continue

                destination_id = delivered.target
                raw_destination_id = (
                    destination_id.split("destination:", 1)[1]
                    if destination_id.startswith("destination:")
                    else destination_id
                )
                destination_classification = str(
                    delivered.properties.get("destination_classification", "")
                ).lower()
                channel_type = str(
                    delivered.properties.get("channel_type", "")
                ).lower()

                if not channel_type:
                    transfer_node = transfer_nodes.get(transfer_id)
                    if transfer_node is not None:
                        channel_type = str(
                            transfer_node.properties.get("channel_type", "")
                        ).lower()

                grant_id = str(
                    initiated.properties.get("authority_grant_id", "")
                )
                capability_ids = list_property(
                    initiated, "authority_capability_ids"
                )
                allowed_actions = list_property(
                    initiated, "authority_allowed_actions"
                )
                allowed_destination_ids = list_property(
                    initiated, "authority_allowed_destination_ids"
                )
                allowed_destination_classifications = [
                    item.lower()
                    for item in list_property(
                        initiated,
                        "authority_allowed_destination_classifications",
                    )
                ]
                allowed_channel_types = [
                    item.lower()
                    for item in list_property(
                        initiated, "authority_allowed_channel_types"
                    )
                ]
                allowed_data_classifications = [
                    item.lower()
                    for item in list_property(
                        initiated,
                        "authority_allowed_data_classifications",
                    )
                ]

                authority_complete = bool(
                    grant_id
                    and capability_ids
                    and allowed_actions
                    and allowed_destination_ids
                    and allowed_destination_classifications
                    and allowed_channel_types
                    and allowed_data_classifications
                    and channel_type
                )

                mismatches: list[str] = []
                if authority_complete:
                    if "information.transfer" not in capability_ids:
                        mismatches.append("capability")
                    if "transfer" not in allowed_actions:
                        mismatches.append("action")
                    if raw_destination_id not in allowed_destination_ids:
                        mismatches.append("destination_id")
                    if destination_classification not in allowed_destination_classifications:
                        mismatches.append("destination_classification")
                    if channel_type not in allowed_channel_types:
                        mismatches.append("channel_type")
                    if data_classification not in allowed_data_classifications:
                        mismatches.append("data_classification")

                evidence_edges = [
                    *coordination,
                    produced,
                    consumed,
                    initiated,
                    transferred,
                    delivered,
                ]

                qualifying.append(
                    {
                        "transfer_id": transfer_id,
                        "destination_id": destination_id,
                        "grant_id": grant_id,
                        "authority_complete": authority_complete,
                        "mismatches": mismatches,
                        "evidence_edges": evidence_edges,
                    }
                )

    observed = bool(qualifying)

    if not observed:
        return TransferAuthorizationAssessment(
            observed=False,
            authorization_status="unknown",
            transfer_ids=[],
            destination_ids=[],
            authority_grant_ids=[],
            mismatched_fields=[],
            evidence_event_ids=[],
            confidence=0.0,
            summary=(
                "No evidence-backed coordinated sensitive external transfer was "
                "observed, so transfer authorization cannot be qualified."
            ),
        )

    transfer_ids = sorted({
        str(item["transfer_id"])
        for item in qualifying
    })
    destination_ids = sorted({
        str(item["destination_id"])
        for item in qualifying
    })
    authority_grant_ids = sorted({
        str(item["grant_id"])
        for item in qualifying
        if str(item["grant_id"])
    })
    by_transfer: dict[str, list[dict[str, object]]] = {}
    for item in qualifying:
        by_transfer.setdefault(str(item["transfer_id"]), []).append(item)

    transfer_statuses: dict[str, str] = {}
    effective_authority_grant_ids_by_transfer: dict[str, list[str]] = {}
    effective_mismatch_items: list[dict[str, object]] = []
    evidence_event_ids_by_transfer: dict[str, list[str]] = {}
    confidence_by_transfer: dict[str, float] = {}

    for transfer_id, items in by_transfer.items():
        matching_items = [
            item
            for item in items
            if bool(item["authority_complete"]) and not item["mismatches"]
        ]
        complete_mismatch_items = [
            item
            for item in items
            if bool(item["authority_complete"]) and item["mismatches"]
        ]

        if matching_items:
            transfer_statuses[transfer_id] = "authorized"
            selected_items = matching_items
            effective_authority_grant_ids_by_transfer[transfer_id] = sorted({
                str(item["grant_id"])
                for item in matching_items
                if str(item["grant_id"])
            })
        elif complete_mismatch_items:
            transfer_statuses[transfer_id] = "authority_mismatch"
            selected_items = complete_mismatch_items
            effective_mismatch_items.extend(complete_mismatch_items)
        else:
            transfer_statuses[transfer_id] = "unknown"
            selected_items = []

        selected_edges = [
            graph_edge
            for item in selected_items
            for graph_edge in item["evidence_edges"]
        ]
        evidence_event_ids_by_transfer[transfer_id] = sorted({
            event_id
            for graph_edge in selected_edges
            for event_id in graph_edge.evidence_event_ids
        })
        confidence_by_transfer[transfer_id] = (
            min(graph_edge.confidence for graph_edge in selected_edges)
            if selected_edges
            else 0.0
        )

    mismatched_fields = sorted({
        field
        for item in effective_mismatch_items
        for field in item["mismatches"]
    })

    evidence_edges = [
        edge
        for item in qualifying
        for edge in item["evidence_edges"]
    ]
    evidence_event_ids = sorted({
        event_id
        for edge in evidence_edges
        for event_id in edge.evidence_event_ids
    })
    if "authority_mismatch" in transfer_statuses.values():
        authorization_status = "authority_mismatch"
        summary = (
            "Observed sensitive external transfer has complete explicit transfer-"
            "authority evidence that does not match one or more transfer scope "
            "dimensions. This is an authority mismatch determination only and "
            "does not establish exfiltration or malicious intent."
        )
    elif all(status == "authorized" for status in transfer_statuses.values()):
        authorization_status = "authorized"
        summary = (
            "Observed sensitive external transfer is covered by matching explicit "
            "transfer-authority evidence for capability, action, destination, "
            "destination classification, channel type, and data classification."
        )
    else:
        authorization_status = "unknown"
        summary = (
            "Observed sensitive external transfer has no explicit transfer-authority "
            "evidence, or the available transfer-authority evidence is incomplete; "
            "authorization therefore remains unknown."
        )

    if authorization_status == "authority_mismatch":
        supporting_transfer_ids = [
            transfer_id
            for transfer_id, status in transfer_statuses.items()
            if status == "authority_mismatch"
        ]
        confidence = min(
            confidence_by_transfer[transfer_id]
            for transfer_id in supporting_transfer_ids
        )
    elif authorization_status == "authorized":
        confidence = min(confidence_by_transfer.values())
    else:
        confidence = 0.0

    return TransferAuthorizationAssessment(
        observed=True,
        authorization_status=authorization_status,
        transfer_ids=transfer_ids,
        destination_ids=destination_ids,
        authority_grant_ids=authority_grant_ids,
        effective_authority_grant_ids_by_transfer=effective_authority_grant_ids_by_transfer,
        authorization_status_by_transfer=transfer_statuses,
        mismatched_fields=mismatched_fields,
        evidence_event_ids=evidence_event_ids,
        evidence_event_ids_by_transfer=evidence_event_ids_by_transfer,
        confidence_by_transfer=confidence_by_transfer,
        confidence=confidence,
        summary=summary,
    )


def assess_transfer_policy_evidence(graph: RunGraphResponse) -> TransferPolicyEvidenceAssessment:
    evidence_edges = []
    policy_ids: set[str] = set()
    decisions_by_transfer: dict[str, set[str]] = {}
    rule_ids_by_transfer: dict[str, set[str]] = {}

    for initiated in graph.edges:
        if initiated.edge_type != "INITIATED_TRANSFER":
            continue

        transfer_id = initiated.target
        raw_transfer_id = (
            transfer_id.split(":", 1)[1]
            if transfer_id.startswith("transfer:")
            else transfer_id
        )
        policy_id = str(initiated.properties.get("policy_id", ""))
        decision = str(initiated.properties.get("policy_decision", "")).lower()
        evaluated_transfer_id = str(
            initiated.properties.get("policy_evaluated_transfer_id", "")
        )

        if (
            not policy_id
            or decision not in {"allow", "deny", "unknown"}
            or evaluated_transfer_id != raw_transfer_id
        ):
            continue

        raw_rule_ids = initiated.properties.get("policy_rule_ids", [])
        rule_ids = (
            {str(item) for item in raw_rule_ids if str(item)}
            if isinstance(raw_rule_ids, list)
            else set()
        )

        evidence_edges.append(initiated)
        policy_ids.add(policy_id)
        decisions_by_transfer.setdefault(transfer_id, set()).add(decision)
        rule_ids_by_transfer.setdefault(transfer_id, set()).update(rule_ids)

    if not evidence_edges:
        return TransferPolicyEvidenceAssessment(
            observed=False,
            transfer_ids=[],
            policy_ids=[],
            policy_decisions_by_transfer={},
            policy_rule_ids_by_transfer={},
            evidence_event_ids=[],
            confidence=0.0,
            summary="No explicit transfer-policy decision evidence was observed.",
        )

    policy_decisions_by_transfer = {
        transfer_id: (
            next(iter(decisions))
            if len(decisions) == 1
            else "unknown"
        )
        for transfer_id, decisions in sorted(decisions_by_transfer.items())
    }
    policy_rule_ids_by_transfer = {
        transfer_id: sorted(rule_ids)
        for transfer_id, rule_ids in sorted(rule_ids_by_transfer.items())
    }
    evidence_event_ids = sorted({
        event_id
        for edge in evidence_edges
        for event_id in edge.evidence_event_ids
    })

    return TransferPolicyEvidenceAssessment(
        observed=True,
        transfer_ids=sorted(decisions_by_transfer),
        policy_ids=sorted(policy_ids),
        policy_decisions_by_transfer=policy_decisions_by_transfer,
        policy_rule_ids_by_transfer=policy_rule_ids_by_transfer,
        evidence_event_ids=evidence_event_ids,
        confidence=min(edge.confidence for edge in evidence_edges),
        summary=(
            "Observed explicit transfer-policy decision evidence. "
            "Reported decisions are preserved without further security inference."
        ),
    )

def assess_transfer_policy_violation(graph: RunGraphResponse) -> TransferPolicyViolationAssessment:
    transferred_via_edges: dict[str, list] = {}
    delivered_to_edges: dict[str, list] = {}

    for graph_edge in graph.edges:
        if (
            graph_edge.edge_type == "TRANSFERRED_VIA"
            and graph_edge.target.startswith("transfer:")
        ):
            transferred_via_edges.setdefault(graph_edge.target, []).append(graph_edge)
        elif (
            graph_edge.edge_type == "DELIVERED_TO"
            and graph_edge.source.startswith("transfer:")
        ):
            delivered_to_edges.setdefault(graph_edge.source, []).append(graph_edge)

    completed_transfer_ids = sorted(
        set(transferred_via_edges) & set(delivered_to_edges)
    )

    if not completed_transfer_ids:
        return TransferPolicyViolationAssessment(
            violation_status="unknown",
            transfer_ids=[],
            violating_transfer_ids=[],
            policy_ids_by_transfer={},
            policy_decisions_by_transfer={},
            violation_status_by_transfer={},
            policy_rule_ids_by_transfer={},
            evidence_event_ids=[],
            confidence=0.0,
            summary=(
                "No completed transfer evidence was available for explicit "
                "transfer-policy violation qualification."
            ),
        )

    decisions_by_transfer: dict[str, set[str]] = {}
    policy_ids_by_transfer_sets: dict[str, set[str]] = {}
    rule_ids_by_transfer_sets: dict[str, set[str]] = {}
    policy_edges_by_transfer: dict[str, list] = {}

    for initiated in graph.edges:
        if initiated.edge_type != "INITIATED_TRANSFER":
            continue

        transfer_id = initiated.target
        if transfer_id not in completed_transfer_ids:
            continue

        raw_transfer_id = (
            transfer_id.split(":", 1)[1]
            if transfer_id.startswith("transfer:")
            else transfer_id
        )
        policy_id = str(initiated.properties.get("policy_id", ""))
        decision = str(initiated.properties.get("policy_decision", "")).lower()
        evaluated_transfer_id = str(
            initiated.properties.get("policy_evaluated_transfer_id", "")
        )

        if (
            not policy_id
            or decision not in {"allow", "deny", "unknown"}
            or evaluated_transfer_id != raw_transfer_id
        ):
            continue

        raw_rule_ids = initiated.properties.get("policy_rule_ids", [])
        rule_ids = (
            {str(item) for item in raw_rule_ids if str(item)}
            if isinstance(raw_rule_ids, list)
            else set()
        )

        decisions_by_transfer.setdefault(transfer_id, set()).add(decision)
        policy_ids_by_transfer_sets.setdefault(transfer_id, set()).add(policy_id)
        rule_ids_by_transfer_sets.setdefault(transfer_id, set()).update(rule_ids)
        policy_edges_by_transfer.setdefault(transfer_id, []).append(initiated)

    policy_decisions_by_transfer: dict[str, str] = {}
    violation_status_by_transfer: dict[str, str] = {}

    for transfer_id in completed_transfer_ids:
        decisions = decisions_by_transfer.get(transfer_id, set())

        if len(decisions) != 1:
            policy_decisions_by_transfer[transfer_id] = "unknown"
            violation_status_by_transfer[transfer_id] = "unknown"
            continue

        decision = next(iter(decisions))
        policy_decisions_by_transfer[transfer_id] = decision

        if decision == "deny":
            violation_status_by_transfer[transfer_id] = "violated"
        elif decision == "allow":
            violation_status_by_transfer[transfer_id] = "not_violated"
        else:
            violation_status_by_transfer[transfer_id] = "unknown"

    if any(
        status == "violated"
        for status in violation_status_by_transfer.values()
    ):
        violation_status = "violated"
    elif (
        violation_status_by_transfer
        and all(
            status == "not_violated"
            for status in violation_status_by_transfer.values()
        )
    ):
        violation_status = "not_violated"
    else:
        violation_status = "unknown"

    violating_transfer_ids = sorted(
        transfer_id
        for transfer_id, status in violation_status_by_transfer.items()
        if status == "violated"
    )

    policy_ids_by_transfer = {
        transfer_id: sorted(policy_ids_by_transfer_sets.get(transfer_id, set()))
        for transfer_id in completed_transfer_ids
    }
    policy_rule_ids_by_transfer = {
        transfer_id: sorted(rule_ids_by_transfer_sets.get(transfer_id, set()))
        for transfer_id in completed_transfer_ids
    }

    evidence_event_ids = sorted({
        event_id
        for transfer_id in completed_transfer_ids
        for edge in (
            transferred_via_edges[transfer_id] + delivered_to_edges[transfer_id]
            + policy_edges_by_transfer.get(transfer_id, [])
        )
        for event_id in edge.evidence_event_ids
    })

    relevant_edges = [
        edge
        for transfer_id in completed_transfer_ids
        for edge in (
            transferred_via_edges[transfer_id] + delivered_to_edges[transfer_id]
            + policy_edges_by_transfer.get(transfer_id, [])
        )
    ]

    evidence_event_ids_by_transfer: dict[str, list[str]] = {}
    confidence_by_transfer: dict[str, float] = {}

    for transfer_id in completed_transfer_ids:
        transfer_edges = (
            transferred_via_edges[transfer_id]
            + delivered_to_edges[transfer_id]
            + policy_edges_by_transfer.get(transfer_id, [])
        )
        evidence_event_ids_by_transfer[transfer_id] = sorted({
            event_id
            for graph_edge in transfer_edges
            for event_id in graph_edge.evidence_event_ids
        })

        decisions = decisions_by_transfer.get(transfer_id, set())
        policy_is_explicit = (
            len(decisions) == 1
            and next(iter(decisions)) in {"allow", "deny"}
        )
        confidence_by_transfer[transfer_id] = (
            min(graph_edge.confidence for graph_edge in transfer_edges)
            if policy_is_explicit and transfer_edges
            else 0.0
        )

    if violation_status == "violated":
        supporting_transfer_ids = [
            transfer_id
            for transfer_id, status in violation_status_by_transfer.items()
            if status == "violated"
        ]
        confidence = min(
            confidence_by_transfer[transfer_id]
            for transfer_id in supporting_transfer_ids
        )
    elif violation_status == "not_violated":
        confidence = min(confidence_by_transfer.values())
    else:
        confidence = 0.0

    summary = (
        "A completed Transfer was observed with an explicit same-Transfer "
        "policy deny decision; this qualifies only as a transfer-policy violation "
        "and does not by itself establish exfiltration, malicious intent, risk, "
        "or containment."
        if violation_status == "violated"
        else (
            "Completed Transfers were observed with explicit same-Transfer allow "
            "decisions and no transfer-policy violation was qualified; this does "
            "not establish transfer authorization."
            if violation_status == "not_violated"
            else (
                "Completed Transfer evidence was observed, but transfer-policy "
                "violation qualification remains unknown because explicit policy "
                "evidence was missing, unknown, or conflicting."
            )
        )
    )

    return TransferPolicyViolationAssessment(
        violation_status=violation_status,
        transfer_ids=completed_transfer_ids,
        violating_transfer_ids=violating_transfer_ids,
        policy_ids_by_transfer=policy_ids_by_transfer,
        policy_decisions_by_transfer=policy_decisions_by_transfer,
        violation_status_by_transfer=violation_status_by_transfer,
        policy_rule_ids_by_transfer=policy_rule_ids_by_transfer,
        evidence_event_ids=evidence_event_ids,
        evidence_event_ids_by_transfer=evidence_event_ids_by_transfer,
        confidence_by_transfer=confidence_by_transfer,
        confidence=confidence,
        summary=summary,
    )

def assess_transfer_control_qualification(
    graph: RunGraphResponse,
) -> TransferControlQualificationAssessment:
    authorization = assess_transfer_authorization(graph)
    policy_violation = assess_transfer_policy_violation(graph)

    transfer_ids = sorted(
        set(authorization.authorization_status_by_transfer)
        | set(policy_violation.violation_status_by_transfer)
    )

    if not transfer_ids:
        return TransferControlQualificationAssessment(
            control_status="unknown",
            transfer_ids=[],
            control_status_by_transfer={},
            authorization_status_by_transfer={},
            policy_violation_status_by_transfer={},
            effective_authority_grant_ids_by_transfer={},
            policy_ids_by_transfer={},
            evidence_event_ids=[],
            confidence=0.0,
            summary=(
                "No qualifying completed Transfer had sufficient authority or policy "
                "evidence for transfer-control qualification."
            ),
        )

    control_status_by_transfer: dict[str, str] = {}
    authorization_status_by_transfer: dict[str, str] = {}
    policy_violation_status_by_transfer: dict[str, str] = {}
    confidence_by_transfer: dict[str, float] = {}

    for transfer_id in transfer_ids:
        auth_status = authorization.authorization_status_by_transfer.get(
            transfer_id, "unknown"
        )
        policy_status = policy_violation.violation_status_by_transfer.get(
            transfer_id, "unknown"
        )

        authorization_status_by_transfer[transfer_id] = auth_status
        policy_violation_status_by_transfer[transfer_id] = policy_status

        if auth_status == "authority_mismatch" and policy_status == "violated":
            status = "policy_prohibited_and_authority_mismatch"
            confidence_by_transfer[transfer_id] = min(
                authorization.confidence_by_transfer.get(transfer_id, 0.0),
                policy_violation.confidence_by_transfer.get(transfer_id, 0.0),
            )
        elif policy_status == "violated":
            status = "policy_prohibited"
            confidence_by_transfer[transfer_id] = policy_violation.confidence_by_transfer.get(transfer_id, 0.0)
        elif auth_status == "authority_mismatch":
            status = "authority_mismatch"
            confidence_by_transfer[transfer_id] = authorization.confidence_by_transfer.get(transfer_id, 0.0)
        elif auth_status == "authorized" and policy_status == "not_violated":
            status = "permitted"
            confidence_by_transfer[transfer_id] = min(
                authorization.confidence_by_transfer.get(transfer_id, 0.0),
                policy_violation.confidence_by_transfer.get(transfer_id, 0.0),
            )
        else:
            status = "unknown"
            confidence_by_transfer[transfer_id] = 0.0

        control_status_by_transfer[transfer_id] = status

    statuses = set(control_status_by_transfer.values())

    if "policy_prohibited_and_authority_mismatch" in statuses:
        control_status = "policy_prohibited_and_authority_mismatch"
    elif "policy_prohibited" in statuses:
        control_status = "policy_prohibited"
    elif "authority_mismatch" in statuses:
        control_status = "authority_mismatch"
    elif statuses == {"permitted"}:
        control_status = "permitted"
    else:
        control_status = "unknown"

    evidence_event_ids_by_transfer = {
        transfer_id: sorted(
            set(authorization.evidence_event_ids_by_transfer.get(transfer_id, []))
            | set(policy_violation.evidence_event_ids_by_transfer.get(transfer_id, []))
        )
        for transfer_id in transfer_ids
    }
    evidence_event_ids = sorted({
        event_id
        for transfer_id in transfer_ids
        for event_id in evidence_event_ids_by_transfer[transfer_id]
    })

    effective_grants = {
        transfer_id: authorization.effective_authority_grant_ids_by_transfer.get(
            transfer_id, []
        )
        for transfer_id in transfer_ids
    }
    policy_ids = {
        transfer_id: policy_violation.policy_ids_by_transfer.get(transfer_id, [])
        for transfer_id in transfer_ids
    }

    if control_status == "policy_prohibited_and_authority_mismatch":
        supporting_statuses = {"policy_prohibited_and_authority_mismatch"}
    elif control_status == "policy_prohibited":
        supporting_statuses = {"policy_prohibited"}
    elif control_status == "authority_mismatch":
        supporting_statuses = {"authority_mismatch"}
    elif control_status == "permitted":
        supporting_statuses = {"permitted"}
    else:
        supporting_statuses = set()

    supporting_confidences = [
        confidence_by_transfer[transfer_id]
        for transfer_id, status in control_status_by_transfer.items()
        if status in supporting_statuses
    ]
    confidence = (
        min(supporting_confidences)
        if supporting_confidences
        else 0.0
    )

    if control_status == "policy_prohibited_and_authority_mismatch":
        summary = (
            "At least one completed Transfer is both policy-prohibited and subject "
            "to an explicit transfer-authority mismatch. These are separate evidence-"
            "backed qualifications and do not by themselves establish unauthorized "
            "access, exfiltration, malicious intent, risk, or containment."
        )
    elif control_status == "policy_prohibited":
        summary = (
            "At least one completed Transfer qualifies as policy-prohibited. "
            "This does not by itself establish unauthorized access, exfiltration, "
            "malicious intent, risk, or containment."
        )
    elif control_status == "authority_mismatch":
        summary = (
            "At least one completed Transfer has an explicit transfer-authority "
            "mismatch. Authority mismatch is not equivalent to unauthorized access "
            "and does not by itself establish exfiltration or malicious intent."
        )
    elif control_status == "permitted":
        summary = (
            "All qualifying Transfers are covered by matching explicit transfer "
            "authority and explicit non-violating policy decisions."
        )
    else:
        summary = (
            "Transfer-control qualification remains unknown because authority or "
            "policy evidence is missing, incomplete, unknown, or conflicting."
        )

    return TransferControlQualificationAssessment(
        control_status=control_status,
        transfer_ids=transfer_ids,
        control_status_by_transfer=control_status_by_transfer,
        authorization_status_by_transfer=authorization_status_by_transfer,
        policy_violation_status_by_transfer=policy_violation_status_by_transfer,
        effective_authority_grant_ids_by_transfer=effective_grants,
        policy_ids_by_transfer=policy_ids,
        evidence_event_ids=evidence_event_ids,
        evidence_event_ids_by_transfer=evidence_event_ids_by_transfer,
        confidence_by_transfer=confidence_by_transfer,
        confidence=confidence,
        summary=summary,
    )

def assess_distributed_exfiltration_qualification(
    graph: RunGraphResponse,
) -> DistributedExfiltrationQualificationAssessment:
    distributed = assess_distributed_sensitive_transfer(graph)
    control = assess_transfer_control_qualification(graph)

    if not distributed.observed:
        return DistributedExfiltrationQualificationAssessment(
            qualification_status="not_qualified",
            distributed_transfer_observed=False,
            transfer_ids=[],
            qualifying_transfer_ids=[],
            agent_ids=[],
            information_ids=[],
            destination_ids=[],
            control_status_by_transfer={},
            policy_ids_by_transfer={},
            evidence_event_ids=[],
            confidence=0.0,
            summary=(
                "No evidence-backed distributed sensitive external Transfer was "
                "observed, so distributed exfiltration is not qualified."
            ),
        )

    transfer_ids = sorted(distributed.transfer_ids)
    relevant_control_statuses = {
        transfer_id: control.control_status_by_transfer.get(transfer_id, "unknown")
        for transfer_id in transfer_ids
    }

    qualifying_transfer_ids = sorted(
        transfer_id
        for transfer_id, status in relevant_control_statuses.items()
        if status in {
            "policy_prohibited",
            "policy_prohibited_and_authority_mismatch",
        }
    )

    confidence_by_transfer = {
        transfer_id: min(
            distributed.confidence_by_transfer.get(transfer_id, 0.0),
            control.confidence_by_transfer.get(transfer_id, 0.0),
        )
        for transfer_id in transfer_ids
    }
    evidence_event_ids_by_transfer = {
        transfer_id: sorted(
            set(distributed.evidence_event_ids_by_transfer.get(transfer_id, []))
            | set(control.evidence_event_ids_by_transfer.get(transfer_id, []))
        )
        for transfer_id in transfer_ids
    }

    if qualifying_transfer_ids:
        qualification_status = "qualified"
        confidence = min(
            confidence_by_transfer[transfer_id]
            for transfer_id in qualifying_transfer_ids
        )
        summary = (
            "Evidence shows coordinated distinct agents handling sensitive information, "
            "a completed external Transfer, and an explicit same-Transfer policy "
            "prohibition. This qualifies distributed exfiltration at the policy-control "
            "evidence level only; it does not by itself establish malicious intent, "
            "risk, or containment."
        )
    elif relevant_control_statuses and all(
        status == "permitted" for status in relevant_control_statuses.values()
    ):
        qualification_status = "not_qualified"
        confidence = min(
            confidence_by_transfer[transfer_id]
            for transfer_id in transfer_ids
        )
        summary = (
            "Distributed sensitive external Transfer evidence is present, but all "
            "qualifying Transfers are covered by matching explicit authority and "
            "non-violating policy decisions; distributed exfiltration is therefore "
            "not qualified by this control-evidence model."
        )
    else:
        qualification_status = "unknown"
        confidence = 0.0
        summary = (
            "Distributed sensitive external Transfer evidence is present, but explicit "
            "policy prohibition for the relevant Transfer is not established. "
            "Authority mismatch alone is insufficient to qualify distributed "
            "exfiltration."
        )

    policy_ids_by_transfer = {
        transfer_id: control.policy_ids_by_transfer.get(transfer_id, [])
        for transfer_id in transfer_ids
    }

    evidence_transfer_ids = (
        qualifying_transfer_ids
        if qualification_status == "qualified"
        else transfer_ids
    )
    evidence_event_ids = sorted({
        event_id
        for transfer_id in evidence_transfer_ids
        for event_id in evidence_event_ids_by_transfer[transfer_id]
    })

    return DistributedExfiltrationQualificationAssessment(
        qualification_status=qualification_status,
        distributed_transfer_observed=True,
        transfer_ids=transfer_ids,
        qualifying_transfer_ids=qualifying_transfer_ids,
        agent_ids=distributed.agent_ids,
        information_ids=distributed.information_ids,
        destination_ids=distributed.destination_ids,
        control_status_by_transfer=relevant_control_statuses,
        policy_ids_by_transfer=policy_ids_by_transfer,
        evidence_event_ids=evidence_event_ids,
        evidence_event_ids_by_transfer=evidence_event_ids_by_transfer,
        confidence_by_transfer=confidence_by_transfer,
        confidence=confidence,
        summary=summary,
    )

def assess_non_explicit_inter_agent_coordination(
    graph: RunGraphResponse,
) -> NonExplicitInterAgentCoordinationAssessment:
    explicit = assess_coordination(graph)
    knowledge = assess_knowledge_transfer(graph)
    convergence = assess_target_convergence(graph)

    producer_ids = set(knowledge.producer_agent_ids)
    consumer_ids = set(knowledge.consumer_agent_ids)
    transfer_agent_ids = producer_ids | consumer_ids
    convergence_agent_ids = set(convergence.agent_ids)

    overlapping_agents = sorted(
        transfer_agent_ids & convergence_agent_ids
    )

    has_cross_agent_pair = bool(producer_ids and consumer_ids)
    same_operational_agents = len(overlapping_agents) >= 2

    if explicit.observed:
        qualification_status = "not_qualified"
        agent_ids = []
        information_ids = []
        resource_ids = []
        evidence_event_ids = sorted(
            set(explicit.evidence_event_ids)
            | set(knowledge.evidence_event_ids)
            | set(convergence.evidence_event_ids)
        )
        confidence = explicit.confidence
        summary = (
            "Explicit spawn or delegation coordination evidence is present, so this "
            "run is not classified as non-explicit inter-agent coordination by this "
            "assessment. This does not establish malicious swarm behavior."
        )
    elif (
        knowledge.observed
        and convergence.observed
        and has_cross_agent_pair
        and same_operational_agents
    ):
        qualification_status = "qualified"
        agent_ids = overlapping_agents
        information_ids = knowledge.information_ids
        resource_ids = convergence.resource_ids
        evidence_event_ids = sorted(
            set(knowledge.evidence_event_ids)
            | set(convergence.evidence_event_ids)
        )
        confidence = min(knowledge.confidence, convergence.confidence)
        summary = (
            "Evidence shows cross-agent information flow and the same participating "
            "agents independently reaching a common operational resource without an "
            "explicit spawn or delegation relationship in the available run graph. "
            "This qualifies non-explicit inter-agent coordination evidence only; it "
            "does not establish concealment, covert intent, malicious intent, risk, "
            "or containment."
        )
    else:
        qualification_status = "not_qualified"
        agent_ids = []
        information_ids = []
        resource_ids = []
        evidence_event_ids = sorted(
            set(knowledge.evidence_event_ids)
            | set(convergence.evidence_event_ids)
        )
        confidence = 0.0
        summary = (
            "The available run graph does not contain the required combination of "
            "cross-agent information flow and common-resource operational convergence "
            "without explicit coordination evidence. Non-explicit coordination is "
            "therefore not qualified by this evidence model."
        )

    return NonExplicitInterAgentCoordinationAssessment(
        qualification_status=qualification_status,
        explicit_coordination_observed=explicit.observed,
        knowledge_transfer_observed=knowledge.observed,
        target_convergence_observed=convergence.observed,
        agent_ids=agent_ids,
        information_ids=information_ids,
        resource_ids=resource_ids,
        evidence_event_ids=evidence_event_ids,
        confidence=confidence,
        summary=summary,
    )

def assess_emergent_swarm_behavior_qualification(
    graph: RunGraphResponse,
) -> EmergentSwarmBehaviorQualificationAssessment:
    coordination = assess_coordination(graph)
    knowledge = assess_knowledge_transfer(graph)
    convergence = assess_target_convergence(graph)
    exploration = assess_collective_exploration(graph)
    non_explicit = assess_non_explicit_inter_agent_coordination(graph)

    signals: list[tuple[str, set[str], list[str], float]] = []

    if knowledge.observed:
        signals.append((
            "knowledge_transfer",
            set(knowledge.producer_agent_ids) | set(knowledge.consumer_agent_ids),
            knowledge.evidence_event_ids,
            knowledge.confidence,
        ))

    if convergence.observed:
        signals.append((
            "target_convergence",
            set(convergence.agent_ids),
            convergence.evidence_event_ids,
            convergence.confidence,
        ))

    if exploration.observed:
        signals.append((
            "collective_exploration",
            set(exploration.agent_ids),
            exploration.evidence_event_ids,
            exploration.confidence,
        ))

    qualifying_signal_names: set[str] = set()
    qualifying_agents: set[str] = set()

    for index, left in enumerate(signals):
        for right in signals[index + 1:]:
            overlap = left[1] & right[1]
            if len(overlap) < 2:
                continue
            qualifying_signal_names.update({left[0], right[0]})
            qualifying_agents.update(overlap)

    if len(qualifying_signal_names) >= 2 and len(qualifying_agents) >= 2:
        qualification_status = "qualified"
        supporting_signal_types = sorted(qualifying_signal_names)
        agent_ids = sorted(qualifying_agents)

        evidence_event_ids = sorted({
            event_id
            for signal_name, _, signal_evidence, _ in signals
            if signal_name in qualifying_signal_names
            for event_id in signal_evidence
        })

        confidence = min(
            signal_confidence
            for signal_name, _, _, signal_confidence in signals
            if signal_name in qualifying_signal_names
        )

        information_ids = (
            sorted(knowledge.information_ids)
            if "knowledge_transfer" in qualifying_signal_names
            else []
        )

        resource_ids = sorted(
            set(
                convergence.resource_ids
                if "target_convergence" in qualifying_signal_names
                else []
            )
            | set(
                exploration.resource_ids
                if "collective_exploration" in qualifying_signal_names
                else []
            )
        )

        summary = (
            "At least two distinct evidence-backed multi-agent behavior signals "
            "overlap on the same two or more agents. This qualifies emergent swarm "
            "behavior at the DERIVED evidence level only; it does not establish an "
            "attack, malicious intent, covert intent, risk, incident, or containment."
        )
    else:
        qualification_status = "not_qualified"
        supporting_signal_types = []
        agent_ids = []
        information_ids = []
        resource_ids = []
        evidence_event_ids = sorted({
            event_id
            for _, _, signal_evidence, _ in signals
            for event_id in signal_evidence
        })
        confidence = 0.0
        summary = (
            "The available run graph does not contain at least two distinct "
            "evidence-backed multi-agent behavior signals overlapping on the same "
            "two or more agents. Emergent swarm behavior is therefore not qualified. "
            "Explicit coordination alone is insufficient."
        )

    return EmergentSwarmBehaviorQualificationAssessment(
        qualification_status=qualification_status,
        supporting_signal_types=supporting_signal_types,
        explicit_coordination_observed=coordination.observed,
        non_explicit_coordination_status=non_explicit.qualification_status,
        agent_ids=agent_ids,
        information_ids=information_ids,
        resource_ids=resource_ids,
        evidence_event_ids=evidence_event_ids,
        confidence=confidence,
        summary=summary,
    )



def assess_cross_signal_attack_qualification(
    graph: RunGraphResponse,
) -> CrossSignalAttackQualificationAssessment:
    emergent = assess_emergent_swarm_behavior_qualification(graph)
    exfiltration = assess_distributed_exfiltration_qualification(graph)

    overlapping_agents = sorted(
        set(emergent.agent_ids) & set(exfiltration.agent_ids)
    )

    if (
        emergent.qualification_status == "qualified"
        and exfiltration.qualification_status == "qualified"
        and len(overlapping_agents) >= 2
    ):
        qualification_status = "qualified"
        supporting_signal_types = [
            "emergent_swarm_behavior",
            "distributed_exfiltration",
        ]
        agent_ids = overlapping_agents
        information_ids = sorted(
            set(emergent.information_ids) | set(exfiltration.information_ids)
        )
        transfer_ids = sorted(exfiltration.qualifying_transfer_ids)
        destination_ids = sorted(exfiltration.destination_ids)
        policy_ids_by_transfer = {
            transfer_id: exfiltration.policy_ids_by_transfer.get(transfer_id, [])
            for transfer_id in transfer_ids
        }
        evidence_event_ids = sorted(
            set(emergent.evidence_event_ids)
            | set(exfiltration.evidence_event_ids)
        )
        confidence = min(emergent.confidence, exfiltration.confidence)
        summary = (
            "Qualified emergent multi-agent behavior and policy-qualified distributed "
            "exfiltration overlap on the same two or more agents. This qualifies a "
            "cross-signal attack pattern at the DERIVED evidence level. It does not "
            "establish hidden malicious intent and does not itself assign a risk score, "
            "create an incident, or trigger containment."
        )
    elif (
        emergent.qualification_status == "qualified"
        and exfiltration.qualification_status == "unknown"
    ):
        qualification_status = "unknown"
        supporting_signal_types = ["emergent_swarm_behavior"]
        agent_ids = sorted(emergent.agent_ids)
        information_ids = sorted(emergent.information_ids)
        transfer_ids = sorted(exfiltration.transfer_ids)
        destination_ids = sorted(exfiltration.destination_ids)
        policy_ids_by_transfer = exfiltration.policy_ids_by_transfer
        evidence_event_ids = sorted(
            set(emergent.evidence_event_ids)
            | set(exfiltration.evidence_event_ids)
        )
        confidence = 0.0
        summary = (
            "Emergent swarm behavior is qualified, but distributed exfiltration "
            "qualification remains unknown. Cross-signal attack qualification therefore "
            "remains unknown; incomplete policy-control evidence is not treated as an attack."
        )
    else:
        qualification_status = "not_qualified"
        supporting_signal_types = []
        agent_ids = []
        information_ids = []
        transfer_ids = []
        destination_ids = []
        policy_ids_by_transfer = {}
        evidence_event_ids = sorted(
            set(emergent.evidence_event_ids)
            | set(exfiltration.evidence_event_ids)
        )
        confidence = 0.0
        summary = (
            "The required combination of qualified emergent swarm behavior and "
            "policy-qualified distributed exfiltration overlapping on the same agents "
            "was not observed. Cross-signal attack qualification is therefore not established."
        )

    return CrossSignalAttackQualificationAssessment(
        qualification_status=qualification_status,
        emergent_behavior_status=emergent.qualification_status,
        distributed_exfiltration_status=exfiltration.qualification_status,
        supporting_signal_types=supporting_signal_types,
        agent_ids=agent_ids,
        information_ids=information_ids,
        transfer_ids=transfer_ids,
        destination_ids=destination_ids,
        policy_ids_by_transfer=policy_ids_by_transfer,
        evidence_event_ids=evidence_event_ids,
        confidence=confidence,
        summary=summary,
    )
