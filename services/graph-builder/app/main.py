from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, Query, status
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)

from packages.causal_graph import GraphEdge, GraphNode, project_event
from packages.schemas import SecurityEvent

from .dependencies import check_neo4j, get_graph_store
from .models import AuthorityPathResponse, CausalPathResponse, GraphEdgeView, GraphNodeView, ProjectionReceipt, RunGraphResponse
from .store import GraphStore, InMemoryGraphStore

app = FastAPI(
    title="Agent Black Box Causal Graph Builder",
    version="0.1.0",
    description="Projects canonical SecurityEvent v0.1 records into an evidence-backed causal graph.",
)

install_observability(app, service_name="graph-builder")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=("/v1/",),
    allowed_service_identities=get_allowed_internal_callers("graph-builder"),
    authorization_rules=get_internal_route_policy("graph-builder"),
    expected_tenant_id=get_internal_tenant_id(),
)



def _node_view(node: GraphNode) -> GraphNodeView:
    return GraphNodeView(
        key=node.key,
        node_type=node.node_type.value,
        display_name=node.display_name,
        properties=node.properties,
    )


def _edge_view(edge: GraphEdge, store: GraphStore | None = None) -> GraphEdgeView:
    evidence_ids = [edge.event_id]
    if isinstance(store, InMemoryGraphStore):
        evidence_ids = store.evidence_ids(edge.key) or evidence_ids
    elif "evidence_event_ids" in edge.properties:
        evidence_ids = list(edge.properties.get("evidence_event_ids", evidence_ids))
    properties = {k: v for k, v in edge.properties.items() if k != "evidence_event_ids"}
    return GraphEdgeView(
        key=edge.key,
        source=edge.source,
        target=edge.target,
        edge_type=edge.edge_type.value,
        run_id=edge.run_id,
        evidence_event_ids=evidence_ids,
        evidence_class=edge.evidence_class,
        confidence=edge.confidence,
        integrity=edge.integrity,
        properties=properties,
    )

@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}

@app.get("/health")
def health() -> dict[str, object]:
    try:
        ok = check_neo4j()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"status": "degraded", "neo4j": False, "error": exc.__class__.__name__},
        ) from exc
    return {"status": "ok" if ok else "degraded", "neo4j": ok}


@app.post("/v1/events", response_model=ProjectionReceipt, status_code=status.HTTP_202_ACCEPTED)
def project_canonical_event(
    event: SecurityEvent,
    store: GraphStore = Depends(get_graph_store),
) -> ProjectionReceipt:
    projection = project_event(event)
    nodes, edges = store.project(projection)
    return ProjectionReceipt(
        status="projected",
        event_id=event.event_id,
        run_id=event.execution.run_id,
        nodes_upserted=nodes,
        edges_upserted=edges,
    )

@app.get("/v1/runs/{run_id}/graph", response_model=RunGraphResponse)
def get_run_graph(run_id: str, store: GraphStore = Depends(get_graph_store)) -> RunGraphResponse:
    nodes, edges = store.run_graph(run_id)
    return RunGraphResponse(
        run_id=run_id,
        nodes=[_node_view(node) for node in nodes],
        edges=[_edge_view(edge, store) for edge in edges],
    )

@app.get("/v1/runs/{run_id}/causal-path", response_model=CausalPathResponse)
def get_causal_path(
    run_id: str,
    resource_id: str = Query(default="invoice_7281"),
    store: GraphStore = Depends(get_graph_store),
) -> CausalPathResponse:
    start_key = f"task:{run_id and 'task_invoice_review'}"
    # The current demo has one task id. For non-demo callers, graph clients may pass a task key directly later.
    graph_nodes, _ = store.run_graph(run_id)
    task_nodes = [node for node in graph_nodes if node.node_type.value == "Task"]
    if not task_nodes:
        raise HTTPException(status_code=404, detail={"error": "task_not_found", "run_id": run_id})
    start_key = task_nodes[0].key
    end_key = store.find_state_key(run_id, resource_id)
    if end_key is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "confirmed_state_change_not_found", "run_id": run_id, "resource_id": resource_id},
        )
    path = store.causal_path(run_id, start_key=start_key, end_key=end_key)
    if path is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "causal_path_not_found", "run_id": run_id, "start_key": start_key, "end_key": end_key},
        )
    return CausalPathResponse(
        run_id=run_id,
        start_key=start_key,
        end_key=end_key,
        confidence=path.confidence,
        nodes=[_node_view(node) for node in path.nodes],
        edges=[_edge_view(edge, store) for edge in path.edges],
    )

@app.get("/v1/runs/{run_id}/authority-path", response_model=AuthorityPathResponse)
def get_authority_path(
    run_id: str,
    capability_id: str = Query(...),
    scope_id: str = Query(...),
    store: GraphStore = Depends(get_graph_store),
) -> AuthorityPathResponse:
    graph_nodes, _ = store.run_graph(run_id)
    task_nodes = [node for node in graph_nodes if node.node_type.value == "Task"]
    if not task_nodes:
        raise HTTPException(status_code=404, detail={"error": "task_not_found", "run_id": run_id})
    start_key = task_nodes[0].key
    capability_key = f"capability:{capability_id}"
    end_key = f"resource_scope:{scope_id}"
    path = store.authority_path(run_id, start_key=start_key, end_key=end_key)
    if path is None or capability_key not in {node.key for node in path.nodes}:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "authority_path_not_found",
                "run_id": run_id,
                "capability_id": capability_id,
                "scope_id": scope_id,
            },
        )
    return AuthorityPathResponse(
        run_id=run_id,
        start_key=start_key,
        end_key=end_key,
        capability_id=capability_id,
        scope_id=scope_id,
        confidence=path.confidence,
        nodes=[_node_view(node) for node in path.nodes],
        edges=[_edge_view(edge, store) for edge in path.edges],
    )

