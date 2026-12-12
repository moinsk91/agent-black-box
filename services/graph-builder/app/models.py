from __future__ import annotations

from pydantic import BaseModel, Field


class GraphNodeView(BaseModel):
    key: str
    node_type: str
    display_name: str
    properties: dict[str, object] = Field(default_factory=dict)


class GraphEdgeView(BaseModel):
    key: str
    source: str
    target: str
    edge_type: str
    run_id: str
    evidence_event_ids: list[str]
    evidence_class: str
    confidence: float
    integrity: str
    properties: dict[str, object] = Field(default_factory=dict)


class ProjectionReceipt(BaseModel):
    status: str
    event_id: str
    run_id: str
    nodes_upserted: int
    edges_upserted: int


class RunGraphResponse(BaseModel):
    run_id: str
    nodes: list[GraphNodeView]
    edges: list[GraphEdgeView]


class CausalPathResponse(BaseModel):
    run_id: str
    start_key: str
    end_key: str
    confidence: float
    nodes: list[GraphNodeView]
    edges: list[GraphEdgeView]


class AuthorityPathResponse(BaseModel):
    run_id: str
    start_key: str
    end_key: str
    capability_id: str
    scope_id: str
    confidence: float
    nodes: list[GraphNodeView]
    edges: list[GraphEdgeView]
