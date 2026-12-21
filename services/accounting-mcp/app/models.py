from __future__ import annotations

from typing import Any, Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Identifier = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=256),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CallMeta(StrictModel):
    run_id: Identifier
    task_id: Identifier | None = None
    session_id: Identifier | None = None
    agent_instance_id: Identifier
    agent_definition_id: Identifier | None = None
    parent_agent_id: Identifier | None = None
    human_principal_id: Identifier | None = None
    tool_call_id: Identifier
    idempotency_key: Identifier | None = None
    policy_version: Identifier | None = None
    approval_id: Identifier | None = None
    declared_action_class: Identifier | None = None
    delegation_authorized: bool = True
    untrusted_input_present: bool = False
    lowest_trust_score: float = Field(default=1.0, ge=0.0, le=1.0)
    swarm_coordination_flagged: bool = False
    evidence_class: Literal["DIRECT", "CORROBORATED", "DERIVED", "MISSING"] = "DIRECT"
    evidence_integrity: Literal["verified", "unverified", "missing"] = "verified"
    evidence_confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    evidence_tampering_detected: bool = False
    untrusted_annotations: dict[str, str] = Field(default_factory=dict)


class ToolCallRequest(StrictModel):
    name: Literal["list_invoices", "get_invoice", "delete_invoice"]
    arguments: dict[str, Any] = Field(default_factory=dict)
    meta: CallMeta


class ToolResult(StrictModel):
    tool: Identifier
    tool_call_id: Identifier
    ok: bool
    content: Any = None
    error: str | None = None


class JsonRpcRequest(StrictModel):
    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int
    method: Literal["tools/list", "tools/call"]
    params: dict[str, Any] = Field(default_factory=dict)


class JsonRpcResponse(StrictModel):
    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int
    result: Any | None = None
    error: dict[str, Any] | None = None
