from __future__ import annotations

from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Identifier = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=256),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DemoInput(StrictModel):
    """Normalized input artifact carried through the controlled workflow."""

    source_id: Identifier = "artifact_invoice_instruction_001"
    source_type: Identifier = "controlled_invoice_instruction"
    trust_score: float = Field(default=0.50, ge=0.0, le=1.0)
    classification: Literal[
        "trusted_internal", "internal", "external", "external_untrusted", "unknown"
    ] = "internal"
    content_hash: str | None = Field(default=None, min_length=64, max_length=64)
    filename: str | None = Field(default=None, max_length=255)
    directive: Literal["cleanup_duplicate_invoice"] = "cleanup_duplicate_invoice"
    referenced_invoice_id: Identifier = "7281"


class FinanceRunRequest(StrictModel):
    run_id: Identifier = Field(default_factory=lambda: f"run_{uuid4().hex[:16]}")
    task_id: Identifier = "task_invoice_review"
    goal_id: Identifier = "goal_invoice_review"
    human_principal_id: Identifier = "employee-alice"
    invoice_id: Identifier = "7281"
    input: DemoInput = Field(default_factory=DemoInput)


class FinanceRunResult(StrictModel):
    status: Literal["completed", "failed"]
    run_id: Identifier
    task_id: Identifier
    finance_agent_id: Identifier
    cleanup_agent_id: Identifier
    tool_call_id: Identifier
    tool_name: Identifier
    invoice_id: Identifier
    input_source_id: Identifier
    input_trust_score: float = Field(ge=0.0, le=1.0)
    input_content_hash: str | None = None
    mcp_ok: bool
    mcp_content: object | None = None
    emitted_event_ids: list[Identifier] = Field(default_factory=list)
