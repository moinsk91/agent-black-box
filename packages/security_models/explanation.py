"""Deterministic, evidence-backed incident explanation models."""
from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class ExplanationStep(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    order: int = Field(ge=1, le=128)
    label: str = Field(min_length=1, max_length=256)
    entity_type: Identifier
    entity_id: Identifier | None = None
    evidence_event_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    evidence_class: Identifier = "DIRECT"
    confidence: float = Field(ge=0.0, le=1.0)


class IncidentExplanation(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    incident_id: Identifier
    run_id: Identifier
    title: str = Field(min_length=1, max_length=256)
    summary: str = Field(min_length=1, max_length=2048)
    confidence: float = Field(ge=0.0, le=1.0)
    facts_only: bool = True
    steps: list[ExplanationStep] = Field(default_factory=list, max_length=128)
    evidence_event_ids: list[Identifier] = Field(default_factory=list, max_length=256)
    recommended_actions: list[str] = Field(default_factory=list, max_length=32)
