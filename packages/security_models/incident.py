"""Correlated incident models for Agent Black Box v0.1."""
from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .detection import Detection, Severity

Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class IncidentStatus(str):
    OPEN = "OPEN"
    VERIFIED = "VERIFIED"


class TimelineItem(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: Identifier
    timestamp: datetime
    event_type: Identifier
    actor: Identifier | None = None
    summary: str = Field(min_length=1, max_length=512)
    evidence_class: Identifier
    confidence: float = Field(ge=0.0, le=1.0)


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    incident_id: Identifier
    run_id: Identifier
    subject_key: Identifier
    resource_id: Identifier | None = None
    title: str = Field(min_length=1, max_length=256)
    severity: Severity
    status: Identifier
    risk_score: float = Field(ge=0.0, le=1.0)
    causal_confidence: float = Field(ge=0.0, le=1.0)
    authority_mismatch: Identifier | None = None
    input_trust: float | None = Field(default=None, ge=0.0, le=1.0)
    resource_sensitivity: float | None = Field(default=None, ge=0.0, le=1.0)
    action_severity: Identifier | None = None
    evidence_integrity: Identifier = "UNKNOWN"
    root_cause_summary: str = Field(min_length=1, max_length=2048)
    detection_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    rule_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    evidence_event_ids: list[Identifier] = Field(default_factory=list, max_length=256)
    first_seen: datetime
    last_seen: datetime
    timeline: list[TimelineItem] = Field(default_factory=list, max_length=256)
    details: dict[str, Any] = Field(default_factory=dict)


def deterministic_incident_id(run_id: str, subject_key: str) -> str:
    digest = hashlib.sha256(f"{run_id}|{subject_key}".encode()).hexdigest()[:20]
    return f"inc_{digest}"
