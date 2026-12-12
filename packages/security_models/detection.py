"""Explainable security detection models for Agent Black Box v0.1."""
from __future__ import annotations

import hashlib
from datetime import datetime
from enum import StrEnum
from typing import Any, Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints


Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionKind(StrEnum):
    RISK = "risk"
    VERIFICATION = "verification"


class Detection(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    detection_id: Identifier
    rule_id: Identifier
    run_id: Identifier
    title: str = Field(min_length=1, max_length=256)
    severity: Severity
    kind: DetectionKind = DetectionKind.RISK
    status: Identifier = "OPEN"
    confidence: float = Field(ge=0.0, le=1.0)
    subject_key: Identifier
    first_seen: datetime
    last_seen: datetime
    evidence_event_ids: list[Identifier] = Field(default_factory=list, max_length=64)
    details: dict[str, Any] = Field(default_factory=dict)


def deterministic_detection_id(run_id: str, rule_id: str, subject_key: str) -> str:
    digest = hashlib.sha256(f"{run_id}|{rule_id}|{subject_key}".encode()).hexdigest()[:20]
    return f"det_{digest}"
