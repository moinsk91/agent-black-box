"""Generic source-event envelope used before canonical security normalization.

The collector can transport these envelopes without understanding vendor/source
semantics. The normalizer owns source-specific adapters.
"""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class SourceType(StrEnum):
    DEMO_FINANCE = "demo_finance"
    ACCOUNTING_MCP = "accounting_mcp"
    ACCOUNTING_BACKEND_AUDIT = "accounting_backend_audit"
    OTEL_OPENINFERENCE = "otel_openinference"


class SourceEventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    envelope_version: str = "0.1"
    source_type: SourceType
    source_event_id: Identifier
    timestamp: datetime
    payload: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def require_timezone(self) -> "SourceEventEnvelope":
        if self.envelope_version != "0.1":
            raise ValueError("unsupported source envelope version")
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("timestamp must include a timezone offset")
        return self
