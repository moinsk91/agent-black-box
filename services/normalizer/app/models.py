from __future__ import annotations

from pydantic import BaseModel

from packages.schemas import SecurityEvent


class NormalizationReceipt(BaseModel):
    status: str
    source_event_id: str
    normalized_count: int
    event_ids: list[str]


class CanonicalNormalizationReceipt(BaseModel):
    status: str
    event_id: str
    event_type: str


class PreviewResponse(BaseModel):
    source_event_id: str
    events: list[SecurityEvent]
