from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from packages.schemas import SecurityEvent


class BatchIngestRequest(BaseModel):
    events: list[SecurityEvent] = Field(min_length=1)


class CollectorReceipt(BaseModel):
    status: str
    event_id: str
    receipt_id: str
    delivery_status: str


class BatchReceipt(BaseModel):
    status: str
    accepted: int
    duplicates: int
    receipts: list[CollectorReceipt]


class CollectorStats(BaseModel):
    total: int
    pending: int
    delivered: int
    dead_letter: int
    oldest_pending_at: datetime | None = None
