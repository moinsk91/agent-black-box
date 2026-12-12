from __future__ import annotations

from pydantic import BaseModel

from packages.security_models import Detection


class DetectionReceipt(BaseModel):
    status: str
    event_id: str
    run_id: str
    event_inserted: bool
    detections_upserted: int
    detection_ids: list[str]


class RunDetectionsResponse(BaseModel):
    run_id: str
    detections: list[Detection]


class StatsResponse(BaseModel):
    events: int
    detections: int
