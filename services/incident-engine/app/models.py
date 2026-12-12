from __future__ import annotations

from pydantic import BaseModel

from packages.security_models import Incident, IncidentExplanation


class IncidentReceipt(BaseModel):
    status: str
    event_id: str
    run_id: str
    event_inserted: bool
    incidents_upserted: int
    incident_ids: list[str]


class RunIncidentsResponse(BaseModel):
    run_id: str
    incidents: list[Incident]


class StatsResponse(BaseModel):
    events: int
    incidents: int


class ExplanationResponse(IncidentExplanation):
    pass
