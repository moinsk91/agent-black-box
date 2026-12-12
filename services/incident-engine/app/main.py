from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, status
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)

from packages.schemas import SecurityEvent

from .correlation import correlate_incidents
from .explanation import build_explanation
from .dependencies import get_detection_provider, get_store
from .detection_client import DetectionProvider
from .models import ExplanationResponse, IncidentReceipt, RunIncidentsResponse, StatsResponse
from .store import IncidentStore

app = FastAPI(
    title="Agent Black Box Incident Engine",
    version="0.1.0",
    description="Correlates explainable security findings into analyst-ready incidents.",
)

install_observability(app, service_name="incident-engine")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=("/v1/",),
    allowed_service_identities=get_allowed_internal_callers("incident-engine"),
    authorization_rules=get_internal_route_policy("incident-engine"),
    expected_tenant_id=get_internal_tenant_id(),
)


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}

@app.get("/health", response_model=StatsResponse)
def health(store: IncidentStore = Depends(get_store)) -> StatsResponse:
    return StatsResponse(**store.stats())


@app.post("/v1/events", response_model=IncidentReceipt, status_code=status.HTTP_202_ACCEPTED)
async def ingest_event(
    event: SecurityEvent,
    store: IncidentStore = Depends(get_store),
    provider: DetectionProvider = Depends(get_detection_provider),
) -> IncidentReceipt:
    inserted = store.put_event(event)
    events = store.run_events(event.execution.run_id)
    detections = await provider.for_run(event.execution.run_id)
    incidents = correlate_incidents(events, detections)
    for incident in incidents:
        store.upsert_incident(incident)
    return IncidentReceipt(
        status="correlated",
        event_id=event.event_id,
        run_id=event.execution.run_id,
        event_inserted=inserted,
        incidents_upserted=len(incidents),
        incident_ids=[incident.incident_id for incident in incidents],
    )

@app.get("/v1/runs/{run_id}/incidents", response_model=RunIncidentsResponse)
def run_incidents(run_id: str, store: IncidentStore = Depends(get_store)) -> RunIncidentsResponse:
    return RunIncidentsResponse(run_id=run_id, incidents=store.run_incidents(run_id))

@app.get("/v1/incidents/{incident_id}")
def get_incident(incident_id: str, store: IncidentStore = Depends(get_store)):
    incident = store.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail={"error": "incident_not_found", "incident_id": incident_id})
    return incident

@app.get("/v1/incidents/{incident_id}/explanation", response_model=ExplanationResponse)
def explain_incident(incident_id: str, store: IncidentStore = Depends(get_store)) -> ExplanationResponse:
    incident = store.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail={"error": "incident_not_found", "incident_id": incident_id})
    return ExplanationResponse.model_validate(build_explanation(incident).model_dump())

