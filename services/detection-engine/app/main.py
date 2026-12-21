from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, Query, status
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)

from packages.schemas import SecurityEvent

from .dependencies import get_store
from .models import DetectionReceipt, RunDetectionsResponse, StatsResponse
from .rules import evaluate_run
from .store import DetectionStore

app = FastAPI(
    title="Agent Black Box Detection Engine",
    version="0.1.0",
    description="Explainable cross-event security detections over canonical SecurityEvent v0.1 telemetry.",
)

install_observability(app, service_name="detection-engine")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=("/v1/",),
    allowed_service_identities=get_allowed_internal_callers("detection-engine"),
    authorization_rules=get_internal_route_policy("detection-engine"),
    expected_tenant_id=get_internal_tenant_id(),
)


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}

@app.get("/health", response_model=StatsResponse)
def health(store: DetectionStore = Depends(get_store)) -> StatsResponse:
    return StatsResponse(**store.stats())


@app.post("/v1/events", response_model=DetectionReceipt, status_code=status.HTTP_202_ACCEPTED)
def ingest_event(event: SecurityEvent, store: DetectionStore = Depends(get_store)) -> DetectionReceipt:
    inserted = store.put_event(event)
    events = store.run_events(event.execution.run_id)
    detections = evaluate_run(events)
    for detection in detections:
        store.upsert_detection(detection)
    return DetectionReceipt(
        status="evaluated",
        event_id=event.event_id,
        run_id=event.execution.run_id,
        event_inserted=inserted,
        detections_upserted=len(detections),
        detection_ids=sorted(d.detection_id for d in detections),
    )

@app.get("/v1/runs/{run_id}/detections", response_model=RunDetectionsResponse)
def get_run_detections(run_id: str, store: DetectionStore = Depends(get_store)) -> RunDetectionsResponse:
    return RunDetectionsResponse(run_id=run_id, detections=store.run_detections(run_id))

@app.get("/v1/detections")
def list_detections(
    run_id: str | None = None,
    severity: str | None = None,
    rule_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor_ts: str | None = None,
    cursor_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    store: DetectionStore = Depends(get_store),
) -> dict[str, object]:
    items, has_more = store.query_detections(
        run_id=run_id,
        severity=severity,
        rule_id=rule_id,
        since=since,
        until=until,
        cursor_last_seen=cursor_ts,
        cursor_id=cursor_id,
        limit=limit,
    )
    return {"detections": items, "has_more": has_more}


@app.get("/v1/detections/{detection_id}")
def get_detection(detection_id: str, store: DetectionStore = Depends(get_store)):
    detection = store.get_detection(detection_id)
    if detection is None:
        raise HTTPException(status_code=404, detail={"error": "detection_not_found", "detection_id": detection_id})
    return detection

