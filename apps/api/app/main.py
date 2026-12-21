from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)
from packages.rate_limit import ProcessLocalRateLimitMiddleware

from packages.schemas import SecurityEvent

from .defense_api import (
    admin_defense_router,
    internal_defense_router,
    operator_defense_router,
)
from .dependencies import check_neo4j, check_postgres, get_event_store
from .event_store import DuplicateEventError, EventStore
from .operator_api import router as operator_router
from .operator_auth import OperatorAPIError

app = FastAPI(
    title="Agent Black Box API",
    version="1.2.0",
    description="Security-grade causal flight recorder, runtime defense engine, and read-only operator API for autonomous AI agents.",
)

install_observability(app, service_name="api")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=("/v1/",),
    allowed_service_identities=get_allowed_internal_callers("api"),
    authorization_rules=get_internal_route_policy("api"),
    expected_tenant_id=get_internal_tenant_id(),
)

app.add_middleware(
    ProcessLocalRateLimitMiddleware,
    protected_prefixes=("/v1/", "/operator/v1/", "/admin/defense/v1/"),
    max_requests=60,
    window_seconds=60,
    max_buckets=4096,
)


@app.exception_handler(OperatorAPIError)
async def _handle_operator_api_error(_request: Request, exc: OperatorAPIError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "details": exc.details,
            }
        },
        headers={"Cache-Control": "no-store"},
    )


app.include_router(operator_router)
app.include_router(operator_defense_router)
app.include_router(internal_defense_router)
app.include_router(admin_defense_router)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "name": "Agent Black Box",
        "version": "0.3.0",
        "docs": "/docs",
    }

@app.get("/health")
def health() -> dict[str, object]:
    checks: dict[str, bool] = {"postgres": False, "neo4j": False}
    errors: dict[str, str] = {}

    for name, checker in (("postgres", check_postgres), ("neo4j", check_neo4j)):
        try:
            checks[name] = checker()
        except Exception as exc:  # Health endpoint should report, not crash.
            errors[name] = exc.__class__.__name__

    if not all(checks.values()):
        raise HTTPException(
            status_code=503,
            detail={
                "status": "degraded",
                "dependencies": checks,
                "errors": errors,
            },
        )

    return {"status": "ok", "dependencies": checks}

@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/events", status_code=status.HTTP_202_ACCEPTED)
def ingest_event(
    event: SecurityEvent,
    store: EventStore = Depends(get_event_store),
) -> dict[str, str]:
    """Validate and durably persist one canonical SecurityEvent v0.1."""

    try:
        accepted = store.save(event)
    except DuplicateEventError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": "duplicate_event", "event_id": str(exc)},
        ) from exc

    return {
        "status": "accepted",
        "schema_version": event.schema_version,
        "event_id": accepted.event_id,
        "event_type": accepted.event_type,
    }

@app.get("/v1/events/{event_id}", response_model=SecurityEvent)
def get_event(
    event_id: str,
    store: EventStore = Depends(get_event_store),
) -> SecurityEvent:
    event = store.get(event_id)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "event_not_found", "event_id": event_id},
        )
    return event

@app.get("/v1/events", response_model=list[SecurityEvent])
def list_events(
    run_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    store: EventStore = Depends(get_event_store),
) -> list[SecurityEvent]:
    return store.list(run_id=run_id, limit=limit)

