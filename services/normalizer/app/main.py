from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, status
import httpx
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)
from pydantic import ValidationError

from packages.schemas import SecurityEvent
from packages.source_events import SourceEventEnvelope

from .adapters import normalize_canonical, normalize_source
from .dependencies import get_settings, get_transport
from .models import CanonicalNormalizationReceipt, NormalizationReceipt, PreviewResponse
from .settings import NormalizerSettings
from .transport import EventTransport

app = FastAPI(
    title="Agent Black Box Normalizer",
    version="0.1.0",
    description="Deterministic source adapters for canonical SecurityEvent v0.1.",
)

install_observability(app, service_name="normalizer")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=("/v1/normalize/",),
    allowed_service_identities=get_allowed_internal_callers("normalizer"),
    authorization_rules=get_internal_route_policy("normalizer"),
    expected_tenant_id=get_internal_tenant_id(),
)


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@app.post(
    "/v1/normalize/canonical",
    response_model=CanonicalNormalizationReceipt,
    status_code=status.HTTP_202_ACCEPTED,
)
async def normalize_canonical_event(
    event: SecurityEvent,
    transport: EventTransport = Depends(get_transport),
) -> CanonicalNormalizationReceipt:
    normalized = normalize_canonical(event)
    try:
        await transport.deliver(normalized)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "error": "downstream_delivery_failed",
                "event_id": normalized.event_id,
                "message": str(exc),
            },
        ) from exc
    return CanonicalNormalizationReceipt(
        status="normalized",
        event_id=normalized.event_id,
        event_type=normalized.event_type.value,
    )


@app.post(
    "/v1/normalize/source",
    response_model=NormalizationReceipt,
    status_code=status.HTTP_202_ACCEPTED,
)
async def normalize_source_event(
    source: SourceEventEnvelope,
    transport: EventTransport = Depends(get_transport),
    settings: NormalizerSettings = Depends(get_settings),
) -> NormalizationReceipt:
    try:
        events = normalize_source(
            source,
            allow_experimental_otel=settings.enable_otel_ingest,
        )
    except (ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": "source_payload_invalid", "message": str(exc)},
        ) from exc

    for event in events:
        try:
            await transport.deliver(event)
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "error": "downstream_delivery_failed",
                    "event_id": event.event_id,
                    "message": str(exc),
                },
            ) from exc
    return NormalizationReceipt(
        status="normalized",
        source_event_id=source.source_event_id,
        normalized_count=len(events),
        event_ids=[event.event_id for event in events],
    )


@app.post("/v1/normalize/preview", response_model=PreviewResponse)
def preview_source_event(
    source: SourceEventEnvelope,
    settings: NormalizerSettings = Depends(get_settings),
) -> PreviewResponse:
    """Normalize without delivery. Useful for adapter development and testing.

    Experimental OTel/OpenInference preview remains disabled unless
    ABB_NORMALIZER_ENABLE_OTEL_PREVIEW=true (or ABB_NORMALIZER_ENABLE_OTEL_INGEST=true)
    is explicitly configured.
    """
    try:
        events = normalize_source(
            source,
            allow_experimental_otel=(
                settings.enable_otel_preview or settings.enable_otel_ingest
            ),
        )
    except (ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": "source_payload_invalid", "message": str(exc)},
        ) from exc
    return PreviewResponse(source_event_id=source.source_event_id, events=events)

