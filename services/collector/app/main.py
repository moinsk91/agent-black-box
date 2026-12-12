from __future__ import annotations

import asyncio
import hmac
import json
import os
import ssl
import urllib.request
from contextlib import asynccontextmanager, suppress

from typing import Any

from fastapi import BackgroundTasks, Body, Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from packages.cloudflare_access import CloudflareAccessVerifier, evaluate_ingress_auth_request
from packages.observability import install_observability
from packages.runtime_security import is_production
from packages.schemas import SecurityEvent
from packages.source_events import (
    OtelOpenInferenceSpanPayload,
    SourceEventEnvelope,
    SourceType,
    extract_safe_otel_span_payload,
    sanitize_otel_ingest_request,
)

from .dependencies import (
    get_access_verifier,
    get_forwarder,
    get_operator_bearer_token,
    get_settings,
    get_spool,
)
from .forwarder import CollectorForwarder
from .models import BatchIngestRequest, BatchReceipt, CollectorReceipt, CollectorStats
from .settings import CollectorSettings
from .spool import SpoolFullError, SqliteSpool

async def _retry_pending_loop() -> None:
    while True:
        settings = get_settings()
        await asyncio.sleep(max(0.25, settings.retry_interval_seconds))
        await get_forwarder().flush_pending(limit=max(1, min(settings.retry_batch_size, 1000)))

@asynccontextmanager
async def lifespan(_: FastAPI):
    retry_task = asyncio.create_task(_retry_pending_loop(), name="collector-pending-retry")
    try:
        yield
    finally:
        retry_task.cancel()
        with suppress(asyncio.CancelledError):
            await retry_task

app = FastAPI(
    title="Agent Black Box Telemetry Collector",
    version="0.9.0",
    description="Durable, idempotent ingress for Agent Black Box security telemetry.",
    lifespan=lifespan,
)

install_observability(app, service_name="collector")


@app.middleware("http")
async def body_size_guard(request: Request, call_next):
    if request.url.path.startswith(("/v1/events", "/v1/source-events", "/v1/otel/")):
        settings = get_settings()
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                too_large = int(content_length) > settings.max_body_bytes
            except ValueError:
                too_large = True
            if too_large:
                return JSONResponse(status_code=413, content={"detail": {"error": "payload_too_large"}})
    return await call_next(request)


def _env_true(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() == "true"


def _collector_rate_limit_key(request: Request) -> str:
    if _env_true("ABB_TRUST_PROXY_HEADERS"):
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded.strip():
            return forwarded.split(",", 1)[0].strip()

    if request.client is not None and request.client.host:
        return request.client.host

    return "unknown"


def _check_shared_rate_limit(key: str) -> dict[str, object]:
    url = os.getenv("ABB_SHARED_RATE_LIMIT_URL", "").strip()
    token = os.getenv("ABB_INTERNAL_SERVICE_TOKEN_COLLECTOR", "").strip()

    if not url:
        raise RuntimeError("shared_rate_limit_url_missing")

    if not token:
        raise RuntimeError("shared_rate_limit_token_missing")

    body = json.dumps(
        {
            "scope": "collector",
            "key": key,
        }
    ).encode("utf-8")

    outgoing = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-AgentBB-Service-Identity": "collector",
            "X-AgentBB-Service-Token": token,
        },
    )

    timeout = float(
        os.getenv(
            "ABB_RATE_LIMIT_TIMEOUT_SECONDS",
            "1.5",
        )
    )

    ssl_context = None
    if url.lower().startswith("https://"):
        ca_file = os.getenv("ABB_INTERNAL_CA_FILE", "").strip()
        if not ca_file:
            raise RuntimeError("internal_ca_file_missing")
        ssl_context = ssl.create_default_context(cafile=ca_file)

    with urllib.request.urlopen(
        outgoing,
        timeout=timeout,
        context=ssl_context,
    ) as response:
        if response.status != 200:
            raise RuntimeError("shared_rate_limit_bad_status")

        payload = json.loads(
            response.read().decode("utf-8")
        )

    if not isinstance(payload, dict):
        raise RuntimeError("shared_rate_limit_bad_payload")

    return payload


@app.middleware("http")
async def shared_rate_limit_guard(request: Request, call_next):
    if not request.url.path.startswith("/v1/"):
        return await call_next(request)

    shared_url = os.getenv(
        "ABB_SHARED_RATE_LIMIT_URL",
        "",
    ).strip()

    if not shared_url:
        if is_production():
            # Fail closed: production ingest must never run without the shared rate limiter.
            return JSONResponse(
                status_code=503,
                content={"detail": {"error": "shared_rate_limit_not_configured"}},
            )
        return await call_next(request)

    try:
        decision = await asyncio.to_thread(
            _check_shared_rate_limit,
            _collector_rate_limit_key(request),
        )
    except Exception:
        if _env_true(
            "ABB_RATE_LIMIT_FAIL_CLOSED",
            "true" if is_production() else "false",
        ):
            return JSONResponse(
                status_code=503,
                content={
                    "detail": {
                        "error": "shared_rate_limit_unavailable",
                    }
                },
            )

        return await call_next(request)

    allowed = bool(decision.get("allowed", False))
    limit = int(decision.get("limit", 0))
    remaining = int(decision.get("remaining", 0))
    retry_after = int(decision.get("retry_after", 1))

    headers = {
        "RateLimit-Limit": str(limit),
        "RateLimit-Remaining": str(max(0, remaining)),
    }

    if not allowed:
        headers["Retry-After"] = str(max(1, retry_after))

        return JSONResponse(
            status_code=429,
            content={
                "detail": {
                    "error": "rate_limit_exceeded",
                }
            },
            headers=headers,
        )

    response = await call_next(request)

    for name, value in headers.items():
        response.headers.setdefault(name, value)

    return response


def require_token(
    x_agentbb_collector_token: str | None = Header(default=None),
    settings: CollectorSettings = Depends(get_settings),
) -> None:
    if not settings.shared_token.strip():
        # Fail closed: an empty/unset shared token must never disable ingest auth.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "collector_auth_not_configured"},
        )
    if x_agentbb_collector_token is None or not hmac.compare_digest(
        x_agentbb_collector_token, settings.shared_token
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "collector_auth_failed"},
        )


def _receipt(result) -> CollectorReceipt:
    record = result.record
    return CollectorReceipt(
        status="accepted" if result.created else "duplicate",
        event_id=record.event_id,
        receipt_id=record.receipt_id,
        delivery_status=record.status,
    )


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health")
def health(spool: SqliteSpool = Depends(get_spool)) -> dict[str, object]:
    return {"status": "ok", "spool": spool.stats()}


@app.get("/internal/auth/access", include_in_schema=False)
async def verify_ingress_access(
    authorization: str | None = Header(default=None),
    cf_access_jwt_assertion: str | None = Header(default=None, alias="Cf-Access-Jwt-Assertion"),
    operator_token: str = Depends(get_operator_bearer_token),
    access_verifier: CloudflareAccessVerifier = Depends(get_access_verifier),
) -> Response:
    """Internal Nginx `auth_request` verifier endpoint.

    Reachable only over internal CA-verified TLS from `ingress` on `edge_net` via `/_abb_auth` (`internal;`).
    Never grants access to `/v1/*` collector ingest routes or internal backend APIs.
    """
    decision = evaluate_ingress_auth_request(
        authorization_header=authorization,
        cf_access_jwt_header=cf_access_jwt_assertion,
        operator_bearer_token=operator_token,
        access_verifier=access_verifier,
    )
    if decision.allowed:
        return Response(
            status_code=status.HTTP_204_NO_CONTENT,
            headers={
                "Cache-Control": "no-store",
                "X-AgentBB-Auth-Mode": decision.mode,
            },
        )
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={
            "detail": {
                "error": "ingress_auth_failed",
                "reason": decision.reason,
            }
        },
        headers={"Cache-Control": "no-store"},
    )



@app.post("/v1/events", status_code=status.HTTP_202_ACCEPTED, response_model=CollectorReceipt)
async def ingest_event(
    event: SecurityEvent,
    background_tasks: BackgroundTasks,
    _: None = Depends(require_token),
    spool: SqliteSpool = Depends(get_spool),
    forwarder: CollectorForwarder = Depends(get_forwarder),
) -> CollectorReceipt:
    try:
        result = spool.enqueue(event)
    except SpoolFullError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "collector_backpressure"},
        ) from exc

    # Durable local acceptance happens first. Delivery can safely happen after
    # the response and may be retried without duplicating the canonical event.
    if result.record.status == "pending":
        background_tasks.add_task(forwarder.flush_event, event.event_id)
    return _receipt(result)




@app.post("/v1/source-events", status_code=status.HTTP_202_ACCEPTED, response_model=CollectorReceipt)
async def ingest_source_event(
    source_event: SourceEventEnvelope,
    background_tasks: BackgroundTasks,
    _: None = Depends(require_token),
    settings: CollectorSettings = Depends(get_settings),
    spool: SqliteSpool = Depends(get_spool),
    forwarder: CollectorForwarder = Depends(get_forwarder),
) -> CollectorReceipt:
    if source_event.source_type == SourceType.OTEL_OPENINFERENCE:
        if not settings.enable_otel_ingest:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": "otel_ingest_disabled"},
            )
        try:
            sanitized_dict = (
                extract_safe_otel_span_payload(source_event.payload)
                if "attributes" in source_event.payload
                else source_event.payload
            )
            validated = OtelOpenInferenceSpanPayload.model_validate(sanitized_dict)
            source_event = source_event.model_copy(
                update={"payload": validated.model_dump(exclude_none=True)}
            )
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={"error": "otel_span_invalid", "message": str(exc)},
            ) from exc

    try:
        result = spool.enqueue(source_event)
    except SpoolFullError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "collector_backpressure"},
        ) from exc

    background_tasks.add_task(forwarder.flush_event, source_event.source_event_id)
    receipt = _receipt(result)
    if not result.created:
        receipt.status = "duplicate"
    return receipt


@app.post("/v1/otel/spans", status_code=status.HTTP_202_ACCEPTED, response_model=BatchReceipt)
async def ingest_otel_spans(
    raw_body: dict[str, Any] = Body(...),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    _: None = Depends(require_token),
    settings: CollectorSettings = Depends(get_settings),
    spool: SqliteSpool = Depends(get_spool),
    forwarder: CollectorForwarder = Depends(get_forwarder),
) -> BatchReceipt:
    """Ingest standard OpenTelemetry OTLP/JSON or OpenInference span telemetry.

    Disabled by default (ABB_COLLECTOR_ENABLE_OTEL_INGEST=false). When enabled,
    sanitizes and validates every span in memory BEFORE durable SQLite spooling
    so raw prompts, completions, credentials, headers, and unknown attributes
    never touch disk or downstream services.
    """
    if not settings.enable_otel_ingest:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "otel_ingest_disabled"},
        )

    try:
        envelopes = sanitize_otel_ingest_request(
            raw_body,
            max_spans=settings.max_otel_spans_per_request,
        )
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail={
                "error": "batch_too_large",
                "max_spans": settings.max_otel_spans_per_request,
                "message": str(exc),
            },
        ) from exc
    except (ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": "otel_span_invalid", "message": str(exc)},
        ) from exc

    receipts: list[CollectorReceipt] = []
    accepted = 0
    duplicates = 0
    for envelope in envelopes:
        try:
            result = spool.enqueue(envelope)
        except SpoolFullError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"error": "collector_backpressure"},
            ) from exc
        if result.created:
            accepted += 1
        else:
            duplicates += 1
        receipts.append(_receipt(result))

    background_tasks.add_task(forwarder.flush_pending, limit=len(envelopes))
    return BatchReceipt(
        status="accepted",
        accepted=accepted,
        duplicates=duplicates,
        receipts=receipts,
    )


@app.post("/v1/events/batch", status_code=status.HTTP_202_ACCEPTED, response_model=BatchReceipt)
async def ingest_batch(
    batch: BatchIngestRequest,
    background_tasks: BackgroundTasks,
    _: None = Depends(require_token),
    settings: CollectorSettings = Depends(get_settings),
    spool: SqliteSpool = Depends(get_spool),
    forwarder: CollectorForwarder = Depends(get_forwarder),
) -> BatchReceipt:
    if len(batch.events) > settings.max_batch_events:
        raise HTTPException(
            status_code=413,
            detail={"error": "batch_too_large", "max_events": settings.max_batch_events},
        )

    receipts: list[CollectorReceipt] = []
    accepted = 0
    duplicates = 0
    for event in batch.events:
        try:
            result = spool.enqueue(event)
        except SpoolFullError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"error": "collector_backpressure"},
            ) from exc
        if result.created:
            accepted += 1
        else:
            duplicates += 1
        receipts.append(_receipt(result))

    background_tasks.add_task(forwarder.flush_pending, limit=len(batch.events))
    return BatchReceipt(
        status="accepted",
        accepted=accepted,
        duplicates=duplicates,
        receipts=receipts,
    )


@app.get("/v1/collector/stats", response_model=CollectorStats)
def collector_stats(
    _: None = Depends(require_token),
    spool: SqliteSpool = Depends(get_spool),
) -> CollectorStats:
    return CollectorStats.model_validate(spool.stats())


@app.post("/v1/collector/flush")
async def flush_collector(
    _: None = Depends(require_token),
    forwarder: CollectorForwarder = Depends(get_forwarder),
) -> dict[str, int]:
    result = await forwarder.flush_pending(limit=500)
    return {
        "attempted": result.attempted,
        "delivered": result.delivered,
        "failed": result.failed,
    }


