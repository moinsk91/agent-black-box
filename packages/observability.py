from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json
import logging
from time import perf_counter

from fastapi import FastAPI, Request
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from starlette.responses import JSONResponse, Response

from packages.internal_auth import (
    INTERNAL_SERVICE_IDENTITY_HEADER,
    INTERNAL_SERVICE_TOKEN_HEADER,
    INTERNAL_TENANT_ID_HEADER,
    get_internal_service_identity_token,
    get_internal_tenant_id,
    service_token_matches,
)


METRICS_IDENTITY = "prometheus"
METRICS_PATH = "/metrics"
OBSERVABILITY_EXCLUDED_PATHS = frozenset(
    {
        METRICS_PATH,
        "/health",
        "/health/live",
    }
)


def _metrics_authorized(
    request: Request,
    *,
    expected_token: str,
    expected_tenant_id: str,
) -> bool:
    identity = request.headers.get(INTERNAL_SERVICE_IDENTITY_HEADER)
    token = request.headers.get(INTERNAL_SERVICE_TOKEN_HEADER)
    tenant_id = request.headers.get(INTERNAL_TENANT_ID_HEADER)

    if identity != METRICS_IDENTITY:
        return False

    if not service_token_matches(token, expected_token):
        return False

    if not tenant_id:
        return False

    return hmac.compare_digest(
        tenant_id.encode("utf-8"),
        expected_tenant_id.encode("utf-8"),
    )


def _request_logger(service_name: str) -> logging.Logger:
    logger = logging.getLogger(f"agentbb.request.{service_name}")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not any(
        getattr(handler, "_agentbb_structured", False)
        for handler in logger.handlers
    ):
        handler = logging.StreamHandler()
        handler.setLevel(logging.INFO)
        handler.setFormatter(logging.Formatter("%(message)s"))
        setattr(handler, "_agentbb_structured", True)
        logger.addHandler(handler)

    return logger


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)

    if isinstance(path, str) and path.startswith("/"):
        return path

    return "unmatched"


def _utc_timestamp() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def install_observability(app: FastAPI, *, service_name: str) -> None:
    service_name = service_name.strip()
    if not service_name:
        raise RuntimeError("observability service name must not be empty")

    # Resolve credentials at application startup. In production this preserves
    # existing fail-closed weak/missing-secret behavior.
    expected_token = get_internal_service_identity_token(METRICS_IDENTITY)
    expected_tenant_id = get_internal_tenant_id()

    registry = CollectorRegistry()
    request_logger = _request_logger(service_name)

    request_total = Counter(
        "agentbb_http_requests_total",
        "Total Agent Black Box HTTP requests.",
        ("service", "method", "status"),
        registry=registry,
    )
    request_duration = Histogram(
        "agentbb_http_request_duration_seconds",
        "Agent Black Box HTTP request duration in seconds.",
        ("service", "method"),
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
        registry=registry,
    )
    inflight = Gauge(
        "agentbb_http_inflight_requests",
        "Current Agent Black Box HTTP requests in flight.",
        ("service",),
        registry=registry,
    )
    service_info = Gauge(
        "agentbb_service_info",
        "Static Agent Black Box service identity metric.",
        ("service",),
        registry=registry,
    )
    service_info.labels(service=service_name).set(1)

    @app.middleware("http")
    async def agentbb_metrics_middleware(request: Request, call_next):
        if request.url.path in OBSERVABILITY_EXCLUDED_PATHS:
            return await call_next(request)

        method = request.method.upper()
        started = perf_counter()
        status_code = 500

        inflight.labels(service=service_name).inc()

        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            elapsed = max(0.0, perf_counter() - started)

            request_total.labels(
                service=service_name,
                method=method,
                status=str(status_code),
            ).inc()

            request_duration.labels(
                service=service_name,
                method=method,
            ).observe(elapsed)

            inflight.labels(service=service_name).dec()

            payload = {
                "timestamp": _utc_timestamp(),
                "level": "INFO",
                "event": "http_request",
                "service": service_name,
                "method": method,
                "route": _route_template(request),
                "status": status_code,
                "duration_ms": round(elapsed * 1000.0, 3),
            }

            request_logger.info(
                json.dumps(
                    payload,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )

    @app.get(METRICS_PATH, include_in_schema=False)
    async def agentbb_metrics(request: Request):
        if not _metrics_authorized(
            request,
            expected_token=expected_token,
            expected_tenant_id=expected_tenant_id,
        ):
            return JSONResponse(
                status_code=403,
                content={"detail": {"error": "metrics_scrape_not_authorized"}},
            )

        return Response(
            content=generate_latest(registry),
            headers={"Content-Type": CONTENT_TYPE_LATEST},
        )
