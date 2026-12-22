from __future__ import annotations

import os
import re
from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, Query, Request

from packages.internal_auth import internal_request_headers
from packages.runtime_defense import ProductionHardeningError, TenantTopologyIsolationGuard
from packages.runtime_security import internal_httpx_verify

from .dependencies import check_neo4j, check_postgres, get_event_store
from .event_store import EventStore
from .operator_auth import (
    ALL_OPERATOR_READ_SCOPES,
    OperatorAPIError,
    OperatorPrincipal,
    decode_operator_cursor,
    encode_operator_cursor,
    require_operator_scope,
)

PLATFORM_VERSION = "1.1.0"
OPERATOR_API_VERSION = "operator.v1"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_PROVENANCE_SCAN_EVENTS = 5000

SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
ALLOWED_SEVERITIES: frozenset[str] = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
ALLOWED_INCIDENT_STATUSES: frozenset[str] = frozenset({"OPEN", "INVESTIGATING", "CLOSED", "RESOLVED"})

AUTHORITY_NODE_TYPES: frozenset[str] = frozenset(
    {
        "Task",
        "AgentInstance",
        "HumanPrincipal",
        "Identity",
        "AuthorityGrant",
        "Capability",
        "ResourceScope",
        "ToolExecution",
        "InformationTransfer",
    }
)

AUTHORITY_EDGE_TYPES: frozenset[str] = frozenset(
    {
        "ACTING_ON_BEHALF_OF",
        "DELEGATED_TO",
        "EXECUTED_AS",
        "ISSUED_GRANT",
        "GRANTS_AS",
        "GRANTS_CAPABILITY",
        "SCOPED_TO",
        "AUTHORIZED_BY",
        "INVOKED_TOOL",
        "INITIATED_TRANSFER",
    }
)

SWARM_ASSESSMENT_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("swarm_assessment", "swarm-assessment"),
    ("target_convergence", "target-convergence"),
    ("knowledge_transfer", "knowledge-transfer"),
    ("collective_exploration", "collective-exploration"),
    ("distributed_sensitive_transfer", "distributed-sensitive-transfer"),
    ("transfer_authorization", "transfer-authorization"),
    ("transfer_control_qualification", "transfer-control-qualification"),
    ("distributed_exfiltration_qualification", "distributed-exfiltration-qualification"),
    ("non_explicit_coordination_qualification", "non-explicit-coordination-qualification"),
    ("emergent_swarm_behavior_qualification", "emergent-swarm-behavior-qualification"),
    ("cross_signal_attack_qualification", "cross-signal-attack-qualification"),
)

def _enforce_operator_tenant_boundary(request: Request) -> str:
    try:
        return TenantTopologyIsolationGuard.authorize_request_tenant(
            request.query_params.get("tenant_id")
        )
    except ProductionHardeningError as exc:
        status_code = 403 if exc.code == "cross_tenant_access_denied" else 503
        raise OperatorAPIError(
            status_code=status_code,
            code=exc.code,
            message=exc.message,
        ) from exc


router = APIRouter(
    prefix="/operator/v1",
    tags=["operator-v1"],
    dependencies=[Depends(_enforce_operator_tenant_boundary)],
)


def get_operator_upstream_transport() -> httpx.BaseTransport | None:
    """Dependency override hook for deterministic in-memory upstream testing."""
    return None


def validate_identifier(value: str, field_name: str = "id") -> str:
    cleaned = value.strip()
    if not cleaned or ".." in cleaned or not SAFE_IDENTIFIER_RE.fullmatch(cleaned):
        raise OperatorAPIError(
            status_code=400,
            code="invalid_identifier",
            message=f"Invalid identifier for '{field_name}'.",
            details={"field": field_name},
        )
    return cleaned


def validate_optional_identifier(value: str | None, field_name: str) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return validate_identifier(cleaned, field_name)


def validate_page_limit(limit: int) -> int:
    if limit < 1 or limit > MAX_PAGE_LIMIT:
        raise OperatorAPIError(
            status_code=400,
            code="pagination_limit_out_of_range",
            message=f"Query parameter 'limit' must be between 1 and {MAX_PAGE_LIMIT}.",
            details={"min": 1, "max": MAX_PAGE_LIMIT, "requested": limit},
        )
    return limit


def parse_iso_timestamp(value: str | None, field_name: str) -> datetime | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_time_filter",
            message=f"Query parameter '{field_name}' must be an ISO-8601 timestamp with timezone.",
            details={"field": field_name},
        ) from exc
    if parsed.tzinfo is None:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_time_filter",
            message=f"Query parameter '{field_name}' must include an explicit timezone offset.",
            details={"field": field_name},
        )
    return parsed


def validate_time_window(
    since: str | None,
    until: str | None,
) -> tuple[datetime | None, datetime | None]:
    since_dt = parse_iso_timestamp(since, "since")
    until_dt = parse_iso_timestamp(until, "until")
    if since_dt is not None and until_dt is not None and since_dt > until_dt:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_time_window",
            message="Query parameter 'since' must not be later than 'until'.",
        )
    return since_dt, until_dt


def _upstream_timeout_seconds() -> float:
    raw = os.getenv("ABB_OPERATOR_UPSTREAM_TIMEOUT_SECONDS", "5.0").strip()
    try:
        parsed = float(raw)
    except ValueError:
        return 5.0
    return max(0.5, min(30.0, parsed))


def _upstream_url(env_name: str, default: str) -> str:
    return os.getenv(env_name, default).strip().rstrip("/")


def _upstream_get_json(
    *,
    env_name: str,
    default_url: str,
    path: str,
    params: dict[str, Any] | None = None,
    transport: httpx.BaseTransport | None = None,
    allow_404: bool = False,
) -> tuple[int, Any]:
    base_url = _upstream_url(env_name, default_url)
    url = f"{base_url}{path}"
    headers = internal_request_headers(identity="api-operator")
    headers["Accept"] = "application/json"

    client_kwargs: dict[str, Any] = {"timeout": _upstream_timeout_seconds()}
    if transport is not None:
        client_kwargs["transport"] = transport
    else:
        client_kwargs["verify"] = internal_httpx_verify()

    try:
        with httpx.Client(**client_kwargs) as client:
            response = client.get(url, params=params, headers=headers)
    except httpx.TimeoutException as exc:
        raise OperatorAPIError(
            status_code=504,
            code="upstream_service_timeout",
            message=f"Timed out querying internal service ({env_name}).",
            details={"service_env": env_name},
        ) from exc
    except httpx.HTTPError as exc:
        raise OperatorAPIError(
            status_code=502,
            code="upstream_service_unavailable",
            message=f"Internal service ({env_name}) is unreachable.",
            details={"service_env": env_name},
        ) from exc

    if allow_404 and response.status_code == 404:
        return 404, None

    if response.status_code >= 400:
        raise OperatorAPIError(
            status_code=502 if response.status_code >= 500 else response.status_code,
            code="upstream_service_error",
            message=f"Internal service ({env_name}) returned HTTP {response.status_code}.",
            details={"service_env": env_name, "upstream_status": response.status_code},
        )

    try:
        return response.status_code, response.json()
    except ValueError as exc:
        raise OperatorAPIError(
            status_code=502,
            code="upstream_invalid_json",
            message=f"Internal service ({env_name}) returned non-JSON payload.",
            details={"service_env": env_name},
        ) from exc


def _probe_upstream_live(
    env_name: str,
    default_url: str,
    transport: httpx.BaseTransport | None,
) -> bool:
    base_url = _upstream_url(env_name, default_url)
    client_kwargs: dict[str, Any] = {"timeout": min(3.0, _upstream_timeout_seconds())}
    if transport is not None:
        client_kwargs["transport"] = transport
    else:
        client_kwargs["verify"] = internal_httpx_verify()
    try:
        with httpx.Client(**client_kwargs) as client:
            resp = client.get(f"{base_url}/health/live")
            return resp.status_code == 200
    except Exception:
        return False


def _page_envelope(
    *,
    limit: int,
    returned: int,
    next_cursor: str | None,
) -> dict[str, Any]:
    return {
        "limit": limit,
        "returned": returned,
        "next_cursor": next_cursor,
        "has_more": next_cursor is not None,
    }


@router.get("/capabilities")
def get_operator_capabilities(
    principal: OperatorPrincipal = Depends(require_operator_scope("capabilities:read")),
) -> dict[str, Any]:
    return {
        "brand": "ABBX AI",
        "product": "Agent Black Box",
        "platform_version": PLATFORM_VERSION,
        "api_version": OPERATOR_API_VERSION,
        "read_only": True,
        "default_operating_mode": os.getenv("ABB_CONTAINMENT_DEFAULT_MODE", "observe").strip().lower(),
        "multi_tenant_isolation": False,
        "max_page_limit": MAX_PAGE_LIMIT,
        "default_page_limit": DEFAULT_PAGE_LIMIT,
        "pagination_mode": "cursor_keyset",
        "historical_event_cap_removed": True,
        "granted_scopes": sorted(principal.scopes),
        "supported_scopes": sorted(ALL_OPERATOR_READ_SCOPES),
        "supported_endpoints": [
            "/operator/v1/capabilities",
            "/operator/v1/health",
            "/operator/v1/runs",
            "/operator/v1/agents",
            "/operator/v1/events",
            "/operator/v1/events/{event_id}",
            "/operator/v1/detections",
            "/operator/v1/detections/{detection_id}",
            "/operator/v1/incidents",
            "/operator/v1/incidents/{incident_id}",
            "/operator/v1/runs/{run_id}/causal-graph",
            "/operator/v1/runs/{run_id}/authority-graph",
            "/operator/v1/runs/{run_id}/swarm",
            "/operator/v1/runs/{run_id}/provenance",
            "/operator/v1/defense/status",
            "/operator/v1/defense/modes",
            "/operator/v1/defense/policies",
            "/operator/v1/defense/decisions",
            "/operator/v1/defense/decisions/{decision_id}",
            "/operator/v1/defense/decisions/{decision_id}/evidence",
            "/operator/v1/defense/metrics",
            "/operator/v1/approvals",
            "/operator/v1/approvals/{approval_id}",
            "/operator/v1/containment",
            "/operator/v1/containment/{containment_id}",
            "/operator/v1/defense/mcp-servers",
            "/operator/v1/defense/mcp-tools",
            "/operator/v1/defense/gateway/health",
            "/operator/v1/defense/sdk-status",
            "/operator/v1/defense/journal",
            "/operator/v1/defense/journal/unknown-outcomes",
            "/operator/v1/defense/identity-providers",
            "/operator/v1/defense/containment-adapters",
            "/operator/v1/defense/pool-metrics",
            "/operator/v1/defense/shadow-evaluations",
        ],
        "disclosures": [
            "Read-only operator API: zero mutation, deletion, reset, or live containment endpoints.",
            "Observation-only default: Agent Black Box does not claim autonomous attack prevention.",
            "Single-tenant deployment model: operator tokens apply to the configured deployment tenant.",
        ],
    }


@router.get("/health")
def get_operator_health(
    principal: OperatorPrincipal = Depends(require_operator_scope("health:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    components: dict[str, bool] = {
        "postgres": False,
        "neo4j": False,
        "detection_engine": False,
        "incident_engine": False,
        "graph_builder": False,
        "swarm_engine": False,
    }
    for key, fn in (("postgres", check_postgres), ("neo4j", check_neo4j)):
        try:
            components[key] = bool(fn())
        except Exception:
            components[key] = False

    components["detection_engine"] = _probe_upstream_live(
        "ABB_DETECTION_ENGINE_URL",
        "http://detection-engine:8700",
        transport,
    )
    components["incident_engine"] = _probe_upstream_live(
        "ABB_INCIDENT_ENGINE_URL",
        "http://incident-engine:8800",
        transport,
    )
    components["graph_builder"] = _probe_upstream_live(
        "ABB_GRAPH_BUILDER_URL",
        "http://graph-builder:8600",
        transport,
    )
    components["swarm_engine"] = _probe_upstream_live(
        "ABB_SWARM_ENGINE_URL",
        "http://swarm-engine:8900",
        transport,
    )

    all_ok = all(components.values())
    containment_mode = os.getenv("ABB_CONTAINMENT_DEFAULT_MODE", "observe").strip().lower()
    return {
        "status": "ok" if all_ok else "degraded",
        "platform_version": PLATFORM_VERSION,
        "api_version": OPERATOR_API_VERSION,
        "read_only": True,
        "containment_default_mode": containment_mode,
        "observation_only_default": containment_mode == "observe",
        "granted_scopes": sorted(principal.scopes),
        "components": components,
    }


@router.get("/runs")
def list_operator_runs(
    agent_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("runs:read")),
    store: EventStore = Depends(get_event_store),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_agent = validate_optional_identifier(agent_id, "agent_id")
    since_dt, until_dt = validate_time_window(since, until)

    cursor_ts: datetime | None = None
    cursor_run: str | None = None
    if cursor:
        cursor_ts, cursor_run = decode_operator_cursor(cursor)

    items, has_more = store.query_runs(
        agent_id=validated_agent,
        since=since_dt,
        until=until_dt,
        cursor_ts=cursor_ts,
        cursor_id=cursor_run,
        limit=validated_limit,
    )
    next_cursor = (
        encode_operator_cursor(str(items[-1]["last_seen"]), str(items[-1]["run_id"]))
        if has_more and items
        else None
    )
    return {
        "items": items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(items),
            next_cursor=next_cursor,
        ),
    }


@router.get("/agents")
def list_operator_agents(
    run_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("agents:read")),
    store: EventStore = Depends(get_event_store),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    since_dt, until_dt = validate_time_window(since, until)

    cursor_ts: datetime | None = None
    cursor_agent: str | None = None
    if cursor:
        cursor_ts, cursor_agent = decode_operator_cursor(cursor)

    items, has_more = store.query_agents(
        run_id=validated_run,
        since=since_dt,
        until=until_dt,
        cursor_ts=cursor_ts,
        cursor_id=cursor_agent,
        limit=validated_limit,
    )
    next_cursor = (
        encode_operator_cursor(str(items[-1]["last_seen"]), str(items[-1]["agent_id"]))
        if has_more and items
        else None
    )
    return {
        "items": items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(items),
            next_cursor=next_cursor,
        ),
    }


@router.get("/events")
def list_operator_events(
    run_id: str | None = None,
    agent_id: str | None = None,
    event_type: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("events:read")),
    store: EventStore = Depends(get_event_store),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    validated_agent = validate_optional_identifier(agent_id, "agent_id")
    validated_type = validate_optional_identifier(event_type, "event_type")
    since_dt, until_dt = validate_time_window(since, until)

    cursor_ts: datetime | None = None
    cursor_id: str | None = None
    if cursor:
        cursor_ts, cursor_id = decode_operator_cursor(cursor)

    events, has_more = store.query_events(
        run_id=validated_run,
        agent_id=validated_agent,
        event_type=validated_type,
        since=since_dt,
        until=until_dt,
        cursor_ts=cursor_ts,
        cursor_id=cursor_id,
        limit=validated_limit,
    )
    next_cursor = (
        encode_operator_cursor(events[-1].timestamp.isoformat(), events[-1].event_id)
        if has_more and events
        else None
    )
    serialized = [ev.model_dump(mode="json") for ev in events]
    return {
        "items": serialized,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(serialized),
            next_cursor=next_cursor,
        ),
    }


@router.get("/events/{event_id}")
def get_operator_event(
    event_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("events:read")),
    store: EventStore = Depends(get_event_store),
) -> dict[str, Any]:
    validated_id = validate_identifier(event_id, "event_id")
    event = store.get(validated_id)
    if event is None:
        raise OperatorAPIError(
            status_code=404,
            code="event_not_found",
            message=f"SecurityEvent '{validated_id}' was not found.",
            details={"event_id": validated_id},
        )
    return {"item": event.model_dump(mode="json")}


@router.get("/detections")
def list_operator_detections(
    run_id: str | None = None,
    severity: str | None = None,
    rule_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("detections:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    validated_rule = validate_optional_identifier(rule_id, "rule_id")
    since_dt, until_dt = validate_time_window(since, until)

    normalized_severity: str | None = None
    if severity and severity.strip():
        normalized_severity = severity.strip().upper()
        if normalized_severity not in ALLOWED_SEVERITIES:
            raise OperatorAPIError(
                status_code=400,
                code="invalid_severity_filter",
                message=f"Severity must be one of {sorted(ALLOWED_SEVERITIES)}.",
                details={"severity": severity},
            )

    params: dict[str, Any] = {"limit": validated_limit}
    if validated_run:
        params["run_id"] = validated_run
    if normalized_severity:
        params["severity"] = normalized_severity
    if validated_rule:
        params["rule_id"] = validated_rule
    if since_dt:
        params["since"] = since_dt.isoformat()
    if until_dt:
        params["until"] = until_dt.isoformat()
    if cursor:
        cursor_dt, cursor_id = decode_operator_cursor(cursor)
        params["cursor_ts"] = cursor_dt.isoformat()
        params["cursor_id"] = cursor_id

    _, payload = _upstream_get_json(
        env_name="ABB_DETECTION_ENGINE_URL",
        default_url="http://detection-engine:8700",
        path="/v1/detections",
        params=params,
        transport=transport,
    )
    items = payload.get("detections", []) if isinstance(payload, dict) else []
    has_more = bool(payload.get("has_more")) if isinstance(payload, dict) else False
    next_cursor: str | None = None
    if has_more and items and isinstance(items[-1], dict):
        last_item = items[-1]
        if last_item.get("last_seen") and last_item.get("detection_id"):
            next_cursor = encode_operator_cursor(
                str(last_item["last_seen"]),
                str(last_item["detection_id"]),
            )

    return {
        "items": items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(items),
            next_cursor=next_cursor,
        ),
    }


@router.get("/detections/{detection_id}")
def get_operator_detection(
    detection_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("detections:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    validated_id = validate_identifier(detection_id, "detection_id")
    status_code, payload = _upstream_get_json(
        env_name="ABB_DETECTION_ENGINE_URL",
        default_url="http://detection-engine:8700",
        path=f"/v1/detections/{quote(validated_id, safe='')}",
        transport=transport,
        allow_404=True,
    )
    if status_code == 404 or payload is None:
        raise OperatorAPIError(
            status_code=404,
            code="detection_not_found",
            message=f"Detection '{validated_id}' was not found.",
            details={"detection_id": validated_id},
        )
    return {"item": payload}


@router.get("/incidents")
def list_operator_incidents(
    run_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("incidents:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    since_dt, until_dt = validate_time_window(since, until)

    normalized_severity: str | None = None
    if severity and severity.strip():
        normalized_severity = severity.strip().upper()
        if normalized_severity not in ALLOWED_SEVERITIES:
            raise OperatorAPIError(
                status_code=400,
                code="invalid_severity_filter",
                message=f"Severity must be one of {sorted(ALLOWED_SEVERITIES)}.",
                details={"severity": severity},
            )

    normalized_status: str | None = None
    if status and status.strip():
        normalized_status = status.strip().upper()
        if normalized_status not in ALLOWED_INCIDENT_STATUSES:
            raise OperatorAPIError(
                status_code=400,
                code="invalid_status_filter",
                message=f"Incident status must be one of {sorted(ALLOWED_INCIDENT_STATUSES)}.",
                details={"status": status},
            )

    params: dict[str, Any] = {"limit": validated_limit}
    if validated_run:
        params["run_id"] = validated_run
    if normalized_severity:
        params["severity"] = normalized_severity
    if normalized_status:
        params["status"] = normalized_status
    if since_dt:
        params["since"] = since_dt.isoformat()
    if until_dt:
        params["until"] = until_dt.isoformat()
    if cursor:
        cursor_dt, cursor_id = decode_operator_cursor(cursor)
        params["cursor_ts"] = cursor_dt.isoformat()
        params["cursor_id"] = cursor_id

    _, payload = _upstream_get_json(
        env_name="ABB_INCIDENT_ENGINE_URL",
        default_url="http://incident-engine:8800",
        path="/v1/incidents",
        params=params,
        transport=transport,
    )
    items = payload.get("incidents", []) if isinstance(payload, dict) else []
    has_more = bool(payload.get("has_more")) if isinstance(payload, dict) else False
    next_cursor: str | None = None
    if has_more and items and isinstance(items[-1], dict):
        last_item = items[-1]
        if last_item.get("last_seen") and last_item.get("incident_id"):
            next_cursor = encode_operator_cursor(
                str(last_item["last_seen"]),
                str(last_item["incident_id"]),
            )

    return {
        "items": items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(items),
            next_cursor=next_cursor,
        ),
    }


@router.get("/incidents/{incident_id}")
def get_operator_incident(
    incident_id: str,
    include_explanation: bool = True,
    _principal: OperatorPrincipal = Depends(require_operator_scope("incidents:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    validated_id = validate_identifier(incident_id, "incident_id")
    status_code, incident_payload = _upstream_get_json(
        env_name="ABB_INCIDENT_ENGINE_URL",
        default_url="http://incident-engine:8800",
        path=f"/v1/incidents/{quote(validated_id, safe='')}",
        transport=transport,
        allow_404=True,
    )
    if status_code == 404 or incident_payload is None:
        raise OperatorAPIError(
            status_code=404,
            code="incident_not_found",
            message=f"Incident '{validated_id}' was not found.",
            details={"incident_id": validated_id},
        )

    explanation_payload: Any = None
    if include_explanation:
        exp_status, exp_body = _upstream_get_json(
            env_name="ABB_INCIDENT_ENGINE_URL",
            default_url="http://incident-engine:8800",
            path=f"/v1/incidents/{quote(validated_id, safe='')}/explanation",
            transport=transport,
            allow_404=True,
        )
        if exp_status == 200:
            explanation_payload = exp_body

    return {
        "item": incident_payload,
        "explanation": explanation_payload,
    }


@router.get("/runs/{run_id}/causal-graph")
def get_operator_causal_graph(
    run_id: str,
    resource_id: str | None = None,
    _principal: OperatorPrincipal = Depends(require_operator_scope("graphs:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    validated_run = validate_identifier(run_id, "run_id")
    validated_resource = validate_optional_identifier(resource_id, "resource_id")

    _, run_graph = _upstream_get_json(
        env_name="ABB_GRAPH_BUILDER_URL",
        default_url="http://graph-builder:8600",
        path=f"/v1/runs/{quote(validated_run, safe='')}/graph",
        transport=transport,
    )
    nodes = run_graph.get("nodes", []) if isinstance(run_graph, dict) else []
    edges = run_graph.get("edges", []) if isinstance(run_graph, dict) else []

    candidate_resource = validated_resource
    if candidate_resource is None:
        for node in nodes:
            if isinstance(node, dict) and node.get("node_type") in {"Resource", "ResourceState"}:
                props = node.get("properties") or {}
                res_id = props.get("resource_id")
                if isinstance(res_id, str) and SAFE_IDENTIFIER_RE.fullmatch(res_id):
                    candidate_resource = res_id
                    break

    causal_path: dict[str, Any] | None = None
    if candidate_resource:
        cp_status, cp_payload = _upstream_get_json(
            env_name="ABB_GRAPH_BUILDER_URL",
            default_url="http://graph-builder:8600",
            path=f"/v1/runs/{quote(validated_run, safe='')}/causal-path",
            params={"resource_id": candidate_resource},
            transport=transport,
            allow_404=True,
        )
        if cp_status == 200 and isinstance(cp_payload, dict):
            causal_path = cp_payload

    edge_confidences = [
        float(e["confidence"])
        for e in edges
        if isinstance(e, dict) and isinstance(e.get("confidence"), (int, float))
    ]
    min_confidence = min(edge_confidences) if edge_confidences else None

    return {
        "run_id": validated_run,
        "resource_id": candidate_resource,
        "projection_mode": "confirmed_causal_path" if causal_path is not None else "full_run_graph",
        "node_count": len(nodes),
        "edge_count": len(edges),
        "min_edge_confidence": min_confidence,
        "nodes": nodes,
        "edges": edges,
        "causal_path": causal_path,
    }


@router.get("/runs/{run_id}/authority-graph")
def get_operator_authority_graph(
    run_id: str,
    capability_id: str | None = None,
    scope_id: str | None = None,
    _principal: OperatorPrincipal = Depends(require_operator_scope("graphs:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    validated_run = validate_identifier(run_id, "run_id")
    validated_capability = validate_optional_identifier(capability_id, "capability_id")
    validated_scope = validate_optional_identifier(scope_id, "scope_id")

    if (validated_capability is None) != (validated_scope is None):
        raise OperatorAPIError(
            status_code=400,
            code="incomplete_authority_path_filter",
            message="Provide both 'capability_id' and 'scope_id' together, or omit both.",
        )

    _, run_graph = _upstream_get_json(
        env_name="ABB_GRAPH_BUILDER_URL",
        default_url="http://graph-builder:8600",
        path=f"/v1/runs/{quote(validated_run, safe='')}/graph",
        transport=transport,
    )
    all_nodes = run_graph.get("nodes", []) if isinstance(run_graph, dict) else []
    all_edges = run_graph.get("edges", []) if isinstance(run_graph, dict) else []

    auth_nodes = [
        node
        for node in all_nodes
        if isinstance(node, dict) and node.get("node_type") in AUTHORITY_NODE_TYPES
    ]
    auth_node_keys = {str(node.get("key")) for node in auth_nodes if node.get("key")}
    auth_edges = [
        edge
        for edge in all_edges
        if isinstance(edge, dict)
        and edge.get("edge_type") in AUTHORITY_EDGE_TYPES
        and str(edge.get("source")) in auth_node_keys
        and str(edge.get("target")) in auth_node_keys
    ]

    authority_path: dict[str, Any] | None = None
    if validated_capability and validated_scope:
        ap_status, ap_payload = _upstream_get_json(
            env_name="ABB_GRAPH_BUILDER_URL",
            default_url="http://graph-builder:8600",
            path=f"/v1/runs/{quote(validated_run, safe='')}/authority-path",
            params={"capability_id": validated_capability, "scope_id": validated_scope},
            transport=transport,
            allow_404=True,
        )
        if ap_status == 200 and isinstance(ap_payload, dict):
            authority_path = ap_payload

    delegations = [
        {"from": edge.get("source"), "to": edge.get("target"), "evidence_event_ids": edge.get("evidence_event_ids", [])}
        for edge in auth_edges
        if edge.get("edge_type") in {"ACTING_ON_BEHALF_OF", "DELEGATED_TO"}
    ]
    grants = [
        node
        for node in auth_nodes
        if node.get("node_type") in {"AuthorityGrant", "Capability", "ResourceScope"}
    ]

    return {
        "run_id": validated_run,
        "node_count": len(auth_nodes),
        "edge_count": len(auth_edges),
        "nodes": auth_nodes,
        "edges": auth_edges,
        "delegations": delegations,
        "authority_artifacts": grants,
        "authority_path": authority_path,
    }


@router.get("/runs/{run_id}/swarm")
def get_operator_swarm_assessment(
    run_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("swarm:read")),
    transport: httpx.BaseTransport | None = Depends(get_operator_upstream_transport),
) -> dict[str, Any]:
    validated_run = validate_identifier(run_id, "run_id")
    assessments: dict[str, Any] = {}

    for field_key, route_suffix in SWARM_ASSESSMENT_ENDPOINTS:
        status_code, payload = _upstream_get_json(
            env_name="ABB_SWARM_ENGINE_URL",
            default_url="http://swarm-engine:8900",
            path=f"/v1/runs/{quote(validated_run, safe='')}/{route_suffix}",
            transport=transport,
            allow_404=True,
        )
        if status_code == 404:
            raise OperatorAPIError(
                status_code=404,
                code="run_graph_not_found",
                message=f"No causal graph found for run '{validated_run}'.",
                details={"run_id": validated_run},
            )
        assessments[field_key] = payload.get("assessment") if isinstance(payload, dict) else payload

    return {
        "run_id": validated_run,
        "evidence_class": "DERIVED",
        "swarm_risk_score": "Not scored",
        "disclosure": (
            "Structural multi-agent coordination evidence only (DERIVED); "
            "does not assign a numeric swarm risk score or infer malicious intent."
        ),
        "assessments": assessments,
    }


@router.get("/runs/{run_id}/provenance")
def get_operator_run_provenance(
    run_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("provenance:read")),
    store: EventStore = Depends(get_event_store),
) -> dict[str, Any]:
    validated_run = validate_identifier(run_id, "run_id")

    all_events = []
    cursor_ts: datetime | None = None
    cursor_id: str | None = None
    truncated = False

    while True:
        batch, has_more = store.query_events(
            run_id=validated_run,
            cursor_ts=cursor_ts,
            cursor_id=cursor_id,
            limit=MAX_PAGE_LIMIT,
        )
        all_events.extend(batch)
        if not has_more or not batch:
            break
        if len(all_events) >= MAX_PROVENANCE_SCAN_EVENTS:
            truncated = True
            break
        cursor_ts = batch[-1].timestamp
        cursor_id = batch[-1].event_id

    if not all_events:
        raise OperatorAPIError(
            status_code=404,
            code="run_not_found",
            message=f"No canonical events found for run '{validated_run}'.",
            details={"run_id": validated_run},
        )

    evidence_classes: dict[str, int] = {}
    integrity_counts: dict[str, int] = {}
    sources: set[str] = set()
    source_formats: set[str] = set()
    adapters: set[str] = set()
    trace_ids: set[str] = set()
    span_count = 0
    containment_records: list[dict[str, Any]] = []
    ledger: list[dict[str, Any]] = []

    for ev in sorted(all_events, key=lambda item: (item.timestamp, item.event_id)):
        ev_class = getattr(ev.evidence.evidence_class, "value", str(ev.evidence.evidence_class))
        ev_integrity = getattr(ev.evidence.integrity, "value", str(ev.evidence.integrity))
        evidence_classes[ev_class] = evidence_classes.get(ev_class, 0) + 1
        integrity_counts[ev_integrity] = integrity_counts.get(ev_integrity, 0) + 1
        if ev.evidence.source:
            sources.add(ev.evidence.source)
        if ev.normalization:
            if ev.normalization.source_format:
                source_formats.add(ev.normalization.source_format)
            if ev.normalization.adapter:
                adapters.add(ev.normalization.adapter)
        if ev.trace:
            if ev.trace.trace_id:
                trace_ids.add(ev.trace.trace_id)
            if ev.trace.span_id:
                span_count += 1
        if ev.containment is not None or ev.event_type.value in {"containment.decision", "containment.enforced"}:
            containment_records.append(
                {
                    "event_id": ev.event_id,
                    "event_type": ev.event_type.value,
                    "timestamp": ev.timestamp.isoformat(),
                    "mode": ev.containment.mode if ev.containment else None,
                    "decision": ev.containment.decision if ev.containment else None,
                    "enforced": ev.containment.enforced if ev.containment else (ev.event_type.value == "containment.enforced"),
                    "reason_codes": list(ev.containment.reason_codes) if ev.containment else [],
                    "source_detection_ids": list(ev.containment.source_detection_ids) if ev.containment else [],
                }
            )
        ledger.append(
            {
                "event_id": ev.event_id,
                "event_type": ev.event_type.value,
                "timestamp": ev.timestamp.isoformat(),
                "source": ev.evidence.source,
                "evidence_class": ev_class,
                "integrity": ev_integrity,
                "confidence": ev.evidence.confidence,
                "trace_id": ev.trace.trace_id if ev.trace else None,
                "span_id": ev.trace.span_id if ev.trace else None,
                "adapter": ev.normalization.adapter if ev.normalization else None,
            }
        )

    verified_count = integrity_counts.get("verified", 0)
    total_count = len(all_events)
    if verified_count == total_count:
        verification_posture = "VERIFIED"
    elif verified_count > 0:
        verification_posture = "PARTIAL"
    else:
        verification_posture = "PROVISIONAL_UNVERIFIED"

    return {
        "run_id": validated_run,
        "event_count": total_count,
        "truncated": truncated,
        "verification_posture": verification_posture,
        "evidence_classes": evidence_classes,
        "integrity_counts": integrity_counts,
        "sources": sorted(sources),
        "source_formats": sorted(source_formats),
        "adapters": sorted(adapters),
        "trace_ids": sorted(trace_ids),
        "span_count": span_count,
        "containment_events": containment_records,
        "ledger": ledger,
    }
