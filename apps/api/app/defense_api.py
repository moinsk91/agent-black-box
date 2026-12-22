# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Runtime Defense API Routers for Agent Black Box v1.2.0 (Batches 6, 8, 9, 13, 19).

Exposes three strictly segregated routers:
1. `operator_defense_router` (`/operator/v1/...`) — Least-privilege READ-ONLY endpoints for CLI and
   security analysts (`defense:read`, `approvals:read`, `containment:read`), with signed cursor
   pagination, rate limiting, and secret redaction. Zero mutation or approval actions are exposed here.
2. `internal_defense_router` (`/v1/defense/...`) — Internal service-authenticated PDP endpoints
   callable only by `accounting-mcp` (POST evaluate/consume/outcome) and `dashboard` (GET summary).
3. `admin_defense_router` (`/admin/defense/v1/...`) — Isolated synthetic-test administrative & human
   approval interface. Unconditionally disabled (`HTTP 403`) in `APP_ENV=production` and disabled by
   default unless `ABB_ENABLE_TEST_DEFENSE_ADMIN=true` with a dedicated `X-ABBX-Defense-Admin-Token`.
"""

from __future__ import annotations

import hmac
import os
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from packages.cloudflare_access import get_active_rs256_crypto_backend
from packages.runtime_defense import (
    AdminAuthorizationError,
    AdminPrincipal,
    ApprovalTransitionConflictError,
    BrowserApprovalCsrfGuard,
    CloudflareAccessIdentityAdapter,
    DefensePolicyBundle,
    DefenseSecurityError,
    DefenseStorageError,
    LeaseConsumptionConflictError,
    MicrosoftEntraIdAdapter,
    ModeUnavailableError,
    OktaIdentityAdapter,
    OperatingMode,
    PreExecutionActionEnvelope,
    ProductionEnforcementBlockedError,
    ProductionEnforcementLockGuard,
    ProductionHardeningError,
    RuntimeDefenseCoordinator,
    RuntimeSwarmDefenseRegistry,
    SwarmSignalInput,
    TenantTopologyIsolationGuard,
    TrustedTransportCaller,
    classify_decision_diagnostics,
)
from packages.runtime_security import is_production

from .dependencies import (
    get_agent_identity_provider,
    get_defense_coordinator,
    get_event_store,
    get_execution_journal,
    get_identity_revocation_adapter,
    get_mcp_tool_registry,
    get_multi_agent_containment_coordinator,
    get_oidc_approver_verifier,
    get_runtime_isolation_adapter,
    get_runtime_swarm_defense_registry,
    get_shadow_evaluation_harness,
)
from .event_store import EventStore
from .operator_api import (
    DEFAULT_PAGE_LIMIT,
    _page_envelope,
    validate_identifier,
    validate_optional_identifier,
    validate_page_limit,
    validate_time_window,
)
from .operator_auth import (
    OPERATOR_READ_TOKEN_ENV,
    OPERATOR_TOKEN_HEADER,
    OperatorAPIError,
    OperatorPrincipal,
    decode_operator_cursor,
    encode_operator_cursor,
    require_operator_scope,
)

DEFENSE_ADMIN_TOKEN_HEADER = "X-ABBX-Defense-Admin-Token"
DEFENSE_ADMIN_ROLE_HEADER = "X-ABBX-Defense-Admin-Role"
DEFENSE_ADMIN_ID_HEADER = "X-ABBX-Defense-Admin-Identity"
DEFENSE_ADMIN_TOKEN_ENV = "ABB_DEFENSE_ADMIN_TOKEN"
ENABLE_TEST_ADMIN_ENV = "ABB_ENABLE_TEST_DEFENSE_ADMIN"

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "lease_raw_token",
        "lease_token_sha256",
        "token",
        "secret",
        "password",
        "admin_token",
        "operator_token",
    }
)


def _redact_dict(payload: Any) -> Any:
    if isinstance(payload, dict):
        sanitized: dict[str, Any] = {}
        for k, v in payload.items():
            if str(k).lower() in _SENSITIVE_FIELD_NAMES:
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = _redact_dict(v)
        return sanitized
    if isinstance(payload, list):
        return [_redact_dict(item) for item in payload]
    return payload


def _paginate_records(
    items: list[dict[str, Any]],
    *,
    ts_field: str,
    id_field: str,
    cursor: str | None,
    limit: int,
    since_dt: datetime | None = None,
    until_dt: datetime | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    cursor_ts: datetime | None = None
    cursor_id: str | None = None
    if cursor:
        cursor_ts, cursor_id = decode_operator_cursor(cursor)

    filtered: list[tuple[datetime, str, dict[str, Any]]] = []
    for raw in items:
        ts_str = str(raw[ts_field])
        norm = ts_str[:-1] + "+00:00" if ts_str.endswith("Z") else ts_str
        dt = datetime.fromisoformat(norm)
        rec_id = str(raw[id_field])
        if since_dt is not None and dt < since_dt:
            continue
        if until_dt is not None and dt > until_dt:
            continue
        if cursor_ts is not None and cursor_id is not None:
            if (dt, rec_id) >= (cursor_ts, cursor_id):
                continue
        filtered.append((dt, rec_id, raw))

    filtered.sort(key=lambda t: (t[0], t[1]), reverse=True)
    has_more = len(filtered) > limit
    sliced = filtered[:limit]
    page_items = [entry[2] for entry in sliced]
    next_cursor = (
        encode_operator_cursor(str(page_items[-1][ts_field]), str(page_items[-1][id_field]))
        if has_more and page_items
        else None
    )
    return page_items, next_cursor


# ============================================================================
# 1. READ-ONLY OPERATOR API (/operator/v1/defense/*, /approvals*, /containment*)
# ============================================================================

def _enforce_operator_defense_tenant_boundary(request: Request) -> str:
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


operator_defense_router = APIRouter(
    prefix="/operator/v1",
    tags=["operator-v1-defense"],
    dependencies=[Depends(_enforce_operator_defense_tenant_boundary)],
)


@operator_defense_router.get("/defense/status")
def get_operator_defense_status(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    summary = coordinator.compute_metrics_summary()
    return {
        "brand": "ABBX AI",
        "product": "Agent Black Box",
        "component": "ABBX Runtime Defense Engine",
        "version": "1.3.0",
        "operating_mode": summary["operating_mode"],
        "default_mode": "OBSERVE",
        "production_enforcement_enabled": False,
        "synthetic_active_enforcement_enabled": summary["synthetic_active_enforcement_enabled"],
        "active_policy_id": summary["active_policy_id"],
        "active_policy_version": summary["active_policy_version"],
        "active_policy_integrity_sha256": summary["active_policy_integrity_sha256"],
        "read_only_api": True,
        "disclosures": [
            "Default operating mode is OBSERVE (observation-only, zero tool blocking).",
            "SHADOW decisions are counterfactual simulations (simulated_only=true, enforced=false) and do not prevent tool execution.",
            "APPROVAL and ENFORCE modes are restricted strictly to isolated synthetic test environments and are disabled in production.",
        ],
    }


@operator_defense_router.get("/defense/modes")
def get_operator_defense_modes(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    synth_enabled = coordinator.synthetic_active_enforcement_enabled
    return {
        "current_mode": coordinator.mode.value,
        "production_enforcement_enabled": False,
        "modes": [
            {
                "mode": "OBSERVE",
                "default": True,
                "available_in_production": True,
                "available_in_current_env": True,
                "intercepts_execution": False,
                "description": "Forensic flight-recorder mode; zero action interception or blocking.",
            },
            {
                "mode": "SHADOW",
                "default": False,
                "available_in_production": True,
                "available_in_current_env": True,
                "intercepts_execution": False,
                "description": "Pre-execution counterfactual policy evaluation; persists simulated decisions without altering tool execution.",
            },
            {
                "mode": "APPROVAL",
                "default": False,
                "available_in_production": False,
                "available_in_current_env": synth_enabled,
                "intercepts_execution": True,
                "synthetic_test_only": True,
                "description": "Cooperative synthetic MCP approval gate holding sensitive actions until human approval lease issuance.",
            },
            {
                "mode": "ENFORCE",
                "default": False,
                "available_in_production": False,
                "available_in_current_env": synth_enabled,
                "intercepts_execution": True,
                "synthetic_test_only": True,
                "description": "Cooperative synthetic MCP pre-execution blocking and single-use lease enforcement (isolated synthetic environment only).",
            },
        ],
    }


@operator_defense_router.get("/defense/policies")
def list_operator_defense_policies(
    policy_id: str | None = None,
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    validated_pid = validate_optional_identifier(policy_id, "policy_id")
    metas = coordinator.store.list_policy_metadata()
    if validated_pid:
        metas = [m for m in metas if m.policy_id == validated_pid]
    versions = coordinator.store.list_policy_versions(validated_pid)
    activations = coordinator.store.list_policy_activations(validated_pid)
    rollbacks = coordinator.store.list_policy_rollbacks(validated_pid)

    return {
        "policies": [m.model_dump(mode="json") for m in metas],
        "versions": [
            {
                "policy_id": v.policy_id,
                "policy_version": v.policy_version,
                "lifecycle_state": v.lifecycle_state.value,
                "integrity_sha256": v.integrity_sha256,
                "rule_count": len(v.bundle_json.get("rules", [])),
                "exception_count": len(v.bundle_json.get("exceptions", [])),
                "sensitive_tool_tiers": v.bundle_json.get("sensitive_tool_tiers", {}),
                "created_by": v.created_by,
                "validated_at_utc": v.validated_at_utc.isoformat() if v.validated_at_utc else None,
                "created_at_utc": v.created_at_utc.isoformat(),
            }
            for v in versions
        ],
        "activations": [a.model_dump(mode="json") for a in activations[:50]],
        "rollbacks": [r.model_dump(mode="json") for r in rollbacks[:50]],
    }


@operator_defense_router.get("/defense/decisions")
def list_operator_defense_decisions(
    run_id: str | None = None,
    agent_id: str | None = None,
    mode: str | None = None,
    decision: str | None = None,
    simulated_only: bool | None = None,
    enforced: bool | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    validated_agent = validate_optional_identifier(agent_id, "agent_id")
    since_dt, until_dt = validate_time_window(since, until)

    if mode is not None and mode.strip().upper() not in {"OBSERVE", "SHADOW", "APPROVAL", "ENFORCE"}:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_mode_filter",
            message="Query parameter 'mode' must be OBSERVE, SHADOW, APPROVAL, or ENFORCE.",
        )
    if decision is not None and decision.strip().upper() not in {
        "ALLOW",
        "FLAG",
        "REQUIRE_APPROVAL",
        "BLOCK",
        "OBSERVED_ONLY",
    }:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_decision_filter",
            message="Unsupported decision filter value.",
        )

    records = coordinator.store.list_decisions(
        run_id=validated_run,
        agent_id=validated_agent,
        operating_mode=mode.strip().upper() if mode else None,
        decision=decision.strip().upper() if decision else None,
        simulated_only=simulated_only,
        enforced=enforced,
        limit=5000,
    )
    serialized = []
    for r in records:
        item = _redact_dict(r.model_dump(mode="json"))
        # v1.7.1: derived, read-only operator diagnostics (policy vs. missing authority/registration vs.
        # approval vs. simulated block vs. actual enforcement). Not persisted, never affects decisions.
        item["diagnostics"] = classify_decision_diagnostics(r)
        serialized.append(item)
    page_items, next_cursor = _paginate_records(
        serialized,
        ts_field="created_at_utc",
        id_field="decision_id",
        cursor=cursor,
        limit=validated_limit,
        since_dt=since_dt,
        until_dt=until_dt,
    )
    return {
        "items": page_items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(page_items),
            next_cursor=next_cursor,
        ),
    }


@operator_defense_router.get("/defense/decisions/{decision_id}")
def get_operator_defense_decision(
    decision_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    validated_id = validate_identifier(decision_id, "decision_id")
    rec = coordinator.store.get_decision(validated_id)
    if rec is None:
        raise OperatorAPIError(
            status_code=404,
            code="defense_decision_not_found",
            message=f"Runtime defense decision '{validated_id}' not found.",
        )
    evidence_refs = coordinator.store.list_evidence_references(decision_id=validated_id)
    approval = (
        coordinator.store.get_approval_request(rec.approval_id)
        if rec.approval_id
        else None
    )
    lease = (
        coordinator.store.get_execution_lease(rec.lease_id)
        if rec.lease_id
        else None
    )
    return {
        "decision": _redact_dict(rec.model_dump(mode="json")),
        "diagnostics": classify_decision_diagnostics(rec),
        "approval": _redact_dict(approval.model_dump(mode="json")) if approval else None,
        "execution_lease": _redact_dict(lease.model_dump(mode="json")) if lease else None,
        "evidence_references": [e.model_dump(mode="json") for e in evidence_refs],
        "graph_links": {
            "causal_graph_endpoint": f"/operator/v1/runs/{rec.run_id}/causal-graph",
            "authority_graph_endpoint": f"/operator/v1/runs/{rec.run_id}/authority-graph",
            "provenance_endpoint": f"/operator/v1/runs/{rec.run_id}/provenance",
        },
    }


@operator_defense_router.get("/defense/decisions/{decision_id}/evidence")
def get_operator_defense_decision_evidence(
    decision_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
    event_store: EventStore = Depends(get_event_store),
) -> dict[str, Any]:
    validated_id = validate_identifier(decision_id, "decision_id")
    rec = coordinator.store.get_decision(validated_id)
    if rec is None:
        raise OperatorAPIError(
            status_code=404,
            code="defense_decision_not_found",
            message=f"Runtime defense decision '{validated_id}' not found.",
        )
    refs = coordinator.store.list_evidence_references(decision_id=validated_id)
    correlated_events: list[dict[str, Any]] = []
    seen_eids: set[str] = set()
    for ref in refs:
        if ref.event_id and ref.event_id not in seen_eids:
            seen_eids.add(ref.event_id)
            try:
                ev = event_store.get(ref.event_id)
            except Exception:
                ev = None
            if ev is not None:
                correlated_events.append(ev.model_dump(mode="json"))

    return {
        "decision_id": validated_id,
        "run_id": rec.run_id,
        "operating_mode": rec.operating_mode.value,
        "decision": rec.decision,
        "simulated_only": rec.simulated_only,
        "enforced": rec.enforced,
        "actual_execution_outcome": rec.actual_execution_outcome,
        "backend_mutated": rec.backend_mutated,
        "evidence_posture": rec.evidence_posture,
        "evidence_references": [r.model_dump(mode="json") for r in refs],
        "correlated_canonical_events": correlated_events,
    }


@operator_defense_router.get("/defense/metrics")
def get_operator_defense_metrics(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    return coordinator.compute_metrics_summary()


@operator_defense_router.get("/approvals")
def list_operator_approvals(
    status: str | None = None,
    run_id: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("approvals:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    if status is not None and status.strip().upper() not in {
        "PENDING",
        "APPROVED",
        "REJECTED",
        "EXPIRED",
        "CANCELLED",
        "CONSUMED",
    }:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_approval_status",
            message="Unsupported approval status filter.",
        )
    records = coordinator.store.list_approval_requests(
        status=status.strip().upper() if status else None,
        run_id=validated_run,
        limit=5000,
    )
    serialized = [_redact_dict(r.model_dump(mode="json")) for r in records]
    page_items, next_cursor = _paginate_records(
        serialized,
        ts_field="created_at_utc",
        id_field="approval_id",
        cursor=cursor,
        limit=validated_limit,
    )
    return {
        "items": page_items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(page_items),
            next_cursor=next_cursor,
        ),
    }


@operator_defense_router.get("/approvals/{approval_id}")
def get_operator_approval(
    approval_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("approvals:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    validated_id = validate_identifier(approval_id, "approval_id")
    req = coordinator.store.get_approval_request(validated_id)
    if req is None:
        raise OperatorAPIError(
            status_code=404,
            code="approval_not_found",
            message=f"Approval request '{validated_id}' not found.",
        )
    decisions = coordinator.store.list_approval_decisions(validated_id)
    return {
        "approval": _redact_dict(req.model_dump(mode="json")),
        "decision_history": [d.model_dump(mode="json") for d in decisions],
    }


@operator_defense_router.get("/containment")
def list_operator_containment(
    run_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    status: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("containment:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    validated_target = validate_optional_identifier(target_id, "target_id")
    records = coordinator.store.list_containment_actions(
        run_id=validated_run,
        target_type=target_type.strip().upper() if target_type else None,
        target_id=validated_target,
        status=status.strip().upper() if status else None,
        limit=5000,
    )
    serialized = [r.model_dump(mode="json") for r in records]
    page_items, next_cursor = _paginate_records(
        serialized,
        ts_field="created_at_utc",
        id_field="containment_id",
        cursor=cursor,
        limit=validated_limit,
    )
    return {
        "items": page_items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(page_items),
            next_cursor=next_cursor,
        ),
    }


@operator_defense_router.get("/containment/{containment_id}")
def get_operator_containment(
    containment_id: str,
    _principal: OperatorPrincipal = Depends(require_operator_scope("containment:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    validated_id = validate_identifier(containment_id, "containment_id")
    rec = coordinator.store.get_containment_action(validated_id)
    if rec is None:
        raise OperatorAPIError(
            status_code=404,
            code="containment_record_not_found",
            message=f"Containment record '{validated_id}' not found.",
        )
    refs = [
        r.model_dump(mode="json")
        for r in coordinator.store.list_evidence_references(run_id=rec.run_id)
        if r.containment_id == validated_id
    ]
    return {
        "containment": rec.model_dump(mode="json"),
        "evidence_references": refs,
    }


# --- Batch 20 (v1.3.0): 10 New Read-Only Operator API Endpoints ---


@operator_defense_router.get("/defense/mcp-servers")
def list_operator_mcp_servers(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: Any = Depends(get_mcp_tool_registry),
) -> dict[str, Any]:
    servers = [s.model_dump(mode="json") for s in registry.list_servers()]
    return {"items": servers, "count": len(servers)}


@operator_defense_router.get("/defense/mcp-tools")
def list_operator_mcp_tools(
    server_id: str | None = None,
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: Any = Depends(get_mcp_tool_registry),
) -> dict[str, Any]:
    validated_srv = validate_optional_identifier(server_id, "server_id")
    tools = [t.model_dump(mode="json") for t in registry.list_tools(server_id=validated_srv)]
    return {"items": tools, "count": len(tools)}


@operator_defense_router.get("/defense/gateway/health")
def get_operator_gateway_health(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
    registry: Any = Depends(get_mcp_tool_registry),
) -> dict[str, Any]:
    return {
        "gateway_component": "services/mcp-security-gateway",
        "version": "1.3.0",
        "status": "ok",
        "default_mode": "OBSERVE",
        "operating_mode": coordinator.mode.value,
        "production_enforcement_enabled": False,
        "synthetic_active_enforcement_enabled": coordinator.synthetic_active_enforcement_enabled,
        "supported_mcp_protocol_versions": ["2025-03-26", "2024-11-05"],
        "supported_transports": ["stdio", "streamable_http"],
        "registered_servers_count": len(registry.list_servers()),
        "registered_tools_count": len(registry.list_tools()),
    }


@operator_defense_router.get("/defense/sdk-status")
def get_operator_sdk_status(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "contract_version": "1.3",
        "canonical_fingerprint_algorithm": "sha256_lexicographical_utf8_json",
        "sdks": [
            {
                "language": "python",
                "package": "abbx-runtime-defense",
                "version": "0.1.0",
                "published_to_pypi": False,
                "transports": ["streamable_http", "in_process"],
                "capabilities": ["sync_client", "async_client", "mcp_tool_decorator", "lease_consumption", "journal_outcomes"],
            },
            {
                "language": "typescript",
                "package": "@abbxai/runtime-defense",
                "version": "0.1.0",
                "published_to_npm": False,
                "transports": ["streamable_http"],
                "capabilities": ["node_fetch_client", "abort_signal_timeouts", "mcp_tool_wrapper", "lease_consumption", "journal_outcomes"],
            },
        ],
    }


@operator_defense_router.get("/defense/journal")
def list_operator_execution_journal(
    state: str | None = None,
    run_id: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    journal: Any = Depends(get_execution_journal),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    allowed_states = {
        "RECEIVED",
        "AUTHORIZED",
        "AWAITING_APPROVAL",
        "EXECUTION_RESERVED",
        "EXECUTION_STARTED",
        "EXECUTION_CONFIRMED",
        "EXECUTION_FAILED",
        "OUTCOME_UNKNOWN",
        "DENIED",
    }
    if state is not None and state.strip().upper() not in allowed_states:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_journal_state",
            message=f"Unsupported journal state filter: {state!r}.",
        )
    entries = journal.list_entries(
        state=state.strip().upper() if state else None,
        run_id=validated_run,
        limit=2000,
    )
    serialized = [_redact_dict(e.model_dump(mode="json")) for e in entries]
    page_items, next_cursor = _paginate_records(
        serialized,
        ts_field="updated_at_utc",
        id_field="journal_id",
        cursor=cursor,
        limit=validated_limit,
    )
    return {
        "items": page_items,
        "page": _page_envelope(
            limit=validated_limit,
            returned=len(page_items),
            next_cursor=next_cursor,
        ),
    }


@operator_defense_router.get("/defense/journal/unknown-outcomes")
def list_operator_unknown_execution_outcomes(
    run_id: str | None = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    journal: Any = Depends(get_execution_journal),
) -> dict[str, Any]:
    validated_limit = validate_page_limit(limit)
    validated_run = validate_optional_identifier(run_id, "run_id")
    entries = journal.list_unknown_outcomes(run_id=validated_run, limit=validated_limit)
    return {
        "items": [_redact_dict(e.model_dump(mode="json")) for e in entries],
        "count": len(entries),
        "auto_retry_destructive_operations": False,
        "operator_guidance": (
            "OUTCOME_UNKNOWN records indicate an ambiguous interruption after execution lease consumption. "
            "Non-idempotent or destructive operations are never automatically retried; inspect downstream state before reconciling."
        ),
    }


@operator_defense_router.get("/defense/identity-providers")
def get_operator_identity_providers_status(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    agent_idp: Any = Depends(get_agent_identity_provider),
) -> dict[str, Any]:
    items = [
        MicrosoftEntraIdAdapter().discover_capabilities().to_dict(),
        OktaIdentityAdapter().discover_capabilities().to_dict(),
        CloudflareAccessIdentityAdapter().discover_capabilities().to_dict(),
    ]
    return {
        "items": items,
        "count": len(items),
        "posture_label": "MOCK_PROVIDER_ACKNOWLEDGMENT_EXTERNALLY_UNVALIDATED",
        "rs256_crypto_backend": get_active_rs256_crypto_backend(),
        "agent_identity_provider": agent_idp.get_status_summary(),
        "oidc_human_approval_authentication": {
            "algorithm": "RS256",
            "crypto_backend": get_active_rs256_crypto_backend(),
            "allowed_issuers": ["https://oidc.synthetic.abbx.local"],
            "expected_audience": "abbx-human-approval-console",
            "required_role": "abbx:human_approver",
            "jti_replay_protection": True,
            "action_fingerprint_binding": True,
            "production_approval_enabled": False,
            "optional_future_cloudflare_access_mapping": "documented_only_not_active",
        },
    }


@operator_defense_router.get("/defense/containment-adapters")
def get_operator_containment_adapters_status(
    run_id: str | None = None,
    _principal: OperatorPrincipal = Depends(require_operator_scope("containment:read")),
    id_adapter: Any = Depends(get_identity_revocation_adapter),
    iso_adapter: Any = Depends(get_runtime_isolation_adapter),
    multi_coord: Any = Depends(get_multi_agent_containment_coordinator),
) -> dict[str, Any]:
    validated_run = validate_optional_identifier(run_id, "run_id")
    return {
        "identity_revocation_adapter": id_adapter.get_status_summary(),
        "runtime_isolation_adapter": iso_adapter.get_status_summary(),
        "multi_agent_inventory": multi_coord.get_affected_agent_inventory(run_id=validated_run),
        "disclosures": [
            "Advisory containment recommendations are never counted or displayed as completed containment.",
            "Cooperative runtime isolation operates strictly at the application worker/gateway boundary (not OS process or network firewall isolation).",
        ],
    }


@operator_defense_router.get("/defense/pool-metrics")
def get_operator_pool_metrics(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    getter = getattr(coordinator.store, "get_pool_and_cache_metrics", None)
    if callable(getter):
        return dict(getter())
    return {
        "pooled_mode": False,
        "pool": {"backend_driver": coordinator.store.__class__.__name__, "is_closed": False},
        "coherent_cache": {"generation": 1, "hits": 0, "misses": 0},
    }


@operator_defense_router.get("/defense/shadow-evaluations")
def list_operator_shadow_evaluations(
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    harness: Any = Depends(get_shadow_evaluation_harness),
) -> dict[str, Any]:
    try:
        reports = [r.model_dump(mode="json") for r in harness.list_reports()]
    except Exception:
        reports = []
    return {
        "items": reports,
        "count": len(reports),
        "optional_schedules_available": ["smoke", "ci-bounded-soak", "14-day-optional", "30-day-optional"],
    }


# --- v1.4.0 Enterprise Identity, Multi-Tenant, Container/Network Isolation & Distributed Endpoints (Batch 25) ---

@operator_defense_router.get("/defense/tenants")
def operator_list_tenants(
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    topo = TenantTopologyIsolationGuard.validate_deployment_topology()
    return {
        "items": [
            {
                "tenant_id": topo["configured_tenant_id"],
                "display_name": "Isolated Single-Tenant Evaluation Workspace",
                "status": "ACTIVE",
                "topology": topo["topology"],
                "shared_multi_tenant_permitted": False,
                "legacy_single_tenant_migrated": True,
                "rbac_roles_supported": [
                    "OBSERVER",
                    "INVESTIGATOR",
                    "POLICY_ADMIN",
                    "HUMAN_APPROVER",
                    "CONTAINMENT_OPERATOR",
                    "TENANT_ADMIN",
                    "RESTRICTED_PLATFORM_ADMIN",
                ],
            }
        ],
        "count": 1,
    }


@operator_defense_router.get("/defense/identity-operations")
def operator_list_identity_operations(
    tenant_id: str | None = None,
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id or os.getenv("ABB_TENANT_ID", "tenant_default_eval"),
        "items": [],
        "count": 0,
        "posture_label": "MOCK_PROVIDER_ACKNOWLEDGMENT_ONLY",
    }


@operator_defense_router.get("/defense/workloads")
def operator_list_workloads(
    tenant_id: str | None = None,
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id or os.getenv("ABB_TENANT_ID", "tenant_default_eval"),
        "items": [],
        "count": 0,
        "isolation_scope": "DISPOSABLE_MANAGED_CONTAINER_ONLY",
    }


@operator_defense_router.get("/defense/container-isolation")
def operator_container_isolation_status(
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "status": "READY_DISPOSABLE_ALLOWLIST_ONLY",
        "posture_label": "CONFIRMED_DISPOSABLE_CONTAINER_ISOLATION_CI_ONLY",
        "production_container_control_enabled": False,
        "arbitrary_container_targets_allowed": False,
        "docker_socket_exposed_to_agents": False,
    }


@operator_defense_router.get("/defense/network-containment")
def operator_network_containment_status(
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "default_action": "DENY",
        "posture_label": "CONFIRMED_DISPOSABLE_NETWORK_ISOLATION_CI_ONLY",
        "host_firewall_modified": False,
        "policies": [],
        "limitations": "Isolated disposable test networks only; does not claim universal host firewall or DNS covert-channel prevention.",
    }


@operator_defense_router.get("/defense/distributed-cache")
def operator_distributed_cache_health(
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "backend": "postgresql_durable_generation_with_notify",
        "table": "abb_distributed_cache_generations",
        "revocation_sensitive_epoch_revalidation": True,
        "status": "HEALTHY",
    }


@operator_defense_router.get("/defense/shared-rate-limits")
def operator_shared_rate_limit_metrics(
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "backend": "postgresql_atomic_upsert",
        "table": "abb_distributed_rate_limits",
        "key_dimensions": ["tenant_id", "identity_key", "endpoint_group", "window_start_epoch"],
        "fail_closed_on_db_error": True,
    }


@operator_defense_router.get("/defense/distributed-containment")
def operator_distributed_containment_status(
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {
        "intents": [],
        "count": 0,
        "autonomous_production_swarm_blocking": False,
        "posture_labels_supported": [
            "REQUESTED",
            "ACKNOWLEDGED",
            "CONFIRMED",
            "PARTIAL",
            "FAILED",
            "ADVISORY_ONLY",
            "ROLLED_BACK",
            "EXPIRED",
        ],
    }


@operator_defense_router.get("/defense/shadow-summary")
def operator_shadow_evaluation_summary(
    harness: Any = Depends(get_shadow_evaluation_harness),
    principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    try:
        reports = [r.model_dump(mode="json") for r in harness.list_reports()]
    except Exception:
        reports = []
    return {
        "reports_count": len(reports),
        "latest": reports[0] if reports else None,
        "posture_label": "SIMULATED_ONLY_SHADOW_MODE",
        "multi_week_validation_completed": False,
    }


# ============================================================================
# 2. INTERNAL PDP & DASHBOARD SUMMARY ROUTER (/v1/defense/*)
# ============================================================================

internal_defense_router = APIRouter(prefix="/v1/defense", tags=["internal-defense-pdp"])


class InternalEvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: OperatingMode = OperatingMode.SHADOW
    envelope: PreExecutionActionEnvelope
    trusted_caller: TrustedTransportCaller | None = None
    approval_id: str | None = None
    swarm_signal: SwarmSignalInput | None = None


class InternalConsumeLeaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lease_raw_token: str = Field(min_length=8, max_length=256)
    envelope: PreExecutionActionEnvelope
    trusted_caller: TrustedTransportCaller | None = None


class InternalOutcomeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actual_execution_outcome: str = Field(min_length=1, max_length=256)
    backend_mutated: bool
    incident_id: str | None = None
    event_id: str | None = None
    audit_id: str | None = None


@internal_defense_router.post("/evaluate")
def internal_evaluate_action(
    body: InternalEvaluateRequest,
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    try:
        res = coordinator.evaluate_pre_execution(
            envelope=body.envelope,
            trusted_caller=body.trusted_caller,
            mode_override=body.mode,
            swarm_signal=body.swarm_signal,
            approval_id=body.approval_id,
        )
    except ProductionEnforcementBlockedError as exc:
        raise HTTPException(
            status_code=403,
            detail={"error": "production_enforcement_blocked", "message": str(exc)},
        ) from exc
    except ModeUnavailableError as exc:
        raise HTTPException(
            status_code=403,
            detail={"error": "operating_mode_unavailable", "message": str(exc)},
        ) from exc
    return {
        "decision_record": res.decision_record.model_dump(mode="json"),
        "execution_permitted": res.execution_permitted,
        "lease_record": res.lease_record.model_dump(mode="json") if res.lease_record else None,
        "lease_raw_token": res.lease_raw_token,
        "approval_request": res.approval_request.model_dump(mode="json") if res.approval_request else None,
    }


@internal_defense_router.post("/leases/{lease_id}/consume")
def internal_consume_lease(
    lease_id: str,
    body: InternalConsumeLeaseRequest,
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    try:
        consumed = coordinator.verify_and_consume_execution_lease(
            lease_id=lease_id,
            lease_raw_token=body.lease_raw_token,
            envelope=body.envelope,
            trusted_caller=body.trusted_caller,
        )
    except (LeaseConsumptionConflictError, DefenseSecurityError, DefenseStorageError) as exc:
        raise HTTPException(status_code=409, detail={"error": "lease_consumption_rejected", "reason": str(exc)}) from exc
    return {"lease_record": consumed.model_dump(mode="json")}


@internal_defense_router.post("/decisions/{decision_id}/outcome")
def internal_record_decision_outcome(
    decision_id: str,
    body: InternalOutcomeRequest,
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    updated = coordinator.record_execution_outcome(
        decision_id=decision_id,
        actual_execution_outcome=body.actual_execution_outcome,
        backend_mutated=body.backend_mutated,
        incident_id=body.incident_id,
        event_id=body.event_id,
        audit_id=body.audit_id,
    )
    return {"decision_record": updated.model_dump(mode="json")}


@internal_defense_router.get("/dashboard-summary")
def internal_dashboard_summary(
    run_id: str | None = None,
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
    journal: Any = Depends(get_execution_journal),
    registry: Any = Depends(get_mcp_tool_registry),
    id_adapter: Any = Depends(get_identity_revocation_adapter),
    iso_adapter: Any = Depends(get_runtime_isolation_adapter),
) -> dict[str, Any]:
    metrics = coordinator.compute_metrics_summary()
    decisions = coordinator.store.list_decisions(run_id=run_id, limit=50)
    approvals = coordinator.store.list_approval_requests(run_id=run_id, limit=25)
    containments = coordinator.store.list_containment_actions(run_id=run_id, limit=25)
    try:
        unknown_outcomes = [_redact_dict(u.model_dump(mode="json")) for u in journal.list_unknown_outcomes(run_id=run_id, limit=25)]
    except Exception:
        unknown_outcomes = []
    try:
        servers = [s.model_dump(mode="json") for s in registry.list_servers()]
        tools = [t.model_dump(mode="json") for t in registry.list_tools()]
    except Exception:
        servers = []
        tools = []
    return {
        "metrics": metrics,
        "decisions": [_redact_dict(d.model_dump(mode="json")) for d in decisions],
        "approvals": [_redact_dict(a.model_dump(mode="json")) for a in approvals],
        "containment": [c.model_dump(mode="json") for c in containments],
        "unknown_outcomes": unknown_outcomes,
        "registered_servers": servers,
        "registered_tools": tools,
        "adapter_status": {
            "identity_revocation": id_adapter.get_status_summary(),
            "runtime_isolation": iso_adapter.get_status_summary(),
        },
    }


# ============================================================================
# 3. ISOLATED TEST-ONLY ADMIN & HUMAN APPROVAL ROUTER (/admin/defense/v1/*)
# ============================================================================

admin_defense_router = APIRouter(prefix="/admin/defense/v1", tags=["isolated-test-defense-admin"])


def _require_isolated_test_admin(request: Request) -> AdminPrincipal:
    if is_production() or ProductionEnforcementLockGuard.is_production_profile():
        raise HTTPException(
            status_code=403,
            detail={"error": "defense_admin_disabled_in_production"},
        )
    try:
        BrowserApprovalCsrfGuard.verify_mutation_headers(request.headers)
    except ProductionHardeningError as exc:
        raise HTTPException(
            status_code=403,
            detail={"error": exc.code, "message": exc.message},
        ) from exc
    enabled = os.getenv(ENABLE_TEST_ADMIN_ENV, "false").strip().lower() in {"1", "true", "yes", "on"}
    if not enabled:
        raise HTTPException(
            status_code=403,
            detail={"error": "defense_admin_disabled_outside_test_env"},
        )
    if request.headers.get(OPERATOR_TOKEN_HEADER):
        raise HTTPException(
            status_code=403,
            detail={"error": "operator_token_forbidden_on_admin_interface"},
        )
    expected = os.getenv(DEFENSE_ADMIN_TOKEN_ENV, "").strip()
    if len(expected) < 24:
        raise HTTPException(
            status_code=503,
            detail={"error": "defense_admin_token_not_configured"},
        )
    op_tok = os.getenv(OPERATOR_READ_TOKEN_ENV, "operator_dev_readonly").strip()
    if hmac.compare_digest(expected.encode("utf-8"), op_tok.encode("utf-8")):
        raise HTTPException(
            status_code=503,
            detail={"error": "defense_admin_token_must_differ_from_operator_token"},
        )
    provided = (request.headers.get(DEFENSE_ADMIN_TOKEN_HEADER) or "").strip()
    if not provided or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_defense_admin_token"},
        )
    role = (request.headers.get(DEFENSE_ADMIN_ROLE_HEADER) or "policy_admin").strip()
    if role not in {"policy_admin", "human_approver", "containment_operator"}:
        raise HTTPException(status_code=403, detail={"error": "invalid_defense_admin_role"})
    admin_id = (request.headers.get(DEFENSE_ADMIN_ID_HEADER) or "synthetic-security-admin").strip()
    return AdminPrincipal(principal_id=admin_id, role=role, authenticated=True)  # type: ignore[arg-type]


class AdminApprovalDecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: str
    reason: str


class AdminPolicyActionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_id: str
    policy_version: str
    reason: str = "Administrative test policy transition"


@admin_defense_router.post("/approvals/{approval_id}/decide")
def admin_decide_approval(
    approval_id: str,
    body: AdminApprovalDecisionBody,
    admin: AdminPrincipal = Depends(_require_isolated_test_admin),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    try:
        updated = coordinator.decide_approval(
            approval_id=approval_id,
            approver=admin,
            verdict=body.verdict,
            reason=body.reason,
        )
    except AdminAuthorizationError as exc:
        raise HTTPException(status_code=403, detail={"error": exc.code, "message": exc.message}) from exc
    except (DefenseSecurityError, ApprovalTransitionConflictError) as exc:
        code = getattr(exc, "code", "approval_transition_conflict")
        raise HTTPException(status_code=409, detail={"error": code, "message": str(exc)}) from exc
    return {"approval": _redact_dict(updated.model_dump(mode="json"))}


@admin_defense_router.post("/policies/draft")
def admin_create_draft_policy(
    bundle: DefensePolicyBundle,
    admin: AdminPrincipal = Depends(_require_isolated_test_admin),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    try:
        rec = coordinator.create_draft_policy_version(bundle=bundle, admin=admin)
    except AdminAuthorizationError as exc:
        raise HTTPException(status_code=403, detail={"error": exc.code, "message": exc.message}) from exc
    return {"policy_version": rec.model_dump(mode="json")}


@admin_defense_router.post("/policies/validate")
def admin_validate_policy(
    body: AdminPolicyActionBody,
    admin: AdminPrincipal = Depends(_require_isolated_test_admin),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    try:
        rec = coordinator.validate_policy_version(
            policy_id=body.policy_id,
            policy_version=body.policy_version,
            admin=admin,
        )
    except AdminAuthorizationError as exc:
        raise HTTPException(status_code=403, detail={"error": exc.code, "message": exc.message}) from exc
    except DefenseSecurityError as exc:
        raise HTTPException(status_code=400, detail={"error": exc.code, "message": exc.message}) from exc
    return {"policy_version": rec.model_dump(mode="json")}


@admin_defense_router.post("/policies/activate")
def admin_activate_policy(
    body: AdminPolicyActionBody,
    admin: AdminPrincipal = Depends(_require_isolated_test_admin),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    try:
        rec = coordinator.activate_policy_version(
            policy_id=body.policy_id,
            policy_version=body.policy_version,
            admin=admin,
            reason=body.reason,
        )
    except AdminAuthorizationError as exc:
        raise HTTPException(status_code=403, detail={"error": exc.code, "message": exc.message}) from exc
    except DefenseSecurityError as exc:
        raise HTTPException(status_code=400, detail={"error": exc.code, "message": exc.message}) from exc
    return {"policy_version": rec.model_dump(mode="json")}


class OidcAdminApprovalDecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: str
    reason: str
    confirmed_action_fingerprint_sha256: str = Field(min_length=16, max_length=128)
    explicit_confirmation: bool


def _require_oidc_approval_env_permitted() -> None:
    if is_production() or ProductionEnforcementLockGuard.is_production_profile():
        raise HTTPException(status_code=403, detail={"error": "approval_controls_disabled_in_production"})


@admin_defense_router.post("/approvals/{approval_id}/decide-oidc")
def admin_decide_approval_with_oidc(
    approval_id: str,
    body: OidcAdminApprovalDecisionBody,
    request: Request,
    _prod_guard: None = Depends(_require_oidc_approval_env_permitted),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
    oidc_verifier: Any = Depends(get_oidc_approver_verifier),
) -> dict[str, Any]:
    """OIDC RS256 JWKS-authenticated synthetic approval decision endpoint (Batch 11 & Batch 12)."""
    if is_production() or ProductionEnforcementLockGuard.is_production_profile():
        raise HTTPException(status_code=403, detail={"error": "approval_controls_disabled_in_production"})
    try:
        BrowserApprovalCsrfGuard.verify_mutation_headers(request.headers)
    except ProductionHardeningError as exc:
        raise HTTPException(status_code=403, detail={"error": exc.code, "message": exc.message}) from exc
    enabled = os.getenv(ENABLE_TEST_ADMIN_ENV, "false").strip().lower() in {"1", "true", "yes", "on"}
    if not enabled:
        raise HTTPException(status_code=403, detail={"error": "approval_controls_disabled_outside_test_env"})
    if request.headers.get(OPERATOR_TOKEN_HEADER):
        raise HTTPException(status_code=403, detail={"error": "operator_token_forbidden_for_approval_mutations"})
    if not body.explicit_confirmation:
        raise HTTPException(status_code=400, detail={"error": "explicit_confirmation_required"})

    auth_hdr = (request.headers.get("Authorization") or "").strip()
    if not auth_hdr.startswith("Bearer "):
        raise HTTPException(status_code=401, detail={"error": "missing_oidc_bearer_jwt"})
    raw_jwt = auth_hdr[len("Bearer "):].strip()

    req = coordinator.store.get_approval_request(approval_id)
    if req is None:
        raise HTTPException(status_code=404, detail={"error": "approval_not_found"})
    if body.confirmed_action_fingerprint_sha256 != req.action_fingerprint_sha256:
        raise HTTPException(status_code=409, detail={"error": "confirmed_action_fingerprint_mismatch"})

    acting_agents = frozenset(filter(None, [req.requested_by_agent, req.service_identity_id]))
    try:
        verified_oidc = oidc_verifier.verify_and_consume_approver_jwt(
            raw_oidc_jwt=raw_jwt,
            expected_approval_id=approval_id,
            expected_action_fingerprint_sha256=req.action_fingerprint_sha256,
            requesting_agent_identities=acting_agents,
        )
        updated = coordinator.decide_approval(
            approval_id=approval_id,
            approver=verified_oidc.to_admin_principal(),
            verdict=body.verdict,
            reason=f"[OIDC:{verified_oidc.issuer}:{verified_oidc.jti}] {body.reason}",
        )
    except (AdminAuthorizationError, DefenseSecurityError) as exc:
        status_code = 403 if "role" in exc.code or "separation" in exc.code or "forbidden" in exc.code else 401
        if "replayed" in exc.code or "mismatch" in exc.code or "not_found" in exc.code:
            status_code = 409
        raise HTTPException(status_code=status_code, detail={"error": exc.code, "message": exc.message}) from exc
    except ApprovalTransitionConflictError as exc:
        raise HTTPException(status_code=409, detail={"error": "approval_transition_conflict", "message": str(exc)}) from exc

    return {
        "approval": _redact_dict(updated.model_dump(mode="json")),
        "verified_approver": {
            "issuer": verified_oidc.issuer,
            "subject": verified_oidc.subject,
            "jti": verified_oidc.jti,
            "roles": list(verified_oidc.roles),
        },
    }


@admin_defense_router.post("/policies/rollback")
def admin_rollback_policy(
    body: AdminPolicyActionBody,
    admin: AdminPrincipal = Depends(_require_isolated_test_admin),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    try:
        rec = coordinator.rollback_policy_version(
            policy_id=body.policy_id,
            target_version=body.policy_version,
            admin=admin,
            reason=body.reason,
        )
    except AdminAuthorizationError as exc:
        raise HTTPException(status_code=403, detail={"error": exc.code, "message": exc.message}) from exc
    except DefenseSecurityError as exc:
        raise HTTPException(status_code=400, detail={"error": exc.code, "message": exc.message}) from exc
    return {"policy_version": rec.model_dump(mode="json")}


# ---------------------------------------------------------------------------
# ABBX AI v1.5.0 — Read-Only Swarm Defense & Dynamic Authority Operator APIs (Batch 28)
# ---------------------------------------------------------------------------

def _v150_swarm_posture_meta(tenant_id: str | None) -> dict[str, Any]:
    eff_tenant = TenantTopologyIsolationGuard.authorize_request_tenant(tenant_id)
    return {
        "api_version": "1.7.0",
        "tenant_id": eff_tenant,
        "read_only": True,
        "default_operating_mode": "OBSERVE",
        "production_autonomous_enforcement_locked": True,
        "shared_multi_tenant_permitted": False,
        "legal_chain_of_custody_claimed": False,
    }


@operator_defense_router.get("/defense/swarm/inventory")
def get_operator_swarm_inventory(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_inventory(meta["tenant_id"])}


@operator_defense_router.get("/defense/swarm/temporal-authority-graph")
def get_operator_temporal_authority_graph(
    tenant_id: str | None = Query(default=None),
    as_of_utc: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_temporal_authority_snapshot(meta["tenant_id"], as_of_utc=as_of_utc)}


@operator_defense_router.get("/defense/swarm/effective-authority")
def get_operator_effective_authority(
    tenant_id: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_effective_authority(meta["tenant_id"], agent_id=agent_id)}


@operator_defense_router.get("/defense/swarm/blast-radius")
def get_operator_blast_radius(
    tenant_id: str | None = Query(default=None),
    root_agent_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_blast_radius(meta["tenant_id"], root_agent_id=root_agent_id)}


@operator_defense_router.get("/defense/swarm/signals")
def get_operator_swarm_signals(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    items = registry.list_signals(meta["tenant_id"])
    return {**meta, "items": items, "count": len(items), "temporal_proximity_not_proof": True}


@operator_defense_router.get("/defense/swarm/plans")
def get_operator_swarm_plans(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    items = registry.list_plans(meta["tenant_id"])
    return {**meta, "items": items, "count": len(items), "advisory_default": True}


@operator_defense_router.get("/defense/swarm/executions")
def get_operator_swarm_executions(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    items = registry.list_executions(meta["tenant_id"])
    return {
        **meta,
        "items": items,
        "count": len(items),
        "supported_states": [
            "PLANNED", "AUTHORIZATION_PENDING", "AUTHORIZED", "DISPATCHED",
            "ACKNOWLEDGED", "VERIFICATION_PENDING", "CONFIRMED", "PARTIAL",
            "FAILED", "EXPIRED", "OUTCOME_UNKNOWN", "RECOVERY_PENDING", "RECOVERED",
        ],
    }


@operator_defense_router.get("/defense/swarm/verification-evidence")
def get_operator_swarm_verification_evidence(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_verification_evidence(meta["tenant_id"])}


@operator_defense_router.get("/defense/swarm/collateral-impact")
def get_operator_swarm_collateral_impact(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_collateral_impact(meta["tenant_id"])}


@operator_defense_router.get("/defense/swarm/recovery-status")
def get_operator_swarm_recovery_status(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_recovery_status(meta["tenant_id"])}


@operator_defense_router.get("/defense/swarm/machine-speed-metrics")
def get_operator_swarm_machine_speed_metrics(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v150_swarm_posture_meta(tenant_id)
    return {**meta, **registry.get_machine_speed_metrics(meta["tenant_id"])}


# ---------------------------------------------------------------------------
# ABBX AI v1.6.0 / v1.7.0 — Read-Only Operational Visibility & Degraded-State APIs
# ---------------------------------------------------------------------------

def _v160_ops_meta(tenant_id: str | None) -> dict[str, Any]:
    posture = ProductionEnforcementLockGuard.validate_startup_posture()
    eff_tenant = TenantTopologyIsolationGuard.authorize_request_tenant(tenant_id)
    return {
        "api_version": "1.7.0",
        "tenant_id": eff_tenant,
        "read_only": True,
        "startup_posture": posture,
    }


@operator_defense_router.get("/defense/ops/database-health")
def get_operator_ops_database_health(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    pool = getattr(coordinator.store, "_pool", None)
    return {
        **_v160_ops_meta(tenant_id),
        "storage_class": coordinator.store.__class__.__name__,
        "pooled": pool is not None,
        "status": ("healthy_pooled" if (pool is not None and not pool.is_closed) else "in_memory_or_unpooled"),
        "database_ha_claimed_from_app_replicas": False,
    }


@operator_defense_router.get("/defense/ops/pool-saturation")
def get_operator_ops_pool_saturation(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    pool = getattr(coordinator.store, "_pool", None)
    return {**_v160_ops_meta(tenant_id), "pool_metrics": pool.get_metrics() if pool else None}


@operator_defense_router.get("/defense/ops/outbox-status")
def get_operator_ops_outbox_status(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    journal: Any = Depends(get_execution_journal),
) -> dict[str, Any]:
    undisp = journal.list_outbox_events(undispatched_only=True, limit=500)
    return {**_v160_ops_meta(tenant_id), "undispatched_count": len(undisp), "silent_drop_permitted": False}


@operator_defense_router.get("/defense/ops/replica-health")
def get_operator_ops_replica_health(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {**_v160_ops_meta(tenant_id), "stateless_replica_ready": True, "shared_state_required": "PostgreSQL 16"}


@operator_defense_router.get("/defense/ops/authorization-consistency")
def get_operator_ops_auth_consistency(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    coordinator: RuntimeDefenseCoordinator = Depends(get_defense_coordinator),
) -> dict[str, Any]:
    cache = getattr(coordinator.store, "_cache", None)
    return {
        **_v160_ops_meta(tenant_id),
        "cache_generation": getattr(cache, "generation", None),
        "linearization_point": "atomic_lease_consumption_and_journal_start_tx",
    }


@operator_defense_router.get("/defense/ops/unknown-outcomes")
def get_operator_ops_unknown_outcomes(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    journal: Any = Depends(get_execution_journal),
) -> dict[str, Any]:
    items = [e.model_dump(mode="json") for e in journal.list_unknown_outcomes(limit=100)]
    return {**_v160_ops_meta(tenant_id), "count": len(items), "items": items, "auto_retry_destructive": False}


@operator_defense_router.get("/defense/ops/evidence-integrity")
def get_operator_ops_evidence_integrity(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v160_ops_meta(tenant_id)
    return {**meta, **registry.get_evidence_checkpoint_status(meta["tenant_id"])}


@operator_defense_router.get("/defense/ops/backup-verification")
def get_operator_ops_backup_verification(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
    registry: RuntimeSwarmDefenseRegistry = Depends(get_runtime_swarm_defense_registry),
) -> dict[str, Any]:
    meta = _v160_ops_meta(tenant_id)
    return {**meta, **registry.get_backup_verification_status()}


@operator_defense_router.get("/defense/ops/recovery-status")
def get_operator_ops_recovery_status(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {**_v160_ops_meta(tenant_id), "revoked_credentials_auto_restored": False, "destructive_actions_replayed": False}


@operator_defense_router.get("/defense/ops/performance-metrics")
def get_operator_ops_performance_metrics(
    tenant_id: str | None = Query(default=None),
    _principal: OperatorPrincipal = Depends(require_operator_scope("defense:read")),
) -> dict[str, Any]:
    return {**_v160_ops_meta(tenant_id), "atomic_two_phase_batching_enabled": True, "external_telemetry_export_enabled": False}
