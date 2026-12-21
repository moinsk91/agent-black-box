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

from packages.runtime_defense import (
    AdminAuthorizationError,
    AdminPrincipal,
    ApprovalTransitionConflictError,
    DefensePolicyBundle,
    DefenseSecurityError,
    DefenseStorageError,
    LeaseConsumptionConflictError,
    OperatingMode,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    SwarmSignalInput,
    TrustedTransportCaller,
)
from packages.runtime_security import is_production

from .dependencies import get_defense_coordinator, get_event_store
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

operator_defense_router = APIRouter(prefix="/operator/v1", tags=["operator-v1-defense"])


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
        "version": "1.2.0",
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
    serialized = [_redact_dict(r.model_dump(mode="json")) for r in records]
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
    res = coordinator.evaluate_pre_execution(
        envelope=body.envelope,
        trusted_caller=body.trusted_caller,
        mode_override=body.mode,
        swarm_signal=body.swarm_signal,
        approval_id=body.approval_id,
    )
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
) -> dict[str, Any]:
    metrics = coordinator.compute_metrics_summary()
    decisions = coordinator.store.list_decisions(run_id=run_id, limit=50)
    approvals = coordinator.store.list_approval_requests(run_id=run_id, limit=25)
    containments = coordinator.store.list_containment_actions(run_id=run_id, limit=25)
    return {
        "metrics": metrics,
        "decisions": [_redact_dict(d.model_dump(mode="json")) for d in decisions],
        "approvals": [_redact_dict(a.model_dump(mode="json")) for a in approvals],
        "containment": [c.model_dump(mode="json") for c in containments],
    }


# ============================================================================
# 3. ISOLATED TEST-ONLY ADMIN & HUMAN APPROVAL ROUTER (/admin/defense/v1/*)
# ============================================================================

admin_defense_router = APIRouter(prefix="/admin/defense/v1", tags=["isolated-test-defense-admin"])


def _require_isolated_test_admin(request: Request) -> AdminPrincipal:
    if is_production():
        raise HTTPException(
            status_code=403,
            detail={"error": "defense_admin_disabled_in_production"},
        )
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
