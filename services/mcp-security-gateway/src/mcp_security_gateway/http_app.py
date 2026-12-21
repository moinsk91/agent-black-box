# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Streamable HTTP & SDK Policy Control Plane Transport for Generic MCP Security Gateway (Batch 5, 7, 8).

Exposes:
- `POST /mcp` — Standard MCP Streamable HTTP JSON-RPC 2.0 endpoint supporting both
  `application/json` and `text/event-stream` (SSE) responses plus `Mcp-Session-Id` correlation.
- `POST /v1/sdk/evaluate` — Authenticated SDK pre-execution policy evaluation & execution reservation
  endpoint used by both the Python (`abbx-runtime-defense`) and TypeScript (`@abbxai/runtime-defense`) SDKs.
- `POST /v1/sdk/lease/consume` — Atomic single-use execution lease + journal `EXECUTION_STARTED` claim.
- `POST /v1/sdk/journal/{journal_id}/outcome` — SDK post-execution confirmation/failure/unknown recording.
- `GET /health/live` & `GET /health` — Gateway health endpoints.
"""

from __future__ import annotations

import hmac
import json
import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse

from packages.runtime_defense import (
    DefenseSecurityError,
    LeaseConsumptionConflictError,
    OperatingMode,
    PreExecutionActionEnvelope,
    TrustedTransportCaller,
)

from .gateway import GenericMcpSecurityGateway, McpCallerSecurityContext


def _verify_service_token(request: Request, expected_token: str | None) -> str:
    if not expected_token:
        raise HTTPException(status_code=503, detail="Gateway transport service token is not configured.")
    supplied = request.headers.get("X-AgentBB-Service-Token", "")
    if not supplied or not hmac.compare_digest(supplied, expected_token):
        raise HTTPException(status_code=401, detail="Missing or invalid X-AgentBB-Service-Token.")
    return request.headers.get("X-AgentBB-Transport-Caller", "mcp-sdk-gateway-client")


def create_mcp_gateway_http_app(
    gateway: GenericMcpSecurityGateway,
    *,
    expected_service_token: str | None = None,
) -> FastAPI:
    svc_tok = expected_service_token or os.getenv("ABB_MCP_GATEWAY_SERVICE_TOKEN", "")
    app = FastAPI(title="ABBX Generic MCP Security Gateway", version="1.3.0")

    @app.get("/health/live")
    def health_live() -> dict[str, str]:
        return {"status": "live"}

    @app.get("/health")
    def health() -> dict[str, Any]:
        return gateway.get_health_summary()

    @app.post("/mcp")
    async def mcp_streamable_http(request: Request) -> Response:
        transport_caller = _verify_service_token(request, svc_tok)
        raw_bytes = await request.body()
        if len(raw_bytes) > 131072:
            raise HTTPException(status_code=413, detail="JSON-RPC payload exceeds 128 KiB limit.")

        mcp_sess = request.headers.get("Mcp-Session-Id")
        caller_ctx = McpCallerSecurityContext(
            authenticated_transport_identity=transport_caller,
            service_identity_id=request.headers.get("X-ABBX-Service-Identity") or None,
            runtime_credential_jwt=request.headers.get("X-ABBX-Agent-Credential") or None,
            agent_instance_id=request.headers.get("X-ABBX-Context-Agent", "agent_unverified"),
            agent_definition_id=request.headers.get("X-ABBX-Context-Agent-Def", "generic_mcp_agent"),
            grant_id=request.headers.get("X-ABBX-Grant-Id", "grant_unregistered"),
            run_id=request.headers.get("X-ABBX-Run-Id", "run_mcp_http"),
            session_id=request.headers.get("X-ABBX-Session-Id", mcp_sess or "sess_mcp_http"),
            runtime_id=request.headers.get("X-ABBX-Runtime-Id") or None,
            approval_id=request.headers.get("X-ABBX-Approval-Id") or None,
            action_id=request.headers.get("X-ABBX-Action-Id") or None,
            idempotency_key=request.headers.get("X-ABBX-Idempotency-Key") or None,
            untrusted_headers={
                k: v for k, v in request.headers.items() if k.lower() in {"x-agent-id", "x-user-email"}
            },
        )

        resp_obj, out_sess = gateway.handle_raw_jsonrpc_payload(
            raw_bytes.decode("utf-8", errors="replace"),
            caller_context=caller_ctx,
            mcp_session_id=mcp_sess,
        )
        headers: dict[str, str] = {}
        if out_sess:
            headers["Mcp-Session-Id"] = out_sess

        if resp_obj is None:
            return Response(status_code=202, headers=headers)

        accept = request.headers.get("Accept", "application/json")
        if "text/event-stream" in accept and "application/json" not in accept.split(",")[0]:
            sse_data = f"event: message\ndata: {json.dumps(resp_obj, separators=(',', ':'))}\n\n"
            return PlainTextResponse(
                content=sse_data,
                media_type="text/event-stream",
                headers=headers,
            )

        return Response(
            content=json.dumps(resp_obj, separators=(",", ":")),
            media_type="application/json",
            headers=headers,
        )

    @app.post("/v1/sdk/evaluate")
    async def sdk_evaluate(request: Request) -> dict[str, Any]:
        transport_caller = _verify_service_token(request, svc_tok)
        body = await request.json()
        if not isinstance(body, dict) or body.get("contract_version", "1.3") != "1.3":
            raise HTTPException(status_code=400, detail="UNSUPPORTED_CONTRACT_VERSION")

        env_raw = dict(body.get("envelope") or {})
        env_raw.pop("contract_version", None)
        try:
            envelope = PreExecutionActionEnvelope.model_validate(env_raw)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"INVALID_ACTION_ENVELOPE:{exc}") from exc

        svc_id = str(body.get("service_identity_id") or envelope.agent_identity.service_identity_id or "")
        trusted_caller = TrustedTransportCaller(
            transport_identity=transport_caller,
            service_identity_id=svc_id or "sdk-service",
            mcp_server_id=str(body.get("server_id") or gateway.server_id),
            authenticated_via="internal_service_token",
        )
        mode_raw = body.get("mode_override")
        mode_ov = OperatingMode(str(mode_raw).upper()) if mode_raw else None
        is_destructive = bool(body.get("is_destructive", envelope.requested_operation != "read"))

        try:
            jrn = gateway.journal.create_received_entry(
                action_id=envelope.action_id,
                action_fingerprint_sha256=envelope.canonical_payload_fingerprint(),
                run_id=envelope.run_id,
                session_id=envelope.session_id,
                agent_instance_id=envelope.agent_identity.agent_instance_id,
                server_id=trusted_caller.mcp_server_id,
                tool_id=envelope.requested_tool,
                operation=envelope.requested_operation,
                resource_id=envelope.resource_id,
                is_destructive=is_destructive,
            )
            res = gateway.coordinator.evaluate_pre_execution(
                envelope=envelope,
                trusted_caller=trusted_caller,
                mode_override=mode_ov,
                approval_id=body.get("approval_id"),
            )
        except DefenseSecurityError as exc:
            raise HTTPException(status_code=403, detail=f"{exc.code}:{exc.message}") from exc

        dec = res.decision_record
        if dec.operating_mode in {OperatingMode.OBSERVE, OperatingMode.SHADOW} or res.execution_permitted:
            jrn = gateway.journal.reserve_execution(
                journal_id=jrn.journal_id,
                decision_id=dec.decision_id,
                lease_id=res.lease_record.lease_id if res.lease_record else None,
                approval_id=dec.approval_id,
            )
        elif dec.decision == "REQUIRE_APPROVAL" and res.approval_request is not None:
            jrn = gateway.journal.mark_awaiting_approval(
                journal_id=jrn.journal_id,
                decision_id=dec.decision_id,
                approval_id=res.approval_request.approval_id,
            )
        else:
            jrn = gateway.journal.mark_denied(
                journal_id=jrn.journal_id,
                decision_id=dec.decision_id,
                reason_summary=",".join(dec.reason_codes),
            )

        return {
            "contract_version": "1.3",
            "execution_permitted": res.execution_permitted,
            "decision": dec.model_dump(mode="json"),
            "journal": jrn.model_dump(mode="json"),
            "lease_id": res.lease_record.lease_id if res.lease_record else None,
            "lease_raw_token": res.lease_raw_token,
            "approval_id": res.approval_request.approval_id if res.approval_request else dec.approval_id,
        }

    @app.post("/v1/sdk/lease/consume")
    async def sdk_consume_lease(request: Request) -> dict[str, Any]:
        transport_caller = _verify_service_token(request, svc_tok)
        body = await request.json()
        env_raw = dict(body.get("envelope") or {})
        env_raw.pop("contract_version", None)
        envelope = PreExecutionActionEnvelope.model_validate(env_raw)
        trusted_caller = TrustedTransportCaller(
            transport_identity=transport_caller,
            service_identity_id=str(body.get("service_identity_id") or envelope.agent_identity.service_identity_id or "sdk-service"),
            mcp_server_id=str(body.get("server_id") or gateway.server_id),
            authenticated_via="internal_service_token",
        )
        lease_id = body.get("lease_id")
        lease_tok = body.get("lease_raw_token")
        journal_id = str(body.get("journal_id") or "")
        try:
            if lease_id and lease_tok:
                gateway.coordinator.verify_and_consume_execution_lease(
                    lease_id=str(lease_id),
                    lease_raw_token=str(lease_tok),
                    envelope=envelope,
                    trusted_caller=trusted_caller,
                )
            started = gateway.journal.begin_downstream_execution(journal_id=journal_id)
        except (LeaseConsumptionConflictError, Exception) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "contract_version": "1.3",
            "journal": started.model_dump(mode="json"),
            "downstream_idempotency_key": started.downstream_idempotency_key,
        }

    @app.post("/v1/sdk/journal/{journal_id}/outcome")
    async def sdk_record_outcome(journal_id: str, request: Request) -> dict[str, Any]:
        _verify_service_token(request, svc_tok)
        body = await request.json()
        status = str(body.get("status") or "CONFIRMED").upper()
        decision_id = str(body.get("decision_id") or "")
        summary = str(body.get("summary") or status)
        backend_mutated = bool(body.get("backend_mutated", False))

        if status == "CONFIRMED":
            jrn = gateway.journal.confirm_execution(journal_id=journal_id, outcome_summary=summary)
        elif status == "OUTCOME_UNKNOWN":
            jrn = gateway.journal.mark_outcome_unknown(journal_id=journal_id, reason_summary=summary)
        else:
            jrn = gateway.journal.fail_execution(journal_id=journal_id, failure_summary=summary)

        if decision_id:
            gateway.coordinator.record_execution_outcome(
                decision_id=decision_id,
                actual_execution_outcome=summary,
                backend_mutated=backend_mutated,
            )
        return {"contract_version": "1.3", "journal": jrn.model_dump(mode="json")}

    return app
