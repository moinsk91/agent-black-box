# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Sync & Async Runtime Defense Clients & MCP Server Tool Guard for ABBX Python SDK (Batch 7)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import time
from typing import Any, Awaitable, Callable

import httpx

from .contracts import CONTRACT_VERSION, SdkDefenseConfig, build_action_envelope, compute_schema_sha256, validate_contract_payload
from .exceptions import (
    ApprovalRequiredError,
    GatewayTransportError,
    LeaseValidationError,
    PolicyBlockedError,
)


@dataclass(frozen=True)
class EvaluationOutcome:
    execution_permitted: bool
    decision: dict[str, Any]
    journal: dict[str, Any]
    lease_id: str | None
    lease_raw_token: str | None
    approval_id: str | None


class RuntimeDefenseClient:
    """Synchronous ABBX Runtime Defense SDK client with bounded retries, timeouts, and crash-safe outcome tracking."""

    def __init__(
        self,
        config: SdkDefenseConfig,
        *,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        config.validate_transport_security()
        self._config = config
        self._client = httpx.Client(
            base_url=config.gateway_url.rstrip("/"),
            timeout=config.timeout_seconds,
            transport=http_transport,
            headers={
                "X-AgentBB-Service-Token": config.service_token,
                "X-AgentBB-Transport-Caller": config.transport_caller_id,
            },
        )

    @property
    def config(self) -> SdkDefenseConfig:
        return self._config

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> RuntimeDefenseClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def evaluate_action(
        self,
        envelope: dict[str, Any],
        *,
        mode_override: str | None = None,
        approval_id: str | None = None,
        is_destructive: bool = False,
    ) -> EvaluationOutcome:
        validate_contract_payload("action_envelope", envelope)
        req_body = {
            "contract_version": CONTRACT_VERSION,
            "server_id": self._config.server_id,
            "service_identity_id": self._config.service_identity_id,
            "mode_override": mode_override or self._config.default_mode,
            "approval_id": approval_id,
            "is_destructive": is_destructive,
            "envelope": envelope,
        }
        last_exc: Exception | None = None
        for attempt in range(self._config.max_eval_retries + 1):
            try:
                resp = self._client.post("/v1/sdk/evaluate", json=req_body)
                if resp.status_code in {502, 503, 504} and attempt < self._config.max_eval_retries:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                if resp.status_code >= 400:
                    raise GatewayTransportError(
                        f"GATEWAY_HTTP_{resp.status_code}",
                        f"Gateway evaluate failed ({resp.status_code}): {resp.text[:256]}",
                    )
                data = resp.json()
                return EvaluationOutcome(
                    execution_permitted=bool(data["execution_permitted"]),
                    decision=dict(data["decision"]),
                    journal=dict(data["journal"]),
                    lease_id=data.get("lease_id"),
                    lease_raw_token=data.get("lease_raw_token"),
                    approval_id=data.get("approval_id"),
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < self._config.max_eval_retries:
                    time.sleep(0.05 * (attempt + 1))
                    continue
        raise GatewayTransportError("GATEWAY_UNREACHABLE", f"Defense gateway unreachable: {last_exc}")

    def consume_execution_lease(
        self,
        *,
        envelope: dict[str, Any],
        journal_id: str,
        lease_id: str | None,
        lease_raw_token: str | None,
    ) -> str:
        resp = self._client.post(
            "/v1/sdk/lease/consume",
            json={
                "contract_version": CONTRACT_VERSION,
                "server_id": self._config.server_id,
                "service_identity_id": self._config.service_identity_id,
                "envelope": envelope,
                "journal_id": journal_id,
                "lease_id": lease_id,
                "lease_raw_token": lease_raw_token,
            },
        )
        if resp.status_code >= 400:
            raise LeaseValidationError("LEASE_CONSUME_REJECTED", resp.text[:256])
        return str(resp.json()["downstream_idempotency_key"])

    def record_execution_outcome(
        self,
        *,
        journal_id: str,
        decision_id: str,
        status: str,
        summary: str,
        backend_mutated: bool,
    ) -> dict[str, Any]:
        resp = self._client.post(
            f"/v1/sdk/journal/{journal_id}/outcome",
            json={
                "contract_version": CONTRACT_VERSION,
                "decision_id": decision_id,
                "status": status,
                "summary": summary,
                "backend_mutated": backend_mutated,
            },
        )
        if resp.status_code >= 400:
            raise GatewayTransportError("JOURNAL_OUTCOME_UPDATE_FAILED", resp.text[:256])
        return dict(resp.json()["journal"])

    def execute_protected(
        self,
        *,
        envelope: dict[str, Any],
        fn: Callable[[str], Any],
        is_destructive: bool = False,
        mode_override: str | None = None,
        approval_id: str | None = None,
    ) -> Any:
        eval_out = self.evaluate_action(
            envelope,
            mode_override=mode_override,
            approval_id=approval_id,
            is_destructive=is_destructive,
        )
        dec = eval_out.decision
        jrn_id = str(eval_out.journal["journal_id"])
        dec_id = str(dec["decision_id"])

        if not eval_out.execution_permitted:
            if dec.get("decision") == "REQUIRE_APPROVAL" and eval_out.approval_id:
                raise ApprovalRequiredError(
                    f"Action held for human approval ({eval_out.approval_id})",
                    approval_id=eval_out.approval_id,
                    decision_id=dec_id,
                    action_fingerprint_sha256=str(dec.get("action_fingerprint_sha256", "")),
                    reason_codes=tuple(dec.get("reason_codes") or ()),
                )
            raise PolicyBlockedError(
                f"Action blocked by runtime defense policy: {dec.get('reason_codes')}",
                decision_id=dec_id,
                reason_codes=tuple(dec.get("reason_codes") or ()),
                journal_id=jrn_id,
            )

        ds_key = self.consume_execution_lease(
            envelope=envelope,
            journal_id=jrn_id,
            lease_id=eval_out.lease_id,
            lease_raw_token=eval_out.lease_raw_token,
        )
        try:
            result = fn(ds_key)
        except TimeoutError as exc:
            # Ambiguous timeout after start -> OUTCOME_UNKNOWN, never auto-retry!
            self.record_execution_outcome(
                journal_id=jrn_id,
                decision_id=dec_id,
                status="OUTCOME_UNKNOWN",
                summary=f"DOWNSTREAM_TIMEOUT:{exc}",
                backend_mutated=False,
            )
            raise
        except Exception as exc:
            self.record_execution_outcome(
                journal_id=jrn_id,
                decision_id=dec_id,
                status="FAILED",
                summary=f"DOWNSTREAM_ERROR:{exc.__class__.__name__}",
                backend_mutated=False,
            )
            raise

        self.record_execution_outcome(
            journal_id=jrn_id,
            decision_id=dec_id,
            status="CONFIRMED",
            summary="SDK_PROTECTED_CALL_CONFIRMED",
            backend_mutated=is_destructive,
        )
        return result


class AsyncRuntimeDefenseClient:
    """Asynchronous ABBX Runtime Defense SDK client."""

    def __init__(
        self,
        config: SdkDefenseConfig,
        *,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        config.validate_transport_security()
        self._config = config
        self._client = httpx.AsyncClient(
            base_url=config.gateway_url.rstrip("/"),
            timeout=config.timeout_seconds,
            transport=http_transport,
            headers={
                "X-AgentBB-Service-Token": config.service_token,
                "X-AgentBB-Transport-Caller": config.transport_caller_id,
            },
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> AsyncRuntimeDefenseClient:
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def evaluate_action(
        self,
        envelope: dict[str, Any],
        *,
        mode_override: str | None = None,
        approval_id: str | None = None,
        is_destructive: bool = False,
    ) -> EvaluationOutcome:
        validate_contract_payload("action_envelope", envelope)
        req_body = {
            "contract_version": CONTRACT_VERSION,
            "server_id": self._config.server_id,
            "service_identity_id": self._config.service_identity_id,
            "mode_override": mode_override or self._config.default_mode,
            "approval_id": approval_id,
            "is_destructive": is_destructive,
            "envelope": envelope,
        }
        last_exc: Exception | None = None
        for attempt in range(self._config.max_eval_retries + 1):
            try:
                resp = await self._client.post("/v1/sdk/evaluate", json=req_body)
                if resp.status_code in {502, 503, 504} and attempt < self._config.max_eval_retries:
                    await asyncio.sleep(0.05 * (attempt + 1))
                    continue
                if resp.status_code >= 400:
                    raise GatewayTransportError(f"GATEWAY_HTTP_{resp.status_code}", resp.text[:256])
                data = resp.json()
                return EvaluationOutcome(
                    execution_permitted=bool(data["execution_permitted"]),
                    decision=dict(data["decision"]),
                    journal=dict(data["journal"]),
                    lease_id=data.get("lease_id"),
                    lease_raw_token=data.get("lease_raw_token"),
                    approval_id=data.get("approval_id"),
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < self._config.max_eval_retries:
                    await asyncio.sleep(0.05 * (attempt + 1))
                    continue
        raise GatewayTransportError("GATEWAY_UNREACHABLE", f"Defense gateway unreachable: {last_exc}")

    async def execute_protected_async(
        self,
        *,
        envelope: dict[str, Any],
        fn: Callable[[str], Awaitable[Any]],
        is_destructive: bool = False,
        mode_override: str | None = None,
        approval_id: str | None = None,
    ) -> Any:
        eval_out = await self.evaluate_action(
            envelope,
            mode_override=mode_override,
            approval_id=approval_id,
            is_destructive=is_destructive,
        )
        dec = eval_out.decision
        jrn_id = str(eval_out.journal["journal_id"])
        dec_id = str(dec["decision_id"])

        if not eval_out.execution_permitted:
            if dec.get("decision") == "REQUIRE_APPROVAL" and eval_out.approval_id:
                raise ApprovalRequiredError(
                    f"Action held for human approval ({eval_out.approval_id})",
                    approval_id=eval_out.approval_id,
                    decision_id=dec_id,
                    action_fingerprint_sha256=str(dec.get("action_fingerprint_sha256", "")),
                    reason_codes=tuple(dec.get("reason_codes") or ()),
                )
            raise PolicyBlockedError(
                f"Action blocked by runtime defense policy: {dec.get('reason_codes')}",
                decision_id=dec_id,
                reason_codes=tuple(dec.get("reason_codes") or ()),
                journal_id=jrn_id,
            )

        consume_resp = await self._client.post(
            "/v1/sdk/lease/consume",
            json={
                "contract_version": CONTRACT_VERSION,
                "server_id": self._config.server_id,
                "service_identity_id": self._config.service_identity_id,
                "envelope": envelope,
                "journal_id": jrn_id,
                "lease_id": eval_out.lease_id,
                "lease_raw_token": eval_out.lease_raw_token,
            },
        )
        if consume_resp.status_code >= 400:
            raise LeaseValidationError("LEASE_CONSUME_REJECTED", consume_resp.text[:256])
        ds_key = str(consume_resp.json()["downstream_idempotency_key"])

        result = await fn(ds_key)
        await self._client.post(
            f"/v1/sdk/journal/{jrn_id}/outcome",
            json={
                "contract_version": CONTRACT_VERSION,
                "decision_id": dec_id,
                "status": "CONFIRMED",
                "summary": "SDK_ASYNC_PROTECTED_CALL_CONFIRMED",
                "backend_mutated": is_destructive,
            },
        )
        return result


class ProtectedMcpToolAdapter:
    """Decorator helper wrapping cooperative Python MCP server tools with ABBX Runtime Defense."""

    def __init__(self, client: RuntimeDefenseClient) -> None:
        self._client = client
        self._registrations: dict[str, dict[str, Any]] = {}

    @property
    def registrations(self) -> dict[str, dict[str, Any]]:
        return dict(self._registrations)

    def register_and_wrap(
        self,
        *,
        tool_id: str,
        operation: str,
        resource_scope: str,
        classification: str,
        required_capabilities: list[str],
        input_schema: dict[str, Any],
        policy_id: str = "abbx-default-shadow-policy",
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        reg = validate_contract_payload(
            "tool_registration",
            {
                "contract_version": CONTRACT_VERSION,
                "server_id": self._client.config.server_id,
                "tool_id": tool_id,
                "schema_sha256": compute_schema_sha256(input_schema),
                "input_schema": input_schema,
                "operation": operation,
                "resource_scope": resource_scope,
                "classification": classification,
                "required_capabilities": required_capabilities,
                "policy_id": policy_id,
                "registration_version": 1,
                "trust_provenance": "python_sdk_explicit_binding",
            },
        )
        self._registrations[tool_id] = reg

        def _decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            def _wrapped(
                arguments: dict[str, Any],
                *,
                agent_instance_id: str,
                agent_definition_id: str,
                grant_id: str,
                run_id: str,
                session_id: str,
                mode_override: str | None = None,
                approval_id: str | None = None,
            ) -> Any:
                res_id = str(
                    arguments.get("resource_id")
                    or arguments.get("record_id")
                    or arguments.get("doc_id")
                    or f"{resource_scope}_default"
                )
                flat_params = {
                    k: v for k, v in arguments.items() if isinstance(v, (str, int, float, bool))
                }
                env = build_action_envelope(
                    agent_instance_id=agent_instance_id,
                    agent_definition_id=agent_definition_id,
                    service_identity_id=self._client.config.service_identity_id,
                    run_id=run_id,
                    session_id=session_id,
                    requested_tool=tool_id,
                    requested_operation=operation,
                    resource_id=res_id,
                    grant_id=grant_id,
                    validated_parameters=flat_params,
                )
                return self._client.execute_protected(
                    envelope=env,
                    fn=lambda ds_key: func(arguments, downstream_idempotency_key=ds_key),
                    is_destructive=(classification != "READ_ONLY"),
                    mode_override=mode_override,
                    approval_id=approval_id,
                )

            return _wrapped

        return _decorator
