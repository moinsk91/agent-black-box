# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Pre-execution Runtime Defense Gateway adapters for Accounting MCP (Batches 6 & 9).

Supports:
1. `LocalCoordinatorDefenseGateway` — Direct in-process gateway wrapping `RuntimeDefenseCoordinator`
   for deterministic unit, 20-scenario synthetic prevention acceptance, 1,200-case corpus, and latency tests.
2. `HttpApiDefenseGateway` — Internal service-authenticated HTTP gateway (`accounting-mcp` -> `api:8000/v1/defense/*`)
   persisting shadow and isolated test decisions into PostgreSQL (`004_runtime_defense.sql`).
"""

from __future__ import annotations

from typing import Any, Protocol

import httpx

from packages.internal_auth import internal_request_headers
from packages.runtime_defense import (
    CoordinatorEvaluationResult,
    ExecutionLeaseRecord,
    LeaseConsumptionConflictError,
    OperatingMode,
    PersistedDefenseDecision,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    SwarmSignalInput,
    TrustedTransportCaller,
    ensure_mode_permitted,
)
from packages.runtime_security import internal_httpx_verify


class DefenseExecutionGateway(Protocol):
    @property
    def mode(self) -> OperatingMode: ...

    @property
    def synthetic_active_enforcement_enabled(self) -> bool: ...

    async def evaluate_pre_execution(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
        approval_id: str | None = None,
        swarm_signal: SwarmSignalInput | None = None,
    ) -> CoordinatorEvaluationResult: ...

    async def verify_and_consume_lease(
        self,
        *,
        lease_id: str,
        lease_raw_token: str,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
    ) -> ExecutionLeaseRecord: ...

    async def record_execution_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        event_id: str | None = None,
        audit_id: str | None = None,
    ) -> None: ...


class LocalCoordinatorDefenseGateway:
    """In-process cooperative pre-execution adapter backed by `RuntimeDefenseCoordinator`."""

    def __init__(self, coordinator: RuntimeDefenseCoordinator) -> None:
        ensure_mode_permitted(
            coordinator.mode,
            enable_synthetic_active_enforcement=coordinator.synthetic_active_enforcement_enabled,
        )
        self._coordinator = coordinator

    @property
    def coordinator(self) -> RuntimeDefenseCoordinator:
        return self._coordinator

    @property
    def mode(self) -> OperatingMode:
        return self._coordinator.mode

    @property
    def synthetic_active_enforcement_enabled(self) -> bool:
        return self._coordinator.synthetic_active_enforcement_enabled

    async def evaluate_pre_execution(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
        approval_id: str | None = None,
        swarm_signal: SwarmSignalInput | None = None,
    ) -> CoordinatorEvaluationResult:
        return self._coordinator.evaluate_pre_execution(
            envelope=envelope,
            trusted_caller=trusted_caller,
            approval_id=approval_id,
            swarm_signal=swarm_signal,
        )

    async def verify_and_consume_lease(
        self,
        *,
        lease_id: str,
        lease_raw_token: str,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
    ) -> ExecutionLeaseRecord:
        return self._coordinator.verify_and_consume_execution_lease(
            lease_id=lease_id,
            lease_raw_token=lease_raw_token,
            envelope=envelope,
            trusted_caller=trusted_caller,
        )

    async def record_execution_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        event_id: str | None = None,
        audit_id: str | None = None,
    ) -> None:
        self._coordinator.record_execution_outcome(
            decision_id=decision_id,
            actual_execution_outcome=actual_execution_outcome,
            backend_mutated=backend_mutated,
            event_id=event_id,
            audit_id=audit_id,
        )


class HttpApiDefenseGateway:
    """HTTP PDP gateway sending pre-execution evaluations to `api:8000/v1/defense/*`."""

    def __init__(
        self,
        api_base_url: str,
        *,
        mode: OperatingMode = OperatingMode.OBSERVE,
        enable_synthetic_active_enforcement: bool = False,
        timeout_seconds: float = 3.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        ensure_mode_permitted(
            mode,
            enable_synthetic_active_enforcement=enable_synthetic_active_enforcement,
        )
        self._base_url = api_base_url.rstrip("/")
        self._mode = mode
        self._enable_synthetic = enable_synthetic_active_enforcement
        self._timeout = max(0.5, timeout_seconds)
        self._transport = transport

    @property
    def mode(self) -> OperatingMode:
        return self._mode

    @property
    def synthetic_active_enforcement_enabled(self) -> bool:
        return self._enable_synthetic

    def _client(self) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {"timeout": self._timeout}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        else:
            kwargs["verify"] = internal_httpx_verify()
        return httpx.AsyncClient(**kwargs)

    async def evaluate_pre_execution(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
        approval_id: str | None = None,
        swarm_signal: SwarmSignalInput | None = None,
    ) -> CoordinatorEvaluationResult:
        payload = {
            "mode": self._mode.value,
            "envelope": envelope.model_dump(mode="json"),
            "trusted_caller": trusted_caller.model_dump(mode="json") if trusted_caller else None,
            "approval_id": approval_id,
            "swarm_signal": swarm_signal.model_dump(mode="json") if swarm_signal else None,
        }
        async with self._client() as client:
            resp = await client.post(
                f"{self._base_url}/v1/defense/evaluate",
                json=payload,
                headers=internal_request_headers(identity="accounting-mcp"),
            )
            resp.raise_for_status()
            body = resp.json()
        dec = PersistedDefenseDecision.model_validate(body["decision_record"])
        lease = (
            ExecutionLeaseRecord.model_validate(body["lease_record"])
            if body.get("lease_record")
            else None
        )
        return CoordinatorEvaluationResult(
            decision_record=dec,
            execution_permitted=bool(body["execution_permitted"]),
            lease_record=lease,
            lease_raw_token=body.get("lease_raw_token"),
        )

    async def verify_and_consume_lease(
        self,
        *,
        lease_id: str,
        lease_raw_token: str,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
    ) -> ExecutionLeaseRecord:
        payload = {
            "lease_raw_token": lease_raw_token,
            "envelope": envelope.model_dump(mode="json"),
            "trusted_caller": trusted_caller.model_dump(mode="json") if trusted_caller else None,
        }
        async with self._client() as client:
            resp = await client.post(
                f"{self._base_url}/v1/defense/leases/{lease_id}/consume",
                json=payload,
                headers=internal_request_headers(identity="accounting-mcp"),
            )
            if resp.status_code >= 400:
                raise LeaseConsumptionConflictError(
                    f"Remote execution lease consumption rejected (HTTP {resp.status_code})."
                )
            return ExecutionLeaseRecord.model_validate(resp.json()["lease_record"])

    async def record_execution_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        event_id: str | None = None,
        audit_id: str | None = None,
    ) -> None:
        payload = {
            "actual_execution_outcome": actual_execution_outcome,
            "backend_mutated": backend_mutated,
            "event_id": event_id,
            "audit_id": audit_id,
        }
        async with self._client() as client:
            resp = await client.post(
                f"{self._base_url}/v1/defense/decisions/{decision_id}/outcome",
                json=payload,
                headers=internal_request_headers(identity="accounting-mcp"),
            )
            resp.raise_for_status()
