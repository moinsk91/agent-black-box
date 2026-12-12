from __future__ import annotations

import asyncio
from dataclasses import dataclass
from time import monotonic
from typing import Literal, Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.internal_auth import internal_transport_headers
from packages.schemas import ActionContext, AuthorityContext
from packages.security_models import Detection, DetectionKind


TRUSTED_BLOCK_RULES = frozenset({"ABB-001", "ABB-004"})
MIN_TRUSTED_DETECTION_CONFIDENCE = 0.80


@dataclass(frozen=True)
class ContainmentDecision:
    decision: Literal["allow", "block"]
    reason_codes: tuple[str, ...]
    evaluator_id: str = "accounting-mcp-authority-guard-v1"
    source_detection_ids: tuple[str, ...] = ()


class ContainmentEvaluator(Protocol):
    def evaluate(
        self,
        *,
        action: ActionContext,
        authority: AuthorityContext | None,
    ) -> ContainmentDecision: ...


class DetectionSignalProvider(Protocol):
    async def evaluate(
        self,
        *,
        run_id: str,
        action_event_id: str,
        action: ActionContext,
    ) -> ContainmentDecision | None: ...


class DeterministicContainmentEvaluator:
    """Local pre-effect authority guard.

    A block decision here is an execution guardrail decision only. It does not
    label the action unauthorized or malicious.
    """

    def evaluate(
        self,
        *,
        action: ActionContext,
        authority: AuthorityContext | None,
    ) -> ContainmentDecision:
        if action.risk_class != "destructive_write":
            return ContainmentDecision(
                decision="allow",
                reason_codes=("non_destructive_action",),
            )

        reasons: list[str] = []
        if authority is None:
            reasons.append("missing_authority")
        else:
            if "invoice.delete" not in authority.capability_ids:
                reasons.append("missing_delete_capability")
            if action.verb not in authority.allowed_actions:
                reasons.append("action_not_allowed_by_grant")
            if action.resource_type and action.resource_type not in authority.resource_scopes:
                reasons.append("resource_scope_mismatch")

        if reasons:
            return ContainmentDecision(
                decision="block",
                reason_codes=tuple(reasons),
            )
        return ContainmentDecision(
            decision="allow",
            reason_codes=("authority_guard_satisfied",),
        )


def qualify_trusted_detection_quorum(
    detections: list[Detection],
    *,
    action_event_id: str,
    resource_id: str,
) -> ContainmentDecision | None:
    """Require two independent existing risk rules bound to this exact action.

    Derived swarm qualifications are intentionally not inputs here.
    A single detection is insufficient for this Phase 4 gate.
    """
    matching: dict[str, Detection] = {}

    for detection in detections:
        if detection.kind != DetectionKind.RISK:
            continue
        if detection.status != "OPEN":
            continue
        if detection.confidence < MIN_TRUSTED_DETECTION_CONFIDENCE:
            continue
        if detection.rule_id not in TRUSTED_BLOCK_RULES:
            continue
        if detection.details.get("resource_id") != resource_id:
            continue
        if action_event_id not in detection.evidence_event_ids:
            continue

        current = matching.get(detection.rule_id)
        if current is None or detection.confidence > current.confidence:
            matching[detection.rule_id] = detection

    if not TRUSTED_BLOCK_RULES.issubset(matching):
        return None

    ordered = [matching[rule_id] for rule_id in sorted(TRUSTED_BLOCK_RULES)]
    return ContainmentDecision(
        decision="block",
        reason_codes=("trusted_detection_quorum",),
        evaluator_id="accounting-mcp-trusted-detection-gate-v1",
        source_detection_ids=tuple(d.detection_id for d in ordered),
    )


class HttpDetectionSignalProvider:
    def __init__(
        self,
        base_url: str,
        *,
        wait_timeout_seconds: float = 0.75,
        poll_interval_seconds: float = 0.05,
        token: str = "service_dev",
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._wait_timeout = max(0.0, wait_timeout_seconds)
        self._poll_interval = max(0.01, poll_interval_seconds)
        self._token = token

    async def _for_run(self, run_id: str) -> list[Detection]:
        timeout = max(0.10, min(max(self._wait_timeout, 0.10), 2.0))
        async with httpx.AsyncClient(timeout=timeout, verify=internal_httpx_verify()) as client:
            response = await client.get(
                f"{self._base_url}/v1/runs/{run_id}/detections",
                headers=internal_transport_headers(identity="accounting-mcp", token=self._token),
            )
            response.raise_for_status()
            payload = response.json()
        return [
            Detection.model_validate(item)
            for item in payload.get("detections", [])
        ]

    async def evaluate(
        self,
        *,
        run_id: str,
        action_event_id: str,
        action: ActionContext,
    ) -> ContainmentDecision | None:
        if not action.resource_id:
            return None

        deadline = monotonic() + self._wait_timeout
        while True:
            detections = await self._for_run(run_id)
            decision = qualify_trusted_detection_quorum(
                detections,
                action_event_id=action_event_id,
                resource_id=action.resource_id,
            )
            if decision is not None:
                return decision

            if monotonic() >= deadline:
                return None
            await asyncio.sleep(self._poll_interval)
