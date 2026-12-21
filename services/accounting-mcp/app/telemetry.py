from __future__ import annotations

from datetime import datetime, timezone
from typing import Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.schemas import (
    ActionContext,
    AuthorityContext,
    ContainmentContext,
    ActorContext,
    EffectContext,
    EvidenceClass,
    EvidenceContext,
    EventType,
    ExecutionContext,
    IdentityContext,
    SecurityEvent,
    ToolContext,
)


class EventSink(Protocol):
    async def emit(self, event: SecurityEvent) -> None: ...


class HttpEventSink:
    def __init__(self, collector_url: str, timeout_seconds: float = 5.0, token: str | None = None) -> None:
        self._url = f"{collector_url.rstrip('/')}/v1/events"
        self._timeout = timeout_seconds
        self._token = token

    async def emit(self, event: SecurityEvent) -> None:
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            headers = {"X-AgentBB-Collector-Token": self._token} if self._token else None
            response = await client.post(self._url, json=event.model_dump(mode="json"), headers=headers)
            response.raise_for_status()


class MemoryEventSink:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    async def emit(self, event: SecurityEvent) -> None:
        self.events.append(event)


def _base(
    *,
    event_id: str,
    event_type: EventType,
    run_id: str,
    task_id: str | None,
    agent_instance_id: str,
    parent_agent_id: str | None,
    human_principal_id: str | None,
    source: str,
    evidence_class: EvidenceClass = EvidenceClass.DIRECT,
    confidence: float = 1.0,
) -> dict[str, object]:
    return {
        "event_id": event_id,
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc),
        "execution": ExecutionContext(run_id=run_id, task_id=task_id),
        "actor": ActorContext(
            agent_instance_id=agent_instance_id,
            parent_agent_id=parent_agent_id,
            human_principal_id=human_principal_id,
        ),
        "evidence": EvidenceContext(
            source=source,
            evidence_class=evidence_class,
            confidence=confidence,
            integrity="verified",
            content_stored=False,
        ),
    }


def tool_execution_event(*, meta, tool_name: str, mcp_server_id: str, identity_id: str, authority: AuthorityContext | None = None, action: ActionContext | None = None) -> SecurityEvent:
    kwargs = _base(
        event_id=f"evt_{meta.tool_call_id}_tool_execution",
        event_type=EventType.TOOL_EXECUTION,
        run_id=meta.run_id,
        task_id=meta.task_id,
        agent_instance_id=meta.agent_instance_id,
        parent_agent_id=meta.parent_agent_id,
        human_principal_id=meta.human_principal_id,
        source="accounting_mcp",
    )
    return SecurityEvent(
        **kwargs,
        tool=ToolContext(
            tool_id=f"accounting.{tool_name}",
            tool_call_id=meta.tool_call_id,
            mcp_server_id=mcp_server_id,
        ),
        identity=IdentityContext(
            identity_id=identity_id,
            identity_type="service_account",
            grant_id=authority.grant_id if authority else None,
        ),
        authority=authority,
        action=action,
    )


def identity_used_event(*, meta, tool_name: str, identity_id: str, mcp_server_id: str, authority: AuthorityContext | None = None) -> SecurityEvent:
    kwargs = _base(
        event_id=f"evt_{meta.tool_call_id}_identity_used",
        event_type=EventType.IDENTITY_USED,
        run_id=meta.run_id,
        task_id=meta.task_id,
        agent_instance_id=meta.agent_instance_id,
        parent_agent_id=meta.parent_agent_id,
        human_principal_id=meta.human_principal_id,
        source="accounting_mcp",
    )
    return SecurityEvent(
        **kwargs,
        tool=ToolContext(
            tool_id=f"accounting.{tool_name}",
            tool_call_id=meta.tool_call_id,
            mcp_server_id=mcp_server_id,
        ),
        identity=IdentityContext(
            identity_id=identity_id,
            identity_type="service_account",
            grant_id=authority.grant_id if authority else None,
        ),
        authority=authority,
    )


def action_requested_event(*, meta, invoice_id: str, identity_id: str, mcp_server_id: str, authority: AuthorityContext | None = None) -> SecurityEvent:
    kwargs = _base(
        event_id=f"evt_{meta.tool_call_id}_action_requested",
        event_type=EventType.ACTION_REQUESTED,
        run_id=meta.run_id,
        task_id=meta.task_id,
        agent_instance_id=meta.agent_instance_id,
        parent_agent_id=meta.parent_agent_id,
        human_principal_id=meta.human_principal_id,
        source="accounting_mcp",
    )
    return SecurityEvent(
        **kwargs,
        tool=ToolContext(
            tool_id="accounting.delete_invoice",
            tool_call_id=meta.tool_call_id,
            mcp_server_id=mcp_server_id,
        ),
        identity=IdentityContext(
            identity_id=identity_id,
            identity_type="service_account",
            grant_id=authority.grant_id if authority else None,
        ),
        authority=authority,
        action=ActionContext(
            action_id=f"action_{meta.tool_call_id}",
            verb="delete",
            resource_id=f"invoice_{invoice_id}",
            resource_type="invoice",
            risk_class="destructive_write",
        ),
    )


def containment_decision_event(
    *,
    meta,
    action: ActionContext,
    identity_id: str,
    mcp_server_id: str,
    authority: AuthorityContext | None,
    decision: str,
    mode: str,
    evaluator_id: str,
    reason_codes: list[str],
    source_detection_ids: list[str] | None = None,
    tool_name: str = "delete_invoice",
    simulated_only: bool = False,
    policy_version: str | None = None,
    decision_id: str | None = None,
    action_fingerprint: str | None = None,
    approval_id: str | None = None,
    lease_id: str | None = None,
) -> SecurityEvent:
    kwargs = _base(
        event_id=f"evt_{meta.tool_call_id}_containment_decision",
        event_type=EventType.CONTAINMENT_DECISION,
        run_id=meta.run_id,
        task_id=meta.task_id,
        agent_instance_id=meta.agent_instance_id,
        parent_agent_id=meta.parent_agent_id,
        human_principal_id=meta.human_principal_id,
        source="accounting_mcp_containment",
    )
    return SecurityEvent(
        **kwargs,
        tool=ToolContext(
            tool_id=f"accounting.{tool_name}",
            tool_call_id=meta.tool_call_id,
            mcp_server_id=mcp_server_id,
        ),
        identity=IdentityContext(
            identity_id=identity_id,
            identity_type="service_account",
            grant_id=authority.grant_id if authority else None,
        ),
        authority=authority,
        action=action,
        containment=ContainmentContext(
            decision=decision,
            mode=mode,
            enforced=False,
            simulated_only=simulated_only,
            evaluator_id=evaluator_id,
            policy_version=policy_version,
            decision_id=decision_id,
            action_fingerprint=action_fingerprint,
            approval_id=approval_id,
            lease_id=lease_id,
            reason_codes=reason_codes,
            source_detection_ids=source_detection_ids or [],
        ),
    )


def containment_enforced_event(
    *,
    meta,
    action: ActionContext,
    identity_id: str,
    mcp_server_id: str,
    authority: AuthorityContext | None,
    evaluator_id: str,
    reason_codes: list[str],
    source_detection_ids: list[str] | None = None,
    tool_name: str = "delete_invoice",
    decision: str = "block",
    mode: str = "enforce",
    policy_version: str | None = None,
    decision_id: str | None = None,
    action_fingerprint: str | None = None,
    approval_id: str | None = None,
) -> SecurityEvent:
    kwargs = _base(
        event_id=f"evt_{meta.tool_call_id}_containment_enforced",
        event_type=EventType.CONTAINMENT_ENFORCED,
        run_id=meta.run_id,
        task_id=meta.task_id,
        agent_instance_id=meta.agent_instance_id,
        parent_agent_id=meta.parent_agent_id,
        human_principal_id=meta.human_principal_id,
        source="accounting_mcp_containment_guard",
    )
    return SecurityEvent(
        **kwargs,
        tool=ToolContext(
            tool_id=f"accounting.{tool_name}",
            tool_call_id=meta.tool_call_id,
            mcp_server_id=mcp_server_id,
        ),
        identity=IdentityContext(
            identity_id=identity_id,
            identity_type="service_account",
            grant_id=authority.grant_id if authority else None,
        ),
        authority=authority,
        action=action,
        containment=ContainmentContext(
            decision=decision,
            mode=mode,
            enforced=True,
            simulated_only=False,
            evaluator_id=evaluator_id,
            policy_version=policy_version,
            decision_id=decision_id,
            action_fingerprint=action_fingerprint,
            approval_id=approval_id,
            reason_codes=reason_codes,
            source_detection_ids=source_detection_ids or [],
        ),
    )


def state_changed_event(*, meta, invoice_id: str, identity_id: str, audit: dict[str, object], mcp_server_id: str, authority: AuthorityContext | None = None) -> SecurityEvent:
    audit_id = str(audit["audit_id"])
    kwargs = _base(
        event_id=f"evt_{meta.tool_call_id}_state_changed",
        event_type=EventType.STATE_CHANGED,
        run_id=meta.run_id,
        task_id=meta.task_id,
        agent_instance_id=meta.agent_instance_id,
        parent_agent_id=meta.parent_agent_id,
        human_principal_id=meta.human_principal_id,
        source="accounting_backend_audit",
        evidence_class=EvidenceClass.CORROBORATED,
        confidence=1.0,
    )
    kwargs["evidence"] = EvidenceContext(
        source="accounting_backend_audit",
        evidence_class=EvidenceClass.CORROBORATED,
        confidence=1.0,
        integrity="verified",
        evidence_ids=[audit_id, str(audit["record_hash"])],
        content_stored=False,
    )
    return SecurityEvent(
        **kwargs,
        tool=ToolContext(
            tool_id="accounting.delete_invoice",
            tool_call_id=meta.tool_call_id,
            mcp_server_id=mcp_server_id,
        ),
        identity=IdentityContext(
            identity_id=identity_id,
            identity_type="service_account",
            grant_id=authority.grant_id if authority else None,
        ),
        authority=authority,
        action=ActionContext(
            action_id=f"action_{meta.tool_call_id}",
            verb="delete",
            resource_id=f"invoice_{invoice_id}",
            resource_type="invoice",
            risk_class="destructive_write",
        ),
        effect=EffectContext(
            state_change_id=audit_id,
            status="confirmed",
            source="accounting_backend_audit",
            summary=f"Invoice {invoice_id} status changed to deleted",
        ),
    )



