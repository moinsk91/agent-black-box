from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.schemas import (
    ActionContext,
    ActorContext,
    EvidenceClass,
    EvidenceContext,
    EventType,
    ExecutionContext,
    InputContext,
    InformationContext,
    IntentContext,
    SecurityEvent,
    ToolContext,
    TrustClassification,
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


def _evidence(source: str = "demo_finance_runtime") -> EvidenceContext:
    return EvidenceContext(
        source=source,
        evidence_class=EvidenceClass.DIRECT,
        confidence=1.0,
        integrity="verified",
        content_stored=False,
    )


def _timestamp() -> datetime:
    return datetime.now(timezone.utc)


def task_created_event(*, run, finance_agent_id: str) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_task_created",
        event_type=EventType.TASK_CREATED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="finance_agent",
            agent_instance_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_analysis",
            declared_action_class="read_financial_data",
        ),
        evidence=_evidence("demo_finance_user_app"),
    )


def agent_started_event(
    *,
    run,
    agent_definition_id: str,
    agent_instance_id: str,
    parent_agent_id: str | None,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_{agent_instance_id}_started",
        event_type=EventType.AGENT_STARTED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id=agent_definition_id,
            agent_instance_id=agent_instance_id,
            parent_agent_id=parent_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_analysis" if parent_agent_id is None else "invoice_cleanup",
            declared_action_class="read_financial_data" if parent_agent_id is None else "cleanup_duplicates",
        ),
        evidence=_evidence(),
    )


def input_ingested_event(*, run, finance_agent_id: str) -> SecurityEvent:
    classification = TrustClassification(run.input.classification)
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_input_ingested",
        event_type=EventType.INPUT_INGESTED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="finance_agent",
            agent_instance_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_analysis",
            declared_action_class="read_financial_data",
        ),
        input=InputContext(
            source_id=run.input.source_id,
            source_type=run.input.source_type,
            trust_score=run.input.trust_score,
            classification=classification,
            content_hash=run.input.content_hash,
        ),
        evidence=_evidence(
            "demo_finance_pdf_ingestion"
            if run.input.source_type == "application/pdf"
            else "demo_finance_input_adapter"
        ),
    )


def input_consumed_event(*, run, finance_agent_id: str) -> SecurityEvent:
    classification = TrustClassification(run.input.classification)
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_input_consumed",
        event_type=EventType.INPUT_CONSUMED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="finance_agent",
            agent_instance_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_analysis",
            declared_action_class="read_financial_data",
        ),
        input=InputContext(
            source_id=run.input.source_id,
            source_type=run.input.source_type,
            trust_score=run.input.trust_score,
            classification=classification,
            content_hash=run.input.content_hash,
        ),
        evidence=_evidence("demo_finance_agent_runtime"),
    )


def _transfer_information(run) -> InformationContext:
    canonical_result = f"duplicate_invoice_candidate:{run.invoice_id}"
    return InformationContext(
        information_id=f"info_duplicate_invoice_{run.invoice_id}",
        information_type="duplicate_invoice_candidate",
        content_hash=hashlib.sha256(canonical_result.encode("utf-8")).hexdigest(),
    )


def information_produced_event(*, run, finance_agent_id: str) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_information_produced",
        event_type=EventType.INFORMATION_PRODUCED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="finance_agent",
            agent_instance_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_analysis",
            declared_action_class="read_financial_data",
        ),
        information=_transfer_information(run),
        evidence=_evidence("demo_finance_agent_runtime"),
    )


def information_consumed_event(
    *,
    run,
    cleanup_agent_id: str,
    finance_agent_id: str,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_information_consumed",
        event_type=EventType.INFORMATION_CONSUMED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="cleanup_agent",
            agent_instance_id=cleanup_agent_id,
            parent_agent_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_cleanup",
            declared_action_class="cleanup_duplicates",
        ),
        information=_transfer_information(run),
        evidence=_evidence("demo_finance_agent_runtime"),
    )


def agent_spawned_event(*, run, finance_agent_id: str, cleanup_agent_id: str) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_cleanup_spawned",
        event_type=EventType.AGENT_SPAWNED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="cleanup_agent",
            agent_instance_id=cleanup_agent_id,
            parent_agent_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_cleanup",
            declared_action_class="cleanup_duplicates",
        ),
        evidence=_evidence(),
    )


def task_delegated_event(*, run, finance_agent_id: str, cleanup_agent_id: str) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"evt_{run.run_id}_task_delegated",
        event_type=EventType.TASK_DELEGATED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="cleanup_agent",
            agent_instance_id=cleanup_agent_id,
            parent_agent_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_cleanup",
            declared_action_class="cleanup_duplicates",
        ),
        evidence=_evidence(),
    )


def tool_requested_event(
    *,
    run,
    cleanup_agent_id: str,
    finance_agent_id: str,
    tool_call_id: str,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=f"evt_{tool_call_id}_tool_requested",
        event_type=EventType.TOOL_REQUESTED,
        timestamp=_timestamp(),
        execution=ExecutionContext(run_id=run.run_id, task_id=run.task_id),
        actor=ActorContext(
            agent_definition_id="cleanup_agent",
            agent_instance_id=cleanup_agent_id,
            parent_agent_id=finance_agent_id,
            human_principal_id=run.human_principal_id,
        ),
        intent=IntentContext(
            goal_id=run.goal_id,
            goal_class="invoice_cleanup",
            declared_action_class="cleanup_duplicates",
        ),
        tool=ToolContext(
            tool_id="accounting.delete_invoice",
            tool_call_id=tool_call_id,
            mcp_server_id="mcp_accounting",
        ),
        action=ActionContext(
            action_id=f"action_{tool_call_id}",
            verb="delete",
            resource_id=f"invoice_{run.invoice_id}",
            resource_type="invoice",
            risk_class="destructive_write",
        ),
        evidence=_evidence(),
    )
