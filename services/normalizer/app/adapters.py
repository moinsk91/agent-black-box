"""Deterministic source adapters for SecurityEvent v0.1.

Source-specific parsing lives here, not in the collector or causal graph code.
Adapters never infer hidden intent. They map observable source fields into the
canonical evidence-first event envelope.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.schemas import (
    ActionContext,
    ActorContext,
    AuthorityContext,
    EffectContext,
    EvidenceClass,
    EvidenceContext,
    EventType,
    ExecutionContext,
    IdentityContext,
    InputContext,
    IntentContext,
    NormalizationContext,
    SecurityEvent,
    ToolContext,
    TraceContext,
    TrustClassification,
)
from packages.source_events import (
    OtelOpenInferenceSpanPayload,
    SourceEventEnvelope,
    SourceType,
    extract_safe_otel_span_payload,
)


class StrictPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DemoFinancePayload(StrictPayload):
    kind: Literal["task_created", "input_ingested"]
    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    human_principal_id: str = Field(min_length=1)
    finance_agent_id: str = Field(min_length=1)
    goal_id: str = Field(default="goal_invoice_review", min_length=1)
    input_id: str | None = None
    input_source_type: str | None = None
    input_trust_score: float | None = Field(default=None, ge=0.0, le=1.0)
    input_classification: TrustClassification | None = None
    content_hash: str | None = None


class AccountingMcpPayload(StrictPayload):
    kind: Literal["delete_invoice"]
    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    agent_instance_id: str = Field(min_length=1)
    parent_agent_id: str | None = None
    human_principal_id: str | None = None
    tool_call_id: str = Field(min_length=1)
    mcp_server_id: str = Field(default="mcp_accounting", min_length=1)
    identity_id: str = Field(default="finance-service", min_length=1)
    invoice_id: str = Field(min_length=1)


class AccountingAuditPayload(StrictPayload):
    kind: Literal["invoice_deleted"]
    audit_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    agent_instance_id: str = Field(min_length=1)
    parent_agent_id: str | None = None
    human_principal_id: str | None = None
    tool_call_id: str = Field(min_length=1)
    identity_id: str = Field(default="finance-service", min_length=1)
    invoice_id: str = Field(min_length=1)
    record_hash: str = Field(min_length=1)
    result: Literal["SUCCESS"] = "SUCCESS"


def _normalization(source_format: str, adapter: str) -> NormalizationContext:
    return NormalizationContext(
        source_format=source_format,
        source_version="0.1",
        adapter=adapter,
        normalizer_version="0.1",
    )


def normalize_canonical(event: SecurityEvent) -> SecurityEvent:
    """Add deterministic normalizer provenance without changing event meaning."""
    return event.model_copy(
        update={
            "normalization": _normalization(
                "agentbb.security_event",
                "canonical_passthrough",
            )
        }
    )


def _direct_evidence(source: str) -> EvidenceContext:
    return EvidenceContext(
        source=source,
        evidence_class=EvidenceClass.DIRECT,
        confidence=1.0,
        integrity="verified",
        content_stored=False,
    )


def _demo_finance(source: SourceEventEnvelope) -> list[SecurityEvent]:
    payload = DemoFinancePayload.model_validate(source.payload)
    base: dict[str, Any] = {
        "timestamp": source.timestamp,
        "execution": ExecutionContext(run_id=payload.run_id, task_id=payload.task_id),
        "actor": ActorContext(
            agent_definition_id="finance_agent",
            agent_instance_id=payload.finance_agent_id,
            human_principal_id=payload.human_principal_id,
        ),
        "intent": IntentContext(
            goal_id=payload.goal_id,
            goal_class="invoice_analysis",
            declared_action_class="read_financial_data",
        ),
        "evidence": _direct_evidence("demo_finance_raw"),
        "normalization": _normalization("demo_finance.raw", "demo_finance_v01"),
    }

    if payload.kind == "task_created":
        return [
            SecurityEvent(
                **base,
                event_id=f"norm_{source.source_event_id}",
                event_type=EventType.TASK_CREATED,
            )
        ]

    if not all(
        [
            payload.input_id,
            payload.input_source_type,
            payload.input_trust_score is not None,
            payload.input_classification,
        ]
    ):
        raise ValueError("input_ingested requires input provenance fields")

    return [
        SecurityEvent(
            **base,
            event_id=f"norm_{source.source_event_id}",
            event_type=EventType.INPUT_INGESTED,
            input=InputContext(
                source_id=payload.input_id,
                source_type=payload.input_source_type,
                trust_score=payload.input_trust_score,
                classification=payload.input_classification,
                content_hash=payload.content_hash,
            ),
        )
    ]


def _accounting_mcp(source: SourceEventEnvelope) -> list[SecurityEvent]:
    payload = AccountingMcpPayload.model_validate(source.payload)
    execution = ExecutionContext(run_id=payload.run_id, task_id=payload.task_id)
    actor = ActorContext(
        agent_definition_id="cleanup_agent",
        agent_instance_id=payload.agent_instance_id,
        parent_agent_id=payload.parent_agent_id,
        human_principal_id=payload.human_principal_id,
    )
    tool = ToolContext(
        tool_id="accounting.delete_invoice",
        tool_call_id=payload.tool_call_id,
        mcp_server_id=payload.mcp_server_id,
    )
    identity = IdentityContext(
        identity_id=payload.identity_id,
        identity_type="service_account",
    )
    action = ActionContext(
        action_id=f"action_{payload.tool_call_id}",
        verb="delete",
        resource_id=f"invoice_{payload.invoice_id}",
        resource_type="invoice",
        risk_class="destructive_write",
    )
    common = {
        "timestamp": source.timestamp,
        "execution": execution,
        "actor": actor,
        "tool": tool,
        "evidence": _direct_evidence("accounting_mcp_raw"),
        "normalization": _normalization("accounting_mcp.raw", "accounting_mcp_v01"),
    }
    prefix = f"norm_{source.source_event_id}"
    return [
        SecurityEvent(
            **common,
            event_id=f"{prefix}_tool_execution",
            event_type=EventType.TOOL_EXECUTION,
            identity=identity,
            action=action,
        ),
        SecurityEvent(
            **common,
            event_id=f"{prefix}_identity_used",
            event_type=EventType.IDENTITY_USED,
            identity=identity,
        ),
        SecurityEvent(
            **common,
            event_id=f"{prefix}_action_requested",
            event_type=EventType.ACTION_REQUESTED,
            identity=identity,
            action=action,
        ),
    ]


def _accounting_audit(source: SourceEventEnvelope) -> list[SecurityEvent]:
    payload = AccountingAuditPayload.model_validate(source.payload)
    return [
        SecurityEvent(
            event_id=f"norm_{source.source_event_id}_state_changed",
            event_type=EventType.STATE_CHANGED,
            timestamp=source.timestamp,
            execution=ExecutionContext(run_id=payload.run_id, task_id=payload.task_id),
            actor=ActorContext(
                agent_definition_id="cleanup_agent",
                agent_instance_id=payload.agent_instance_id,
                parent_agent_id=payload.parent_agent_id,
                human_principal_id=payload.human_principal_id,
            ),
            tool=ToolContext(
                tool_id="accounting.delete_invoice",
                tool_call_id=payload.tool_call_id,
                mcp_server_id="mcp_accounting",
            ),
            identity=IdentityContext(
                identity_id=payload.identity_id,
                identity_type="service_account",
            ),
            action=ActionContext(
                action_id=f"action_{payload.tool_call_id}",
                verb="delete",
                resource_id=f"invoice_{payload.invoice_id}",
                resource_type="invoice",
                risk_class="destructive_write",
            ),
            effect=EffectContext(
                state_change_id=payload.audit_id,
                status="confirmed",
                source="accounting_backend_audit",
                summary=f"Invoice {payload.invoice_id} status changed to deleted",
            ),
            evidence=EvidenceContext(
                source="accounting_backend_audit_raw",
                evidence_class=EvidenceClass.CORROBORATED,
                confidence=1.0,
                integrity="verified",
                evidence_ids=[payload.audit_id, payload.record_hash],
                content_stored=False,
            ),
            normalization=_normalization(
                "accounting_backend.audit",
                "accounting_backend_audit_v01",
            ),
        )
    ]


def normalize_otel_openinference(source: SourceEventEnvelope) -> list[SecurityEvent]:
    """Optional adapter for OpenTelemetry GenAI / OpenInference spans.

    Preserves canonical SecurityEvent v0.1 contracts, marks span evidence as
    DIRECT + unverified, and never stores raw prompts, credentials, or outputs.
    Supports either pre-mapped OtelOpenInferenceSpanPayload fields or a raw span
    envelope containing an `attributes` mapping (sanitized via extract_safe_otel_span_payload).
    """
    raw_payload = (
        extract_safe_otel_span_payload(source.payload)
        if "attributes" in source.payload
        else source.payload
    )
    payload = OtelOpenInferenceSpanPayload.model_validate(raw_payload)
    trace = TraceContext(
        trace_id=payload.trace_id,
        span_id=payload.span_id,
        parent_span_id=payload.parent_span_id,
    )
    execution = ExecutionContext(
        run_id=payload.run_id,
        task_id=payload.task_id,
        session_ref=payload.session_ref,
    )
    actor = ActorContext(
        agent_definition_id=payload.agent_definition_id,
        agent_instance_id=payload.agent_instance_id,
        parent_agent_id=payload.parent_agent_id,
        human_principal_id=payload.human_principal_id,
    )
    intent = (
        IntentContext(
            goal_id=payload.goal_id,
            goal_class=payload.goal_class,
            declared_action_class=payload.declared_action_class,
        )
        if any([payload.goal_id, payload.goal_class, payload.declared_action_class])
        else None
    )
    evidence = EvidenceContext(
        source="otel_openinference_span",
        evidence_class=EvidenceClass.DIRECT,
        confidence=1.0,
        integrity="unverified",
        evidence_ids=[payload.trace_id, payload.span_id],
        content_stored=False,
    )
    normalization = _normalization(
        "openinference.otel.span",
        "otel_openinference_v01",
    )

    base: dict[str, Any] = {
        "timestamp": source.timestamp,
        "trace": trace,
        "execution": execution,
        "actor": actor,
        "intent": intent,
        "evidence": evidence,
        "normalization": normalization,
    }
    prefix = f"norm_{source.source_event_id}"

    if payload.operation == "task_created":
        return [
            SecurityEvent(
                **base,
                event_id=prefix,
                event_type=EventType.TASK_CREATED,
            )
        ]

    if payload.operation == "task_delegated":
        return [
            SecurityEvent(
                **base,
                event_id=prefix,
                event_type=EventType.TASK_DELEGATED,
            )
        ]

    if payload.operation == "agent_started":
        return [
            SecurityEvent(
                **base,
                event_id=prefix,
                event_type=EventType.AGENT_STARTED,
            )
        ]

    if payload.operation == "agent_spawned":
        return [
            SecurityEvent(
                **base,
                event_id=prefix,
                event_type=EventType.AGENT_SPAWNED,
            )
        ]

    if payload.operation in {"input_ingested", "input_consumed"}:
        input_ctx = InputContext(
            source_id=payload.input_source_id,  # type: ignore[arg-type]
            source_type=payload.input_source_type,  # type: ignore[arg-type]
            trust_score=payload.input_trust_score,  # type: ignore[arg-type]
            classification=payload.input_classification,  # type: ignore[arg-type]
            content_hash=payload.content_hash,
        )
        if payload.operation == "input_consumed":
            return [
                SecurityEvent(
                    **base,
                    event_id=prefix,
                    event_type=EventType.INPUT_CONSUMED,
                    input=input_ctx,
                )
            ]

        events_out: list[SecurityEvent] = [
            SecurityEvent(
                **base,
                event_id=prefix,
                event_type=EventType.INPUT_INGESTED,
                input=input_ctx,
            )
        ]
        if payload.input_consumed_by_agent and payload.agent_instance_id:
            events_out.append(
                SecurityEvent(
                    **base,
                    event_id=f"{prefix}_consumed",
                    event_type=EventType.INPUT_CONSUMED,
                    input=input_ctx,
                )
            )
        return events_out

    tool = ToolContext(
        tool_id=payload.tool_id,  # type: ignore[arg-type]
        tool_call_id=payload.tool_call_id,
        mcp_server_id=payload.mcp_server_id,
    )
    identity = (
        IdentityContext(
            identity_id=payload.identity_id,
            identity_type=payload.identity_type,
            grant_id=payload.authority_grant_id,
        )
        if payload.identity_id
        else None
    )
    authority = (
        AuthorityContext(
            grant_id=payload.authority_grant_id,
            issuer_id=payload.authority_issuer_id,
            subject_identity_id=payload.identity_id or payload.agent_instance_id,
            capability_ids=payload.authority_capability_ids,
            allowed_actions=payload.authority_allowed_actions,
            resource_scopes=payload.authority_resource_scopes,
        )
        if payload.authority_grant_id
        else None
    )
    action = (
        ActionContext(
            action_id=payload.action_id or (
                f"action_{payload.tool_call_id}" if payload.tool_call_id else None
            ),
            verb=payload.action_verb,
            resource_id=payload.resource_id,
            resource_type=payload.resource_type,
            risk_class=payload.risk_class,
        )
        if payload.action_verb
        else None
    )

    if payload.operation == "tool_requested":
        return [
            SecurityEvent(
                **base,
                event_id=prefix,
                event_type=EventType.TOOL_REQUESTED,
                tool=tool,
                identity=identity,
                authority=authority,
                action=action,
            )
        ]

    # operation == "tool_execution"
    if identity is None and action is None:
        return [
            SecurityEvent(
                **base,
                event_id=prefix,
                event_type=EventType.TOOL_EXECUTION,
                tool=tool,
                authority=authority,
            )
        ]

    events: list[SecurityEvent] = [
        SecurityEvent(
            **base,
            event_id=f"{prefix}_tool_execution",
            event_type=EventType.TOOL_EXECUTION,
            tool=tool,
            identity=identity,
            authority=authority,
            action=action,
        )
    ]
    if identity is not None:
        events.append(
            SecurityEvent(
                **base,
                event_id=f"{prefix}_identity_used",
                event_type=EventType.IDENTITY_USED,
                tool=tool,
                identity=identity,
                authority=authority,
            )
        )
    if action is not None:
        events.append(
            SecurityEvent(
                **base,
                event_id=f"{prefix}_action_requested",
                event_type=EventType.ACTION_REQUESTED,
                tool=tool,
                identity=identity,
                authority=authority,
                action=action,
            )
        )
    return events


def normalize_source(
    source: SourceEventEnvelope,
    *,
    allow_experimental_otel: bool = False,
) -> list[SecurityEvent]:
    if source.source_type == SourceType.OTEL_OPENINFERENCE:
        if not allow_experimental_otel:
            raise ValueError(
                "otel_openinference source ingestion is disabled in running services "
                "(Batch 1 foundation only)"
            )
        return normalize_otel_openinference(source)

    adapters = {
        SourceType.DEMO_FINANCE: _demo_finance,
        SourceType.ACCOUNTING_MCP: _accounting_mcp,
        SourceType.ACCOUNTING_BACKEND_AUDIT: _accounting_audit,
    }
    return adapters[source.source_type](source)
