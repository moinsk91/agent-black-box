"""Privacy-safe OpenTelemetry / OpenInference client helper for AI agents and MCP tools.

Design Guarantees:
1. Standard OTLP/JSON wire format (`resourceSpans -> scopeSpans -> spans`) compatible
   with `POST /v1/otel/spans`.
2. Raw prompts, untrusted document contents, completions, and tool arguments are never
   accepted as raw telemetry attributes; `sha256_content_hash` hashes content locally.
3. Missing security signals (intent, authority grants, trust scores, identities) are
   never fabricated or guessed; omitted optional fields remain `None` (unknown).
4. Pre-validates every recorded span locally using `extract_safe_otel_span_payload` and
   `OtelOpenInferenceSpanPayload` before buffering or sending.
5. Defaults to `dry_run=True` so no network calls occur unless explicitly enabled.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from typing import Any, Literal, Mapping, Sequence
import urllib.error
import urllib.request
from uuid import uuid4

from packages.schemas import TrustClassification
from packages.source_events import (
    OtelOpenInferenceSpanPayload,
    extract_safe_otel_span_payload,
)


def sha256_content_hash(raw_content: str | bytes) -> str:
    """Compute a prefixed SHA-256 hex digest (`sha256:<64-hex>`) locally.

    Use this helper to record verifiable content provenance for untrusted inputs
    or documents without transmitting raw text or sensitive payloads.
    """
    data = raw_content.encode("utf-8") if isinstance(raw_content, str) else bytes(raw_content)
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def otlp_key_value(key: str, value: Any) -> dict[str, Any]:
    """Encode an attribute key-value pair in standard OTLP/JSON AnyValue format."""
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    if isinstance(value, (list, tuple)):
        return {
            "key": key,
            "value": {
                "arrayValue": {
                    "values": [{"stringValue": str(item)} for item in value]
                }
            },
        }
    return {"key": key, "value": {"stringValue": str(value)}}


@dataclass(frozen=True)
class TelemetryConfig:
    """Connection and safety configuration for the Agent Black Box OTel collector bridge."""

    collector_url: str = field(
        default_factory=lambda: os.getenv(
            "ABB_COLLECTOR_OTEL_URL", "http://127.0.0.1:8400/v1/otel/spans"
        )
    )
    collector_token: str = field(
        default_factory=lambda: os.getenv("ABB_COLLECTOR_SHARED_TOKEN", ""),
        repr=False,
    )
    service_name: str = "agentbb-instrumented-agent"
    scope_name: str = "openinference.instrumentation.agentbb"
    scope_version: str = "0.1.0"
    timeout_seconds: float = 5.0
    max_batch_spans: int = 64
    dry_run: bool = True

    def __post_init__(self) -> None:
        cleaned_url = self.collector_url.strip()
        if not cleaned_url.startswith(("http://", "https://")):
            raise ValueError("collector_url must start with http:// or https://")
        if self.timeout_seconds <= 0 or self.timeout_seconds > 30.0:
            raise ValueError("timeout_seconds must be between 0 and 30 seconds")
        if self.max_batch_spans < 1 or self.max_batch_spans > 64:
            raise ValueError("max_batch_spans must be between 1 and 64")


class AgentRunTracer:
    """Buffers and exports privacy-safe OTLP/JSON spans for one AI agent / MCP run.

    Generic OpenTelemetry spans do not automatically supply Agent Black Box security
    context (such as `input_trust_score`, `declared_action_class`, or `authority_grant_id`).
    Callers may pass those optional fields when known; when omitted, they remain
    explicitly unset (`None`) rather than fabricated.
    """

    def __init__(
        self,
        *,
        run_id: str,
        trace_id: str | None = None,
        task_id: str | None = None,
        human_principal_id: str | None = None,
        config: TelemetryConfig | None = None,
    ) -> None:
        self.config = config or TelemetryConfig()
        self.run_id = run_id.strip()
        self.trace_id = (trace_id or f"trace_{uuid4().hex}").strip()
        self.task_id = task_id.strip() if task_id else None
        self.human_principal_id = human_principal_id.strip() if human_principal_id else None
        self._spans: list[dict[str, Any]] = []

    @property
    def spans(self) -> list[dict[str, Any]]:
        return list(self._spans)

    def _resource_attributes_dict(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {
            "service.name": self.config.service_name,
            "telemetry.sdk.name": "openinference",
            "abb.run_id": self.run_id,
        }
        if self.task_id:
            attrs["abb.task_id"] = self.task_id
        if self.human_principal_id:
            attrs["user.id"] = self.human_principal_id
        return attrs

    def _append_validated_span(
        self,
        *,
        span_id: str | None,
        parent_span_id: str | None,
        name: str,
        attributes: Mapping[str, Any],
        timestamp_unix_nano: int | str | None = None,
    ) -> str:
        if len(self._spans) >= self.config.max_batch_spans:
            raise ValueError(
                f"run tracer buffer reached max_batch_spans ({self.config.max_batch_spans}); flush before recording more spans"
            )
        resolved_span_id = (span_id or f"span_{uuid4().hex[:16]}").strip()
        nanos = (
            str(timestamp_unix_nano)
            if timestamp_unix_nano is not None
            else str(int(datetime.now(timezone.utc).timestamp() * 1_000_000_000))
        )
        otlp_attrs = [
            otlp_key_value(k, v) for k, v in attributes.items() if v is not None
        ]
        raw_span: dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": resolved_span_id,
            "name": name,
            "startTimeUnixNano": nanos,
            "attributes": otlp_attrs,
        }
        if parent_span_id:
            raw_span["parentSpanId"] = parent_span_id.strip()

        # Pre-validate locally using the exact same sanitizer & schema used by the collector/normalizer.
        sanitized = extract_safe_otel_span_payload(
            raw_span,
            resource_attributes=self._resource_attributes_dict(),
        )
        OtelOpenInferenceSpanPayload.model_validate(sanitized)

        self._spans.append(raw_span)
        return resolved_span_id

    def record_task_created(
        self,
        *,
        agent_instance_id: str,
        agent_definition_id: str | None = None,
        goal_id: str | None = None,
        goal_class: str | None = None,
        declared_action_class: str | None = None,
        span_id: str | None = None,
        timestamp_unix_nano: int | str | None = None,
    ) -> str:
        """Record a root `CHAIN` / `task_created` span. Intent fields are optional."""
        return self._append_validated_span(
            span_id=span_id,
            parent_span_id=None,
            name="task_created",
            timestamp_unix_nano=timestamp_unix_nano,
            attributes={
                "openinference.span.kind": "CHAIN",
                "abb.operation": "task_created",
                "gen_ai.agent.id": agent_instance_id,
                "gen_ai.agent.name": agent_definition_id,
                "abb.goal_id": goal_id,
                "abb.goal_class": goal_class,
                "abb.declared_action_class": declared_action_class,
            },
        )

    def record_agent_started(
        self,
        *,
        agent_instance_id: str,
        agent_definition_id: str | None = None,
        parent_span_id: str | None = None,
        goal_id: str | None = None,
        goal_class: str | None = None,
        declared_action_class: str | None = None,
        span_id: str | None = None,
        timestamp_unix_nano: int | str | None = None,
    ) -> str:
        """Record an `AGENT` / `agent_started` span."""
        return self._append_validated_span(
            span_id=span_id,
            parent_span_id=parent_span_id,
            name="agent_started",
            timestamp_unix_nano=timestamp_unix_nano,
            attributes={
                "openinference.span.kind": "AGENT",
                "abb.operation": "agent_started",
                "gen_ai.agent.id": agent_instance_id,
                "gen_ai.agent.name": agent_definition_id,
                "abb.goal_id": goal_id,
                "abb.goal_class": goal_class,
                "abb.declared_action_class": declared_action_class,
            },
        )

    def record_agent_spawned(
        self,
        *,
        agent_instance_id: str,
        parent_agent_id: str,
        agent_definition_id: str | None = None,
        parent_span_id: str | None = None,
        goal_id: str | None = None,
        goal_class: str | None = None,
        declared_action_class: str | None = None,
        span_id: str | None = None,
        timestamp_unix_nano: int | str | None = None,
    ) -> str:
        """Record an `AGENT` / `agent_spawned` span when a parent agent spawns a child agent."""
        return self._append_validated_span(
            span_id=span_id,
            parent_span_id=parent_span_id,
            name="agent_spawned",
            timestamp_unix_nano=timestamp_unix_nano,
            attributes={
                "openinference.span.kind": "AGENT",
                "abb.operation": "agent_spawned",
                "gen_ai.agent.id": agent_instance_id,
                "gen_ai.agent.name": agent_definition_id,
                "abb.parent_agent_id": parent_agent_id,
                "abb.goal_id": goal_id,
                "abb.goal_class": goal_class,
                "abb.declared_action_class": declared_action_class,
            },
        )

    def record_task_delegated(
        self,
        *,
        agent_instance_id: str,
        parent_agent_id: str,
        agent_definition_id: str | None = None,
        parent_span_id: str | None = None,
        goal_id: str | None = None,
        goal_class: str | None = None,
        declared_action_class: str | None = None,
        span_id: str | None = None,
        timestamp_unix_nano: int | str | None = None,
    ) -> str:
        """Record a `CHAIN` / `task_delegated` span between parent and child agents."""
        return self._append_validated_span(
            span_id=span_id,
            parent_span_id=parent_span_id,
            name="task_delegated",
            timestamp_unix_nano=timestamp_unix_nano,
            attributes={
                "openinference.span.kind": "CHAIN",
                "abb.operation": "task_delegated",
                "gen_ai.agent.id": agent_instance_id,
                "gen_ai.agent.name": agent_definition_id,
                "abb.parent_agent_id": parent_agent_id,
                "abb.goal_id": goal_id,
                "abb.goal_class": goal_class,
                "abb.declared_action_class": declared_action_class,
            },
        )

    def record_input_ingested(
        self,
        *,
        input_source_id: str,
        input_source_type: str,
        input_trust_score: float,
        input_classification: TrustClassification | str,
        agent_instance_id: str | None = None,
        agent_definition_id: str | None = None,
        raw_content: str | bytes | None = None,
        content_hash: str | None = None,
        consumed_by_agent: bool = False,
        parent_span_id: str | None = None,
        span_id: str | None = None,
        timestamp_unix_nano: int | str | None = None,
    ) -> str:
        """Record a `RETRIEVER` / `input_ingested` span.

        If `raw_content` is supplied, its SHA-256 digest is computed locally and the
        raw content is immediately discarded so it never enters the span payload.
        """
        resolved_hash = content_hash
        if resolved_hash is None and raw_content is not None:
            resolved_hash = sha256_content_hash(raw_content)
        classification_val = (
            input_classification.value
            if isinstance(input_classification, TrustClassification)
            else str(input_classification)
        )
        return self._append_validated_span(
            span_id=span_id,
            parent_span_id=parent_span_id,
            name="input_ingested",
            timestamp_unix_nano=timestamp_unix_nano,
            attributes={
                "openinference.span.kind": "RETRIEVER",
                "abb.operation": "input_ingested",
                "gen_ai.agent.id": agent_instance_id,
                "gen_ai.agent.name": agent_definition_id,
                "abb.input.source_id": input_source_id,
                "input.mime_type": input_source_type,
                "abb.input.trust_score": float(input_trust_score),
                "abb.input.classification": classification_val,
                "abb.input.content_hash": resolved_hash,
                "abb.input.consumed_by_agent": consumed_by_agent if consumed_by_agent else None,
            },
        )

    def record_mcp_tool_call(
        self,
        *,
        tool_id: str,
        agent_instance_id: str,
        agent_definition_id: str | None = None,
        parent_agent_id: str | None = None,
        mcp_server_id: str | None = None,
        tool_call_id: str | None = None,
        operation: Literal["tool_requested", "tool_execution"] = "tool_execution",
        identity_id: str | None = None,
        identity_type: str | None = None,
        authority_grant_id: str | None = None,
        authority_issuer_id: str | None = None,
        authority_capability_ids: Sequence[str] | None = None,
        authority_allowed_actions: Sequence[str] | None = None,
        authority_resource_scopes: Sequence[str] | None = None,
        action_id: str | None = None,
        action_verb: str | None = None,
        resource_id: str | None = None,
        resource_type: str | None = None,
        risk_class: str | None = None,
        parent_span_id: str | None = None,
        span_id: str | None = None,
        timestamp_unix_nano: int | str | None = None,
    ) -> str:
        """Record an MCP or agent `TOOL` span (`tool_requested` or `tool_execution`).

        Security context fields (`identity_id`, `authority_grant_id`, `action_verb`,
        `resource_id`, `risk_class`) are optional: supply them when known, or leave
        them `None` when the caller only observes basic tool invocation metadata.
        """
        return self._append_validated_span(
            span_id=span_id,
            parent_span_id=parent_span_id,
            name=operation,
            timestamp_unix_nano=timestamp_unix_nano,
            attributes={
                "openinference.span.kind": "TOOL",
                "abb.operation": operation,
                "gen_ai.agent.id": agent_instance_id,
                "gen_ai.agent.name": agent_definition_id,
                "abb.parent_agent_id": parent_agent_id,
                "gen_ai.tool.name": tool_id,
                "gen_ai.tool.call.id": tool_call_id,
                "abb.mcp_server_id": mcp_server_id,
                "abb.identity.id": identity_id,
                "abb.identity.type": identity_type if identity_id else None,
                "abb.authority.grant_id": authority_grant_id,
                "abb.authority.issuer_id": authority_issuer_id,
                "abb.authority.capability_ids": list(authority_capability_ids) if authority_capability_ids else None,
                "abb.authority.allowed_actions": list(authority_allowed_actions) if authority_allowed_actions else None,
                "abb.authority.resource_scopes": list(authority_resource_scopes) if authority_resource_scopes else None,
                "abb.action.id": action_id,
                "abb.action.verb": action_verb,
                "abb.action.resource_id": resource_id,
                "abb.action.resource_type": resource_type,
                "abb.action.risk_class": risk_class,
            },
        )

    def to_otlp_payload(self) -> dict[str, Any]:
        """Build a standard OTLP/JSON `ExportTraceServiceRequest` dictionary."""
        if not self._spans:
            raise ValueError("cannot build OTLP payload with zero recorded spans")
        res_attrs = [
            otlp_key_value(k, v)
            for k, v in self._resource_attributes_dict().items()
            if v is not None
        ]
        return {
            "resourceSpans": [
                {
                    "resource": {"attributes": res_attrs},
                    "scopeSpans": [
                        {
                            "scope": {
                                "name": self.config.scope_name,
                                "version": self.config.scope_version,
                            },
                            "spans": list(self._spans),
                        }
                    ],
                }
            ]
        }

    def flush(self) -> dict[str, Any]:
        """Export buffered spans.

        In `dry_run=True` mode (the default), returns the sanitized OTLP payload
        without making any network call. When `dry_run=False`, posts the batch to
        `config.collector_url` with `X-AgentBB-Collector-Token`.
        """
        payload = self.to_otlp_payload()
        span_count = len(self._spans)
        if self.config.dry_run:
            return {
                "status": "dry_run",
                "span_count": span_count,
                "payload": payload,
            }

        if not self.config.collector_token.strip():
            raise PermissionError(
                "collector_token (ABB_COLLECTOR_SHARED_TOKEN) is required when dry_run=False"
            )

        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.config.collector_url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-AgentBB-Collector-Token": self.config.collector_token.strip(),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout_seconds) as response:
                raw_resp = response.read().decode("utf-8")
                parsed = json.loads(raw_resp) if raw_resp.strip() else {}
                self._spans.clear()
                return {
                    "status": "sent",
                    "http_status": response.status,
                    "span_count": span_count,
                    "receipt": parsed,
                }
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"collector rejected OTel batch with HTTP {exc.code}: {err_body}"
            ) from exc
