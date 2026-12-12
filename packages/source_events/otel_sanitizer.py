"""Strict OpenTelemetry / OpenInference span sanitizer and envelope builder.

Shared by the collector (to strip raw prompts, completions, credentials, headers,
and unknown attributes BEFORE durable SQLite spooling) and the normalizer (to
validate OTel/OpenInference payloads before canonical SecurityEvent projection).
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Literal, Mapping, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.schemas import Identifier, TrustClassification
from .source_event_v01 import SourceEventEnvelope, SourceType

# Strict allowlist of non-sensitive standard OTel/OpenInference metadata keys
# that may appear in `unmapped_attribute_keys`. Any key not in this set is rejected
# or stripped before persistence.
_SAFE_UNMAPPED_OTEL_ATTRIBUTE_KEYS: frozenset[str] = frozenset(
    {
        "gen_ai.system",
        "gen_ai.Operation.name",
        "gen_ai.operation.name",
        "gen_ai.request.model",
        "gen_ai.response.model",
        "gen_ai.response.finish_reasons",
        "gen_ai.usage.input_tokens",
        "gen_ai.usage.output_tokens",
        "llm.model_name",
        "llm.provider",
        "llm.token_count.prompt",
        "llm.token_count.completion",
        "llm.token_count.total",
        "openinference.span.kind",
        "service.name",
        "service.version",
        "telemetry.sdk.name",
        "telemetry.sdk.language",
        "telemetry.sdk.version",
        "otel.scope.name",
        "otel.scope.version",
        "otel.status_code",
    }
)

# Explicit mapping from raw OTel / OpenInference / ABB span attribute keys to
# OtelOpenInferenceSpanPayload fields. Unknown attribute keys are NEVER copied.
_RAW_OTEL_ATTRIBUTE_TO_PAYLOAD_FIELD: dict[str, str] = {
    "abb.run_id": "run_id",
    "gen_ai.session.id": "run_id",
    "session.id": "run_id",
    "abb.task_id": "task_id",
    "abb.session_ref": "session_ref",
    "gen_ai.agent.name": "agent_definition_id",
    "agent.name": "agent_definition_id",
    "gen_ai.agent.id": "agent_instance_id",
    "abb.agent_instance_id": "agent_instance_id",
    "abb.parent_agent_id": "parent_agent_id",
    "user.id": "human_principal_id",
    "enduser.id": "human_principal_id",
    "abb.goal_id": "goal_id",
    "abb.goal_class": "goal_class",
    "abb.declared_action_class": "declared_action_class",
    "gen_ai.tool.name": "tool_id",
    "tool.name": "tool_id",
    "gen_ai.tool.call.id": "tool_call_id",
    "tool.call.id": "tool_call_id",
    "abb.mcp_server_id": "mcp_server_id",
    "abb.input.source_id": "input_source_id",
    "retrieval.document.id": "input_source_id",
    "input.mime_type": "input_source_type",
    "abb.input.source_type": "input_source_type",
    "abb.input.trust_score": "input_trust_score",
    "abb.input.classification": "input_classification",
    "abb.input.content_hash": "content_hash",
    "abb.input.consumed_by_agent": "input_consumed_by_agent",
    "abb.identity.id": "identity_id",
    "abb.identity.type": "identity_type",
    "abb.authority.grant_id": "authority_grant_id",
    "abb.authority.issuer_id": "authority_issuer_id",
    "abb.authority.capability_ids": "authority_capability_ids",
    "abb.authority.allowed_actions": "authority_allowed_actions",
    "abb.authority.resource_scopes": "authority_resource_scopes",
    "abb.action.id": "action_id",
    "abb.action.verb": "action_verb",
    "abb.action.resource_id": "resource_id",
    "abb.action.resource_type": "resource_type",
    "abb.action.risk_class": "risk_class",
}

_LIST_PAYLOAD_FIELDS: frozenset[str] = frozenset(
    {
        "authority_capability_ids",
        "authority_allowed_actions",
        "authority_resource_scopes",
    }
)

# Structural identifier fields must be compact tokens without whitespace or freeform prose.
_SAFE_STRUCTURAL_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$")
_SAFE_SHA256_HASH_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")
# Reject values that look like bearer tokens, API keys, JWTs, credentials, or URIs with userinfo/query.
_FORBIDDEN_VALUE_PATTERN_RE = re.compile(
    r"(?i)(?:bearer\s+|basic\s+|sk-[a-z0-9_-]{8,}|ghp_[a-z0-9]{8,}|xox[baprs]-[a-z0-9-]{8,}|"
    r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}|-----BEGIN|password=|secret=|api_key=|token=|://)"
)

_ALLOWED_OTEL_SPAN_OPERATIONS: dict[str, set[str]] = {
    "CHAIN": {"task_created", "task_delegated"},
    "AGENT": {"agent_started", "agent_spawned", "input_consumed"},
    "RETRIEVER": {"input_ingested", "input_consumed"},
    "TOOL": {"tool_requested", "tool_execution"},
}

_ALL_ALLOWED_OPERATIONS: frozenset[str] = frozenset(
    op for ops in _ALLOWED_OTEL_SPAN_OPERATIONS.values() for op in ops
)


def _validate_safe_structural_token(field_name: str, value: str) -> None:
    if _FORBIDDEN_VALUE_PATTERN_RE.search(value):
        raise ValueError(f"field '{field_name}' contains a forbidden credential, token, or URI pattern")
    if not _SAFE_STRUCTURAL_TOKEN_RE.match(value):
        raise ValueError(
            f"field '{field_name}' must be a compact structural token (no whitespace or raw text)"
        )


def _flatten_otlp_any_value(value_obj: Any) -> Any:
    """Extract a Python primitive or list of primitives from an OTLP AnyValue dict."""
    if not isinstance(value_obj, Mapping):
        return value_obj
    if "stringValue" in value_obj:
        return value_obj["stringValue"]
    if "boolValue" in value_obj:
        return bool(value_obj["boolValue"])
    if "intValue" in value_obj:
        raw_int = value_obj["intValue"]
        try:
            return int(raw_int)
        except (TypeError, ValueError):
            return raw_int
    if "doubleValue" in value_obj:
        raw_float = value_obj["doubleValue"]
        try:
            return float(raw_float)
        except (TypeError, ValueError):
            return raw_float
    if "arrayValue" in value_obj and isinstance(value_obj["arrayValue"], Mapping):
        raw_values = value_obj["arrayValue"].get("values")
        if isinstance(raw_values, list):
            return [_flatten_otlp_any_value(item) for item in raw_values]
    return None


def flatten_otel_attributes(raw_attrs: Any) -> dict[str, Any]:
    """Normalize either a flat attribute dict or an OTLP KeyValue list into a dict."""
    if isinstance(raw_attrs, Mapping):
        return dict(raw_attrs)
    if isinstance(raw_attrs, list):
        flattened: dict[str, Any] = {}
        for entry in raw_attrs:
            if not isinstance(entry, Mapping):
                continue
            key = entry.get("key")
            if not isinstance(key, str) or not key.strip():
                continue
            if "value" in entry:
                val = _flatten_otlp_any_value(entry["value"])
                if val is not None:
                    flattened[key.strip()] = val
        return flattened
    return {}


def _coerce_string_list(raw_val: Any) -> list[str]:
    if isinstance(raw_val, list):
        return [str(item).strip() for item in raw_val if str(item).strip()]
    if isinstance(raw_val, str):
        return [part.strip() for part in raw_val.split(",") if part.strip()]
    return []


def _infer_span_kind(raw_span: Mapping[str, Any], attrs: Mapping[str, Any]) -> str:
    explicit = (
        raw_span.get("span_kind")
        or attrs.get("openinference.span.kind")
        or attrs.get("abb.span_kind")
    )
    if isinstance(explicit, str) and explicit.strip().upper() in _ALLOWED_OTEL_SPAN_OPERATIONS:
        return explicit.strip().upper()

    if any(k in attrs for k in ("gen_ai.tool.name", "tool.name")) or raw_span.get("tool_id"):
        return "TOOL"
    if any(k in attrs for k in ("abb.input.source_id", "retrieval.document.id")) or raw_span.get("input_source_id"):
        return "RETRIEVER"
    if any(k in attrs for k in ("gen_ai.agent.id", "abb.agent_instance_id")) or raw_span.get("agent_instance_id"):
        return "AGENT"
    return "CHAIN"


def _infer_operation(
    span_kind: str,
    raw_span: Mapping[str, Any],
    attrs: Mapping[str, Any],
) -> str:
    for candidate in (
        raw_span.get("operation"),
        attrs.get("abb.operation"),
        attrs.get("gen_ai.operation.name"),
        raw_span.get("name"),
    ):
        if isinstance(candidate, str):
            normalized = candidate.strip().lower().replace(".", "_").replace("-", "_")
            if normalized in _ALLOWED_OTEL_SPAN_OPERATIONS.get(span_kind, set()):
                return normalized

    has_parent_agent = bool(
        raw_span.get("parent_agent_id") or attrs.get("abb.parent_agent_id")
    )
    if span_kind == "CHAIN":
        return "task_delegated" if has_parent_agent else "task_created"
    if span_kind == "AGENT":
        return "agent_spawned" if has_parent_agent else "agent_started"
    if span_kind == "RETRIEVER":
        return "input_ingested"
    if span_kind == "TOOL":
        return "tool_execution"
    return "task_created"


def _normalize_optional_parent_span_id(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or set(cleaned) == {"0"}:
        return None
    return cleaned


def extract_safe_otel_span_payload(
    raw_span: Mapping[str, Any],
    *,
    resource_attributes: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Sanitize a raw OTel/OpenInference span dictionary before normalization or spooling.

    Only explicitly allowlisted structural fields are extracted. All unknown attribute
    values are unconditionally dropped so raw prompts, completions, credentials, headers,
    or tool outputs cannot enter the pipeline under unexpected attribute keys.
    """
    raw_attrs = flatten_otel_attributes(raw_span.get("attributes"))
    merged_attrs: dict[str, Any] = {}
    if resource_attributes:
        merged_attrs.update(flatten_otel_attributes(resource_attributes))
    merged_attrs.update(raw_attrs)

    span_kind = _infer_span_kind(raw_span, merged_attrs)
    operation = _infer_operation(span_kind, raw_span, merged_attrs)
    trace_id = raw_span.get("trace_id") or raw_span.get("traceId")
    span_id = raw_span.get("span_id") or raw_span.get("spanId")
    parent_span_id = _normalize_optional_parent_span_id(
        raw_span.get("parent_span_id") or raw_span.get("parentSpanId")
    )

    sanitized: dict[str, Any] = {
        "span_kind": span_kind,
        "operation": operation,
        "trace_id": trace_id,
        "span_id": span_id,
    }
    if parent_span_id is not None:
        sanitized["parent_span_id"] = parent_span_id

    # Copy top-level structural fields if already extracted on raw_span
    for payload_field in set(_RAW_OTEL_ATTRIBUTE_TO_PAYLOAD_FIELD.values()):
        if payload_field in raw_span and raw_span[payload_field] is not None:
            if payload_field in _LIST_PAYLOAD_FIELDS:
                sanitized[payload_field] = _coerce_string_list(raw_span[payload_field])
            else:
                sanitized[payload_field] = raw_span[payload_field]

    unmapped_safe_keys: list[str] = []
    for attr_key, attr_val in merged_attrs.items():
        if not isinstance(attr_key, str) or attr_val is None:
            continue
        target_field = _RAW_OTEL_ATTRIBUTE_TO_PAYLOAD_FIELD.get(attr_key)
        if target_field is not None:
            if target_field not in sanitized:
                if target_field in _LIST_PAYLOAD_FIELDS:
                    sanitized[target_field] = _coerce_string_list(attr_val)
                else:
                    sanitized[target_field] = attr_val
        elif attr_key in _SAFE_UNMAPPED_OTEL_ATTRIBUTE_KEYS:
            unmapped_safe_keys.append(attr_key)
        # All other attribute keys and their values are intentionally dropped.

    if "unmapped_attribute_keys" in raw_span and isinstance(raw_span["unmapped_attribute_keys"], list):
        for k in raw_span["unmapped_attribute_keys"]:
            if isinstance(k, str) and k not in unmapped_safe_keys:
                unmapped_safe_keys.append(k)

    if unmapped_safe_keys:
        sanitized["unmapped_attribute_keys"] = sorted(set(unmapped_safe_keys))[:32]
    return sanitized


class OtelOpenInferenceSpanPayload(BaseModel):
    """Sanitized OpenTelemetry / OpenInference span payload for canonical normalization.

    Never accepts raw prompt text, completions, tool parameters/outputs, or credentials.
    All string fields are validated against strict structural token patterns.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    span_kind: Literal["AGENT", "TOOL", "CHAIN", "RETRIEVER"]
    operation: Literal[
        "task_created",
        "task_delegated",
        "agent_started",
        "agent_spawned",
        "input_ingested",
        "input_consumed",
        "tool_requested",
        "tool_execution",
    ]
    trace_id: Identifier
    span_id: Identifier
    parent_span_id: Optional[Identifier] = None

    run_id: Identifier
    task_id: Optional[Identifier] = None
    session_ref: Optional[Identifier] = None

    agent_definition_id: Optional[Identifier] = None
    agent_instance_id: Optional[Identifier] = None
    parent_agent_id: Optional[Identifier] = None
    human_principal_id: Optional[Identifier] = None

    goal_id: Optional[Identifier] = None
    goal_class: Optional[Identifier] = None
    declared_action_class: Optional[Identifier] = None

    tool_id: Optional[Identifier] = None
    tool_call_id: Optional[Identifier] = None
    mcp_server_id: Optional[Identifier] = None

    input_source_id: Optional[Identifier] = None
    input_source_type: Optional[Identifier] = None
    input_trust_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    input_classification: Optional[TrustClassification] = None
    content_hash: Optional[Identifier] = None
    input_consumed_by_agent: bool = False

    identity_id: Optional[Identifier] = None
    identity_type: Identifier = "service_account"

    authority_grant_id: Optional[Identifier] = None
    authority_issuer_id: Optional[Identifier] = None
    authority_capability_ids: list[Identifier] = Field(default_factory=list, max_length=32)
    authority_allowed_actions: list[Identifier] = Field(default_factory=list, max_length=32)
    authority_resource_scopes: list[Identifier] = Field(default_factory=list, max_length=32)

    action_id: Optional[Identifier] = None
    action_verb: Optional[Identifier] = None
    resource_id: Optional[Identifier] = None
    resource_type: Optional[Identifier] = None
    risk_class: Optional[Identifier] = None

    unmapped_attribute_keys: list[Identifier] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def validate_span_requirements_and_privacy(self) -> "OtelOpenInferenceSpanPayload":
        allowed_ops = _ALLOWED_OTEL_SPAN_OPERATIONS.get(self.span_kind, set())
        if self.operation not in allowed_ops:
            raise ValueError(
                f"operation '{self.operation}' is not valid for span_kind '{self.span_kind}'"
            )

        structural_fields: tuple[tuple[str, Optional[str]], ...] = (
            ("trace_id", self.trace_id),
            ("span_id", self.span_id),
            ("parent_span_id", self.parent_span_id),
            ("run_id", self.run_id),
            ("task_id", self.task_id),
            ("session_ref", self.session_ref),
            ("agent_definition_id", self.agent_definition_id),
            ("agent_instance_id", self.agent_instance_id),
            ("parent_agent_id", self.parent_agent_id),
            ("human_principal_id", self.human_principal_id),
            ("goal_id", self.goal_id),
            ("goal_class", self.goal_class),
            ("declared_action_class", self.declared_action_class),
            ("tool_id", self.tool_id),
            ("tool_call_id", self.tool_call_id),
            ("mcp_server_id", self.mcp_server_id),
            ("input_source_id", self.input_source_id),
            ("input_source_type", self.input_source_type),
            ("identity_id", self.identity_id),
            ("identity_type", self.identity_type),
            ("authority_grant_id", self.authority_grant_id),
            ("authority_issuer_id", self.authority_issuer_id),
            ("action_id", self.action_id),
            ("action_verb", self.action_verb),
            ("resource_id", self.resource_id),
            ("resource_type", self.resource_type),
            ("risk_class", self.risk_class),
        )
        for field_name, val in structural_fields:
            if val is not None:
                _validate_safe_structural_token(field_name, val)

        for list_field_name, items in (
            ("authority_capability_ids", self.authority_capability_ids),
            ("authority_allowed_actions", self.authority_allowed_actions),
            ("authority_resource_scopes", self.authority_resource_scopes),
        ):
            for item in items:
                _validate_safe_structural_token(list_field_name, item)

        if self.content_hash is not None and not _SAFE_SHA256_HASH_RE.match(self.content_hash):
            raise ValueError("content_hash must be a 64-character hex SHA-256 digest")

        for key in self.unmapped_attribute_keys:
            if key not in _SAFE_UNMAPPED_OTEL_ATTRIBUTE_KEYS:
                raise ValueError(
                    f"attribute key '{key}' is not in the allowlisted OTel/OpenInference metadata keys"
                )

        if self.operation in {"task_delegated", "agent_spawned"}:
            if not self.agent_instance_id or not self.parent_agent_id:
                raise ValueError(
                    f"{self.operation} requires both agent_instance_id and parent_agent_id"
                )

        if self.operation == "agent_started" and not self.agent_instance_id:
            raise ValueError("agent_started requires agent_instance_id")

        if self.operation in {"input_ingested", "input_consumed"}:
            if (
                not self.input_source_id
                or not self.input_source_type
                or self.input_trust_score is None
                or self.input_classification is None
            ):
                raise ValueError(
                    f"{self.operation} requires input_source_id, input_source_type, "
                    "input_trust_score, and input_classification"
                )
            if self.operation == "input_consumed" and not self.agent_instance_id:
                raise ValueError("input_consumed requires agent_instance_id")

        if self.span_kind == "TOOL":
            if not self.tool_id:
                raise ValueError("TOOL span requires tool_id")

        return self


def _parse_span_timestamp(raw_span: Mapping[str, Any], default_ts: Optional[datetime] = None) -> datetime:
    raw_ts = raw_span.get("timestamp") or raw_span.get("start_time")
    if isinstance(raw_ts, datetime):
        if raw_ts.tzinfo is None or raw_ts.utcoffset() is None:
            return raw_ts.replace(tzinfo=timezone.utc)
        return raw_ts
    if isinstance(raw_ts, str) and raw_ts.strip():
        cleaned = raw_ts.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        parsed = datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timestamp must include a timezone offset")
        return parsed

    nano_val = raw_span.get("startTimeUnixNano") or raw_span.get("start_time_unix_nano")
    if nano_val is not None:
        nanos = int(nano_val)
        return datetime.fromtimestamp(nanos / 1_000_000_000, tz=timezone.utc)

    if default_ts is not None:
        return default_ts
    return datetime.now(timezone.utc)


def sanitize_otel_ingest_request(
    raw_body: Mapping[str, Any],
    *,
    max_spans: int = 64,
) -> list[SourceEventEnvelope]:
    """Parse and sanitize an OTLP JSON export or OpenInference span batch into SourceEventEnvelopes.

    Runs strict allowlist extraction and `OtelOpenInferenceSpanPayload` validation BEFORE
    returning envelopes, guaranteeing that raw prompts, completions, credentials, headers,
    and unmapped attributes are stripped before durable spooling or downstream transport.
    """
    if not isinstance(raw_body, Mapping):
        raise ValueError("request body must be a JSON object")

    raw_span_entries: list[tuple[Mapping[str, Any], dict[str, Any]]] = []

    # Case 1: Standard OTLP JSON ExportTraceServiceRequest (`resourceSpans`)
    if "resourceSpans" in raw_body:
        resource_spans_list = raw_body.get("resourceSpans")
        if not isinstance(resource_spans_list, list) or not resource_spans_list:
            raise ValueError("resourceSpans must be a non-empty list")
        for rs in resource_spans_list:
            if not isinstance(rs, Mapping):
                continue
            resource_obj = rs.get("resource")
            res_attrs = (
                flatten_otel_attributes(resource_obj.get("attributes"))
                if isinstance(resource_obj, Mapping)
                else {}
            )
            scope_spans_list = rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []
            if not isinstance(scope_spans_list, list):
                continue
            for ss in scope_spans_list:
                if not isinstance(ss, Mapping):
                    continue
                spans = ss.get("spans") or []
                if not isinstance(spans, list):
                    continue
                for sp in spans:
                    if isinstance(sp, Mapping):
                        raw_span_entries.append((sp, res_attrs))

    # Case 2: OpenInference / OTel batch (`{"spans": [...], "resource_attributes": {...}}`)
    elif "spans" in raw_body:
        spans_list = raw_body.get("spans")
        if not isinstance(spans_list, list) or not spans_list:
            raise ValueError("spans must be a non-empty list")
        top_res_attrs = flatten_otel_attributes(raw_body.get("resource_attributes"))
        if isinstance(raw_body.get("run_id"), str) and "abb.run_id" not in top_res_attrs:
            top_res_attrs["abb.run_id"] = raw_body["run_id"]
        for sp in spans_list:
            if not isinstance(sp, Mapping):
                raise ValueError("each entry in spans must be a JSON object")
            raw_span_entries.append((sp, top_res_attrs))

    # Case 3: Single OpenInference / OTel span object
    elif any(k in raw_body for k in ("trace_id", "traceId", "span_id", "spanId")):
        raw_span_entries.append((raw_body, {}))
    else:
        raise ValueError(
            "expected OTLP 'resourceSpans', OpenInference 'spans' list, or a single span object"
        )

    if not raw_span_entries:
        raise ValueError("no valid spans found in request")

    if len(raw_span_entries) > max_spans:
        raise PermissionError(f"batch exceeds max_spans limit of {max_spans}")

    envelopes: list[SourceEventEnvelope] = []
    seen_event_ids: set[str] = set()
    for raw_span, res_attrs in raw_span_entries:
        sanitized_dict = extract_safe_otel_span_payload(raw_span, resource_attributes=res_attrs)
        validated_payload = OtelOpenInferenceSpanPayload.model_validate(sanitized_dict)
        span_ts = _parse_span_timestamp(raw_span)
        raw_source_id = raw_span.get("source_event_id")
        if isinstance(raw_source_id, str) and raw_source_id.strip():
            _validate_safe_structural_token("source_event_id", raw_source_id.strip())
            source_event_id = raw_source_id.strip()
        else:
            source_event_id = f"otel_{validated_payload.trace_id}_{validated_payload.span_id}"

        bounded_id = source_event_id[:256]
        if bounded_id in seen_event_ids:
            continue
        seen_event_ids.add(bounded_id)

        envelope = SourceEventEnvelope(
            envelope_version="0.1",
            source_type=SourceType.OTEL_OPENINFERENCE,
            source_event_id=bounded_id,
            timestamp=span_ts,
            payload=validated_payload.model_dump(exclude_none=True),
        )
        envelopes.append(envelope)

    return envelopes
