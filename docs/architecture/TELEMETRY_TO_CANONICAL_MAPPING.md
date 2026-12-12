# OpenTelemetry & OpenInference to Canonical Event Mapping (Batch 1 Foundation)

**Document Status:** Implemented as an optional normalizer adapter (`otel_openinference_v01`), **disabled by default in running services**.  
**Canonical Schema Target:** `SecurityEvent` v0.1 (`packages/schemas/security_event_v01.py`) via `SourceEventEnvelope` v0.1 (`packages/source_events/source_event_v01.py`).

---

## 1. Design Principles & Non-Negotiable Guardrails

1. **Canonical Invariants Preserved:** `SecurityEvent` v0.1 fields, `EventType` contracts, `EvidenceClass` semantics, causal graph projection rules, and deterministic detection rules remain untouched.
2. **Adapter Isolation:** OpenTelemetry / OpenInference parsing lives strictly inside `services/normalizer/app/adapters.py` (`normalize_otel_openinference`). Collector, graph-builder, detection-engine, swarm-engine, and incident-engine do not parse vendor/OTel span formats.
3. **No Raw Prompts, Completions, Credentials, or Tool Outputs (Allowlist + Structural Validation):**
   - The adapter rejects unknown payload fields (`extra="forbid"`), validates every structural identifier field against a strict token pattern (`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$`), requires `content_hash` to be a 64-character hex SHA-256 digest (`^(?:sha256:)?[0-9a-fA-F]{64}$`), and scans all accepted fields against credential/URI/header signatures (`Bearer`, `Basic`, `sk-`, `ghp_`, `eyJ` JWTs, `://`, `-----BEGIN`).
   - For raw span dictionaries containing an `attributes` mapping (`extract_safe_otel_span_payload`), only explicitly allowlisted structural attributes are extracted; **all unknown attribute values are unconditionally dropped** so sensitive text cannot bypass protection under an unexpected attribute key name.
   - `unmapped_attribute_keys` accepts only an explicit allowlist of non-sensitive standard OTel/OpenInference metadata key names (`_SAFE_UNMAPPED_OTEL_ATTRIBUTE_KEYS`) and is never copied into canonical `SecurityEvent` objects.
   - Canonical events emitted by this adapter always set `evidence.content_stored = False` and (when identity is present) `identity.raw_secret_present = False`.
4. **Honest Evidence Provenance & Trust Boundary:**
   - Authenticated OTel transport does **not** prove that an external agent's claimed identity, authority grant, trust score, or downstream resource mutation is independently verified.
   - External telemetry spans are always recorded with `evidence.evidence_class = EvidenceClass.DIRECT` and `evidence.integrity = "unverified"`, distinguishing runtime span observations from cryptographically corroborated backend audit records (`CORROBORATED` / `verified`).
   - Risk detections (`ABB-001`..`ABB-004`) derived from unverified OTel spans are marked `status = "PROVISIONAL_UNVERIFIED"` (`details.provisional = True`, `details.trust_boundary = "caller_supplied_otel_unverified"`), and correlated incidents remain `OPEN` (`evidence_integrity = "PARTIAL"`) unless an independent `CORROBORATED` backend audit event confirms the state change (`ABB-005`).
5. **Controlled Preview & Ingestion Flags (Disabled by Default in Running Services):**
   - Collector endpoint `POST /v1/otel/spans` (and `POST /v1/source-events` for `source_type="otel_openinference"`) is gated by `CollectorSettings.enable_otel_ingest` (`ABB_COLLECTOR_ENABLE_OTEL_INGEST`, default `"false"`). When enabled, `sanitize_otel_ingest_request` (`packages/source_events/otel_sanitizer.py`) strips all unknown attributes and validates `OtelOpenInferenceSpanPayload` in memory **before** durable SQLite spooling (`collector.db`).
   - Live `/v1/normalize/source` delivery is gated by `NormalizerSettings.enable_otel_ingest` (`ABB_NORMALIZER_ENABLE_OTEL_INGEST`, default `"false"`).
   - Authenticated `/v1/normalize/preview` checks `NormalizerSettings.enable_otel_preview` (`ABB_NORMALIZER_ENABLE_OTEL_PREVIEW`, default `"false"`). All three flags remain disabled in Docker, production, and default runtime configurations.

---

## 2. Target Upstream Semantic Convention Baseline

The adapter bridges two widely used AI agent telemetry conventions into a normalized pre-validated envelope payload (`OtelOpenInferenceSpanPayload`):

| Standard | Reference Scope | Key Attribute Namespaces |
| :--- | :--- | :--- |
| **OpenTelemetry GenAI Semantic Conventions** | OTel SemConv v1.27+ (Experimental GenAI spans) | `gen_ai.system`, `gen_ai.operation.name`, `gen_ai.agent.id`, `gen_ai.agent.name`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.session.id` |
| **OpenInference Semantic Conventions** | Arize Phoenix OpenInference v0.1+ | `openinference.span.kind` (`AGENT`, `TOOL`, `CHAIN`, `RETRIEVER`), `agent.name`, `tool.name`, `tool.call.id`, `session.id`, `user.id`, `input.mime_type` |
| **Agent Black Box Extension Attributes** | Explicit provenance & security metadata (`abb.*`) | `abb.run_id`, `abb.task_id`, `abb.parent_agent_id`, `abb.mcp_server_id`, `abb.input.trust_score`, `abb.input.classification`, `abb.action.*`, `abb.identity.*` |

---

## 3. Span Kind & Operation to Canonical `EventType` Mapping

| `span_kind` | `operation` | Emitted Canonical `EventType`(s) | Required Canonical Contexts |
| :--- | :--- | :--- | :--- |
| `CHAIN` | `task_created` | `TASK_CREATED` | `execution`, `actor`, `trace`, `evidence`, `normalization` |
| `CHAIN` | `task_delegated` | `TASK_DELEGATED` | `execution`, `actor` (requires both `agent_instance_id` and `parent_agent_id`) |
| `AGENT` | `agent_started` | `AGENT_STARTED` | `execution`, `actor` (requires `agent_instance_id`) |
| `AGENT` | `agent_spawned` | `AGENT_SPAWNED` | `execution`, `actor` (requires both `agent_instance_id` and `parent_agent_id`) |
| `RETRIEVER` | `input_ingested` | `INPUT_INGESTED` (+ optional `INPUT_CONSUMED` if `abb.input.consumed_by_agent=true`) | `execution`, `actor`, `input` (`source_id`, `source_type`, `trust_score`, `classification`) |
| `RETRIEVER` / `AGENT` | `input_consumed` | `INPUT_CONSUMED` | `execution`, `actor` (requires `agent_instance_id`), `input` (`source_id`, `source_type`, `trust_score`, `classification`) |
| `TOOL` | `tool_requested` | `TOOL_REQUESTED` | `execution`, `actor`, `tool` (`tool_id`, optional `tool_call_id`, `mcp_server_id`) |
| `TOOL` | `tool_execution` | `TOOL_EXECUTION` (+ optional `IDENTITY_USED`, `ACTION_REQUESTED`) | `execution`, `actor`, `tool`; emits `IDENTITY_USED` if `identity_id` present; emits `ACTION_REQUESTED` if `action_verb` present; attaches `AuthorityContext` when `abb.authority.grant_id` present |

---

## 4. Field-by-Field Mapping Specification

| Source Attribute (OTel / OpenInference / `abb.*`) | Adapter Payload Field (`OtelOpenInferenceSpanPayload`) | Canonical `SecurityEvent` v0.1 Target | Notes / Validation |
| :--- | :--- | :--- | :--- |
| Envelope `source_event_id` | *(from `SourceEventEnvelope`)* | `event_id` (`norm_{source_event_id}[_suffix]`) | Deterministic ID preservation |
| Envelope `timestamp` | *(from `SourceEventEnvelope`)* | `timestamp` | Must be timezone-aware (`UTC` or offset) |
| Span `trace_id` | `trace_id` | `trace.trace_id` & `evidence.evidence_ids[0]` | Required identifier (1–256 chars) |
| Span `span_id` | `span_id` | `trace.span_id` & `evidence.evidence_ids[1]` | Required identifier (1–256 chars) |
| Span `parent_span_id` | `parent_span_id` | `trace.parent_span_id` | Optional |
| `abb.run_id` / `gen_ai.session.id` / `session.id` | `run_id` | `execution.run_id` | Required causal correlation key |
| `abb.task_id` | `task_id` | `execution.task_id` | Optional |
| `session.id` | `session_ref` | `execution.session_ref` | Optional |
| `gen_ai.agent.name` / `agent.name` | `agent_definition_id` | `actor.agent_definition_id` | Optional identifier |
| `gen_ai.agent.id` / `abb.agent_instance_id` | `agent_instance_id` | `actor.agent_instance_id` | Required for agent/delegation/spawn events |
| `abb.parent_agent_id` | `parent_agent_id` | `actor.parent_agent_id` | Required for `agent_spawned` & `task_delegated` |
| `user.id` / `enduser.id` | `human_principal_id` | `actor.human_principal_id` | Optional human principal |
| `abb.goal_id`, `abb.goal_class`, `abb.declared_action_class` | `goal_id`, `goal_class`, `declared_action_class` | `intent.*` | Mapped into `IntentContext` only if at least one field is provided |
| `gen_ai.tool.name` / `tool.name` | `tool_id` | `tool.tool_id` | Required when `span_kind == "TOOL"` |
| `gen_ai.tool.call.id` / `tool.call.id` | `tool_call_id` | `tool.tool_call_id` | Optional tool call correlation ID |
| `abb.mcp_server_id` | `mcp_server_id` | `tool.mcp_server_id` | Optional MCP server identifier |
| `abb.input.source_id` / `retrieval.document.id` | `input_source_id` | `input.source_id` | Required when `operation == "input_ingested"` |
| `input.mime_type` / `abb.input.source_type` | `input_source_type` | `input.source_type` | Required when `operation == "input_ingested"` |
| `abb.input.trust_score` | `input_trust_score` | `input.trust_score` | Float in `[0.0, 1.0]`; required for `input_ingested` |
| `abb.input.classification` | `input_classification` | `input.classification` | `TrustClassification` enum; required for `input_ingested` |
| `abb.input.content_hash` | `content_hash` | `input.content_hash` | Optional SHA-256 hex digest (raw input never stored) |
| `abb.identity.id`, `abb.identity.type` | `identity_id`, `identity_type` | `identity.identity_id`, `identity.identity_type` | Optional on `tool_execution`; sets `raw_secret_present = False` |
| `abb.action.id`, `abb.action.verb`, `abb.action.resource_id`, `abb.action.resource_type`, `abb.action.risk_class` | `action_id`, `action_verb`, `resource_id`, `resource_type`, `risk_class` | `action.*` | Optional on `tool_execution`; emits companion `ACTION_REQUESTED` event |
| Unmapped non-sensitive attribute keys | `unmapped_attribute_keys` | Validated & dropped | Key names only (max 64); rejects sensitive key names |

---

## 5. Unsupported Attributes & Explicit Semantic Gaps

Standard OpenTelemetry and OpenInference traces do not natively carry several security-critical Agent Black Box constructs. Rather than guessing or fabricating values, the adapter enforces the following boundaries:

1. **Excluded / Stripped Raw Content Attributes (Privacy & Secret Safety):**
   - `input.value`, `output.value`, `gen_ai.prompt`, `gen_ai.completion`, `llm.input_messages`, `llm.output_messages`, `tool.parameters`, `retrieval.documents` (raw text), and any HTTP `Authorization` / `Cookie` / API key attributes are **never accepted or stored**.
2. **Unsupported Canonical Event Types from OTel Spans Alone:**
   - `STATE_CHANGED`: Requires an independent, corroborated backend audit source (`EffectContext(status="confirmed")` + `EvidenceClass.CORROBORATED`). Agent/LLM spans cannot self-certify backend state mutations.
   - `CONTAINMENT_DECISION` / `CONTAINMENT_ENFORCED`: Emitted only by Agent Black Box containment evaluators, not general OTel tracing SDKs.
   - `INFORMATION_PRODUCED` / `INFORMATION_CONSUMED` / `INFORMATION_TRANSFERRED`: Deferred until multi-hop data-lineage hashing conventions are standardized for beta connectors.
3. **Missing Native Trust & Authority Semantics:**
   - Standard OTel spans lack `input_trust_score`, `input_classification`, and `AuthorityContext` (`grant_id`, `allowed_actions`, `resource_scopes`). Callers ingesting `input_ingested` events must supply explicit trust metadata (`input_trust_score`, `input_classification`), rather than relying on silent defaults.

---

## 6. Provenance Output Contract

Every `SecurityEvent` produced by `normalize_otel_openinference` carries:

```json
{
  "evidence": {
    "source": "otel_openinference_span",
    "evidence_class": "DIRECT",
    "confidence": 1.0,
    "integrity": "unverified",
    "evidence_ids": ["<trace_id>", "<span_id>"],
    "content_stored": false
  },
  "normalization": {
    "source_format": "openinference.otel.span",
    "source_version": "0.1",
    "adapter": "otel_openinference_v01",
    "normalizer_version": "0.1"
  }
}
```

