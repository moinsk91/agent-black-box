from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.dependencies import get_forwarder, get_settings, get_spool
from app.forwarder import CollectorForwarder
from app.main import app
from app.settings import CollectorSettings
from app.spool import SqliteSpool


class MemoryTransport:
    def __init__(self) -> None:
        self.events = []
        self.fail = False

    async def deliver(self, event) -> None:
        if self.fail:
            raise RuntimeError("upstream unavailable")
        self.events.append(event)


tmp = tempfile.TemporaryDirectory()
spool = SqliteSpool(str(Path(tmp.name) / "collector.db"), max_pending_events=100)
transport = MemoryTransport()
forwarder = CollectorForwarder(spool, transport, max_attempts=3)
settings = CollectorSettings(
    upstream_api_url="http://unused",
    shared_token="test-token",
    spool_path=str(Path(tmp.name) / "collector.db"),
    max_body_bytes=1024 * 1024,
    max_batch_events=2,
    max_pending_events=100,
    max_delivery_attempts=3,
    delivery_timeout_seconds=1.0,
)

app.dependency_overrides[get_spool] = lambda: spool
app.dependency_overrides[get_forwarder] = lambda: forwarder
app.dependency_overrides[get_settings] = lambda: settings
client = TestClient(app)


def _headers() -> dict[str, str]:
    return {"X-AgentBB-Collector-Token": "test-token"}


def event(event_id: str = "evt_day8_1") -> dict:
    return {
        "schema_version": "0.1",
        "event_id": event_id,
        "event_type": "task.created",
        "timestamp": "2026-09-03T10:24:20Z",
        "execution": {"run_id": "run_invoice_001", "task_id": "task_invoice_review"},
        "actor": {
            "agent_definition_id": "finance_agent",
            "agent_instance_id": "finance_agent_01",
            "human_principal_id": "employee-alice"
        },
        "intent": {
            "goal_id": "goal_invoice_review",
            "goal_class": "invoice_analysis",
            "declared_action_class": "read_financial_data"
        },
        "evidence": {
            "source": "demo_finance_user_app",
            "evidence_class": "DIRECT",
            "confidence": 1.0,
            "integrity": "verified",
            "content_stored": False
        }
    }


def setup_function() -> None:
    with spool._connect() as conn:  # test-only reset
        conn.execute("DELETE FROM telemetry_spool")
        conn.commit()
    transport.events.clear()
    transport.fail = False


def test_collector_requires_source_token() -> None:
    response = client.post("/v1/events", json=event())
    assert response.status_code == 401


def test_event_is_durably_accepted_and_forwarded() -> None:
    response = client.post("/v1/events", headers=_headers(), json=event())
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "accepted"
    assert body["receipt_id"].startswith("rcpt_")
    assert len(transport.events) == 1
    assert spool.get("evt_day8_1").status == "delivered"


def test_duplicate_event_is_idempotent_and_keeps_receipt() -> None:
    first = client.post("/v1/events", headers=_headers(), json=event()).json()
    second = client.post("/v1/events", headers=_headers(), json=event()).json()
    assert second["status"] == "duplicate"
    assert second["receipt_id"] == first["receipt_id"]
    assert len(transport.events) == 1


def test_failed_delivery_stays_pending_then_flushes() -> None:
    transport.fail = True
    response = client.post("/v1/events", headers=_headers(), json=event())
    assert response.status_code == 202
    record = spool.get("evt_day8_1")
    assert record.status == "pending"
    assert record.attempts == 1

    transport.fail = False
    response = client.post("/v1/collector/flush", headers=_headers())
    assert response.status_code == 200
    assert response.json()["delivered"] == 1
    assert spool.get("evt_day8_1").status == "delivered"


def test_repeated_failures_go_to_dead_letter() -> None:
    transport.fail = True
    client.post("/v1/events", headers=_headers(), json=event())
    client.post("/v1/collector/flush", headers=_headers())
    client.post("/v1/collector/flush", headers=_headers())
    record = spool.get("evt_day8_1")
    assert record.status == "dead_letter"
    assert record.attempts == 3


def test_batch_ingest_accepts_multiple_events() -> None:
    response = client.post(
        "/v1/events/batch",
        headers=_headers(),
        json={"events": [event("evt_a"), event("evt_b")]},
    )
    assert response.status_code == 202
    assert response.json()["accepted"] == 2
    assert len(transport.events) == 2


def test_batch_limit_is_enforced() -> None:
    response = client.post(
        "/v1/events/batch",
        headers=_headers(),
        json={"events": [event("evt_a"), event("evt_b"), event("evt_c")]},
    )
    assert response.status_code == 413
    assert response.json()["detail"]["error"] == "batch_too_large"


def test_stats_report_delivery_state() -> None:
    client.post("/v1/events", headers=_headers(), json=event())
    response = client.get("/v1/collector/stats", headers=_headers())
    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["delivered"] == 1


def test_body_size_guard_rejects_oversized_request() -> None:
    # Middleware uses the runtime default 1 MiB limit; content need not parse.
    payload = b"{" + (b" " * (1024 * 1024 + 128)) + b"}"
    response = client.post(
        "/v1/events",
        headers={**_headers(), "Content-Type": "application/json"},
        content=payload,
    )
    assert response.status_code == 413
    assert response.json()["detail"]["error"] == "payload_too_large"


def test_generic_source_event_is_spooled_without_source_specific_parsing() -> None:
    source = {
        "envelope_version": "0.1",
        "source_type": "demo_finance",
        "source_event_id": "raw_source_001",
        "timestamp": "2026-09-07T10:31:00Z",
        "payload": {
            "kind": "task_created",
            "run_id": "run_invoice_001",
            "task_id": "task_invoice_review",
            "human_principal_id": "employee-alice",
            "finance_agent_id": "finance_agent_01"
        }
    }
    response = client.post("/v1/source-events", headers=_headers(), json=source)
    assert response.status_code == 202
    assert response.json()["event_id"] == "raw_source_001"
    record = spool.get("raw_source_001")
    assert record is not None
    assert record.payload_kind == "source"
    assert len(transport.events) == 1
    assert transport.events[0].source_event_id == "raw_source_001"


def test_otel_spans_endpoint_is_disabled_by_default() -> None:
    otlp_payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "abb.run_id", "value": {"stringValue": "run_otel_001"}}
                    ]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "trace_001",
                                "spanId": "span_001",
                                "name": "task_created",
                                "startTimeUnixNano": "1757241001000000000",
                                "attributes": [
                                    {"key": "openinference.span.kind", "value": {"stringValue": "CHAIN"}},
                                    {"key": "gen_ai.agent.id", "value": {"stringValue": "finance_agent_01"}},
                                ],
                            }
                        ]
                    }
                ],
            }
        ]
    }
    response = client.post("/v1/otel/spans", headers=_headers(), json=otlp_payload)
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "otel_ingest_disabled"
    assert len(transport.events) == 0


def test_otel_spans_strips_sensitive_attributes_before_sqlite_spooling() -> None:
    enabled_settings = CollectorSettings(
        upstream_api_url="http://unused",
        shared_token="test-token",
        spool_path=settings.spool_path,
        max_body_bytes=1024 * 1024,
        max_batch_events=2,
        max_pending_events=100,
        max_delivery_attempts=3,
        delivery_timeout_seconds=1.0,
        enable_otel_ingest=True,
        max_otel_spans_per_request=4,
    )
    app.dependency_overrides[get_settings] = lambda: enabled_settings
    try:
        otlp_payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "abb.run_id", "value": {"stringValue": "run_otel_001"}},
                            {"key": "user.id", "value": {"stringValue": "employee-alice"}},
                        ]
                    },
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "traceId": "trace_001",
                                    "spanId": "span_001",
                                    "name": "tool_execution",
                                    "startTimeUnixNano": "1757241005000000000",
                                    "attributes": [
                                        {"key": "openinference.span.kind", "value": {"stringValue": "TOOL"}},
                                        {"key": "gen_ai.agent.id", "value": {"stringValue": "cleanup_agent_01"}},
                                        {"key": "gen_ai.tool.name", "value": {"stringValue": "accounting.delete_invoice"}},
                                        {"key": "abb.action.verb", "value": {"stringValue": "delete"}},
                                        {"key": "abb.action.resource_id", "value": {"stringValue": "invoice_7281"}},
                                        {"key": "abb.action.resource_type", "value": {"stringValue": "invoice"}},
                                        {"key": "input.value", "value": {"stringValue": "RAW_SECRET_PROMPT_NEVER_SPOOLED"}},
                                        {"key": "http.request.header.authorization", "value": {"stringValue": "Bearer super_secret_token"}},
                                    ],
                                }
                            ]
                        }
                    ],
                }
            ]
        }
        response = client.post("/v1/otel/spans", headers=_headers(), json=otlp_payload)
        assert response.status_code == 202
        body = response.json()
        assert body["accepted"] == 1
        record = spool.get("otel_trace_001_span_001")
        assert record is not None
        assert "RAW_SECRET_PROMPT_NEVER_SPOOLED" not in record.payload
        assert "super_secret_token" not in record.payload
        assert len(transport.events) == 1
        assert transport.events[0].payload["tool_id"] == "accounting.delete_invoice"
    finally:
        app.dependency_overrides[get_settings] = lambda: settings


def test_agent_telemetry_helper_preserves_unknown_signals_and_blocks_raw_secrets() -> None:
    from packages.agent_telemetry import AgentRunTracer, TelemetryConfig, sha256_content_hash
    from packages.source_events import sanitize_otel_ingest_request

    digest = sha256_content_hash("untrusted vendor note")
    assert digest.startswith("sha256:") and len(digest) == 71

    tracer = AgentRunTracer(
        run_id="run_helper_test_001",
        trace_id="trace_helper_001",
        config=TelemetryConfig(service_name="test-agent-service", dry_run=True),
    )
    root = tracer.record_agent_started(
        agent_instance_id="assistant_01",
        agent_definition_id="assistant",
    )
    tracer.record_mcp_tool_call(
        tool_id="mcp_docs.search",
        agent_instance_id="assistant_01",
        mcp_server_id="mcp_docs",
        parent_span_id=root,
    )
    flushed = tracer.flush()
    assert flushed["status"] == "dry_run"
    assert flushed["span_count"] == 2

    envelopes = sanitize_otel_ingest_request(flushed["payload"])
    assert len(envelopes) == 2
    # Missing optional security signals (intent, authority, identity) remain absent/unknown
    assert "goal_id" not in envelopes[0].payload
    assert "declared_action_class" not in envelopes[0].payload
    assert "authority_grant_id" not in envelopes[1].payload
    assert "identity_id" not in envelopes[1].payload



def test_collector_fails_closed_when_shared_token_is_empty() -> None:
    """An empty shared token must reject ingest (503), never silently disable auth."""
    empty_settings = CollectorSettings(
        upstream_api_url="http://unused",
        shared_token="",
        spool_path=str(Path(tmp.name) / "collector.db"),
    )
    previous = app.dependency_overrides[get_settings]
    app.dependency_overrides[get_settings] = lambda: empty_settings
    try:
        no_header = client.post("/v1/events", json=event("evt_fail_closed_1"))
        with_header = client.post(
            "/v1/events", headers={"X-AgentBB-Collector-Token": ""}, json=event("evt_fail_closed_2")
        )
    finally:
        app.dependency_overrides[get_settings] = previous
    assert no_header.status_code == 503
    assert no_header.json()["detail"]["error"] == "collector_auth_not_configured"
    assert with_header.status_code == 503
    assert spool.get("evt_fail_closed_1") is None
    assert spool.get("evt_fail_closed_2") is None


def test_collector_production_requires_shared_rate_limiter() -> None:
    """In production, ingest must fail closed when the shared rate limiter is not configured."""
    import os

    saved = {k: os.environ.get(k) for k in ("APP_ENV", "ABB_SHARED_RATE_LIMIT_URL")}
    os.environ["APP_ENV"] = "production"
    os.environ.pop("ABB_SHARED_RATE_LIMIT_URL", None)
    try:
        response = client.post("/v1/events", headers=_headers(), json=event("evt_prod_limiter_1"))
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    assert response.status_code == 503
    assert response.json()["detail"]["error"] == "shared_rate_limit_not_configured"
    assert spool.get("evt_prod_limiter_1") is None
