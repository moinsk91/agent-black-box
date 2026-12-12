"""Reusable local Python integration helper for Agent Black Box OTLP/JSON ingestion.

Provides a lightweight, zero-dependency helper (`AgentRunTracer`, `TelemetryConfig`,
`sha256_content_hash`) for instrumenting ordinary Python AI agents and MCP tools
against the Agent Black Box collector (`POST /v1/otel/spans`).
"""
from .client import AgentRunTracer, TelemetryConfig, otlp_key_value, sha256_content_hash

__all__ = [
    "AgentRunTracer",
    "TelemetryConfig",
    "otlp_key_value",
    "sha256_content_hash",
]
