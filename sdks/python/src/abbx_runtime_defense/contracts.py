# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Shared v1.3 Cross-Language Contracts & Canonical Fingerprinting for ABBX Python SDK (Batches 7 & 9)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import secrets
from typing import Any, Literal
import urllib.parse

from pydantic import BaseModel, ConfigDict, Field

from .exceptions import AbbxDefenseError, ContractValidationError

CONTRACT_VERSION = "1.3"
MAX_CONTRACT_PAYLOAD_BYTES = 32768

_CONTRACT_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "action_envelope": (
        "contract_version",
        "action_id",
        "agent_identity",
        "run_id",
        "session_id",
        "requested_tool",
        "requested_operation",
        "resource_id",
        "authority_scope",
        "policy_version",
        "request_timestamp",
        "idempotency_key",
    ),
    "tool_registration": (
        "contract_version",
        "server_id",
        "tool_id",
        "schema_sha256",
        "input_schema",
        "operation",
        "resource_scope",
        "classification",
        "required_capabilities",
        "policy_id",
        "registration_version",
        "trust_provenance",
    ),
    "authority_grant": (
        "contract_version",
        "grant_id",
        "issuer_id",
        "subject_identity_id",
        "capabilities",
        "allowed_tools",
        "allowed_operations",
        "resource_scopes",
        "status",
        "issued_at_utc",
        "expires_at_utc",
    ),
    "policy_decision": (
        "contract_version",
        "decision_id",
        "action_id",
        "operating_mode",
        "decision",
        "simulated_only",
        "enforced",
        "policy_id",
        "policy_version",
        "action_fingerprint_sha256",
        "reason_codes",
        "evidence_posture",
    ),
    "approval_request": (
        "contract_version",
        "approval_id",
        "decision_id",
        "action_id",
        "requested_by_agent",
        "requested_tool",
        "requested_operation",
        "resource_id",
        "action_fingerprint_sha256",
        "status",
        "expires_at_utc",
    ),
    "execution_reservation": (
        "contract_version",
        "journal_id",
        "action_id",
        "decision_id",
        "downstream_idempotency_key",
        "action_fingerprint_sha256",
        "state",
        "is_destructive",
        "auto_retry_permitted",
        "reservation_expires_at_utc",
    ),
    "execution_outcome": (
        "contract_version",
        "journal_id",
        "action_id",
        "decision_id",
        "state",
        "backend_mutated",
        "outcome_summary",
        "completed_at_utc",
    ),
    "containment_record": (
        "contract_version",
        "containment_id",
        "run_id",
        "target_type",
        "target_id",
        "action_type",
        "status",
        "containment_scope",
        "synthetic_only",
    ),
    "evidence_reference": (
        "contract_version",
        "reference_id",
        "run_id",
        "evidence_class",
        "integrity",
        "created_at_utc",
    ),
}

_CONTRACT_ENUMS: dict[tuple[str, str], frozenset[str]] = {
    ("tool_registration", "classification"): frozenset(
        {"READ_ONLY", "STATE_MUTATING", "DESTRUCTIVE_CRITICAL", "EXTERNAL_DATA_EGRESS"}
    ),
    ("authority_grant", "status"): frozenset({"ACTIVE", "SUSPENDED", "REVOKED"}),
    ("policy_decision", "operating_mode"): frozenset({"OBSERVE", "SHADOW", "APPROVAL", "ENFORCE"}),
    ("policy_decision", "decision"): frozenset(
        {"ALLOW", "FLAG", "REQUIRE_APPROVAL", "BLOCK", "OBSERVED_ONLY"}
    ),
    ("approval_request", "status"): frozenset(
        {"PENDING", "APPROVED", "REJECTED", "EXPIRED", "CANCELLED", "CONSUMED"}
    ),
    ("execution_reservation", "state"): frozenset(
        {
            "RECEIVED",
            "AUTHORIZED",
            "AWAITING_APPROVAL",
            "EXECUTION_RESERVED",
            "EXECUTION_STARTED",
            "EXECUTION_CONFIRMED",
            "EXECUTION_FAILED",
            "OUTCOME_UNKNOWN",
            "DENIED",
        }
    ),
    ("containment_record", "status"): frozenset({"ACTIVE", "RESUMED", "ADVISORY"}),
}


def canonicalize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): canonicalize_value(value[k]) for k in sorted(value, key=lambda x: str(x))}
    if isinstance(value, (list, tuple)):
        return [canonicalize_value(v) for v in value]
    return value


def canonicalize_json_string(value: Any) -> str:
    return json.dumps(canonicalize_value(value), sort_keys=True, separators=(",", ":"))


def compute_schema_sha256(input_schema: dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize_json_string(input_schema or {"type": "object"}).encode("utf-8")).hexdigest()


def compute_action_fingerprint_sha256(envelope: dict[str, Any]) -> str:
    """Computes the exact canonical SHA-256 payload fingerprint shared across Python, TS, and Gateway."""
    agent = envelope.get("agent_identity") or {}
    auth = envelope.get("authority_scope") or {}
    params = envelope.get("validated_parameters") or {}
    material: dict[str, Any] = {
        "agent_instance_id": agent.get("agent_instance_id"),
        "service_identity_id": agent.get("service_identity_id", None),
        "run_id": envelope.get("run_id"),
        "session_id": envelope.get("session_id"),
        "requested_tool": envelope.get("requested_tool"),
        "requested_operation": envelope.get("requested_operation"),
        "resource_id": envelope.get("resource_id"),
        "grant_id": auth.get("grant_id"),
        "destination_classification": envelope.get("destination_classification", "internal"),
        "data_classification": envelope.get("data_classification", "internal"),
    }
    if params:
        material["validated_parameters"] = {str(k): params[k] for k in sorted(params, key=lambda x: str(x))}
    return hashlib.sha256(canonicalize_json_string(material).encode("utf-8")).hexdigest()


def validate_contract_payload(contract_type: str, payload: Any) -> dict[str, Any]:
    if contract_type not in _CONTRACT_REQUIRED_FIELDS:
        raise ContractValidationError("UNKNOWN_CONTRACT_TYPE", f"Unknown contract type: {contract_type!r}")
    if not isinstance(payload, dict):
        raise ContractValidationError("MALFORMED_CONTRACT_OBJECT", "Contract payload must be a JSON object.")

    encoded = canonicalize_json_string(payload).encode("utf-8")
    if len(encoded) > MAX_CONTRACT_PAYLOAD_BYTES:
        raise ContractValidationError(
            "OVERSIZED_CONTRACT_PAYLOAD",
            f"Contract payload ({len(encoded)} bytes) exceeds {MAX_CONTRACT_PAYLOAD_BYTES} byte ceiling.",
        )

    ver = payload.get("contract_version")
    if ver != CONTRACT_VERSION:
        raise ContractValidationError(
            "UNSUPPORTED_CONTRACT_VERSION",
            f"Unsupported contract_version {ver!r}; expected {CONTRACT_VERSION!r}.",
        )

    for req in _CONTRACT_REQUIRED_FIELDS[contract_type]:
        if req not in payload or payload[req] is None:
            raise ContractValidationError(
                "MISSING_REQUIRED_CONTRACT_FIELD",
                f"Contract {contract_type!r} missing required field {req!r}.",
            )

    for (ctype, fname), allowed in _CONTRACT_ENUMS.items():
        if ctype == contract_type and str(payload.get(fname)) not in allowed:
            raise ContractValidationError(
                "INVALID_CONTRACT_ENUM_VALUE",
                f"Invalid {fname}={payload.get(fname)!r} in {contract_type!r}; allowed={sorted(allowed)}.",
            )

    return payload


class SdkDefenseConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    gateway_url: str = "http://127.0.0.1:8550"
    service_token: str
    server_id: str
    service_identity_id: str
    transport_caller_id: str = "mcp-sdk-gateway-client"
    default_mode: Literal["OBSERVE", "SHADOW", "APPROVAL", "ENFORCE"] = "OBSERVE"
    timeout_seconds: float = Field(default=5.0, ge=0.1, le=60.0)
    max_eval_retries: int = Field(default=1, ge=0, le=3)
    allow_insecure_remote_http: bool = False

    def validate_transport_security(self) -> None:
        parsed = urllib.parse.urlsplit(self.gateway_url)
        host = (parsed.hostname or "").lower()
        is_loopback = host in {"127.0.0.1", "localhost", "::1"}
        if parsed.scheme != "https" and not is_loopback and not self.allow_insecure_remote_http:
            raise AbbxDefenseError(
                "INSECURE_REMOTE_HTTP_REJECTED",
                f"Plaintext HTTP gateway URL {self.gateway_url!r} is forbidden for remote hosts; use HTTPS.",
            )


def build_action_envelope(
    *,
    agent_instance_id: str,
    agent_definition_id: str,
    service_identity_id: str,
    run_id: str,
    session_id: str,
    requested_tool: str,
    requested_operation: str,
    resource_id: str,
    grant_id: str,
    issuer_id: str = "abbx-control-plane",
    policy_version: str = "2026.12.v1",
    validated_parameters: dict[str, str | int | float | bool] | None = None,
    destination_classification: Literal["internal", "external"] = "internal",
    data_classification: Literal["public", "internal", "confidential", "restricted"] = "internal",
    action_id: str | None = None,
    idempotency_key: str | None = None,
    request_timestamp: datetime | None = None,
) -> dict[str, Any]:
    ts = (request_timestamp or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
    payload: dict[str, Any] = {
        "contract_version": CONTRACT_VERSION,
        "action_id": action_id or f"act_sdk_{secrets.token_hex(8)}",
        "agent_identity": {
            "agent_instance_id": agent_instance_id,
            "agent_definition_id": agent_definition_id,
            "service_identity_id": service_identity_id,
            "identity_verified": True,
            "spoofing_detected": False,
        },
        "run_id": run_id,
        "session_id": session_id,
        "requested_tool": requested_tool,
        "requested_operation": requested_operation,
        "resource_id": resource_id,
        "delegation_lineage": [],
        "authority_scope": {
            "grant_id": grant_id,
            "issuer_id": issuer_id,
            "subject_identity_id": service_identity_id,
            "allowed_tools": [requested_tool],
            "allowed_operations": [requested_operation],
            "resource_scopes": [resource_id.split("_")[0]],
            "allowed_destinations": [destination_classification],
            "revoked": False,
        },
        "policy_version": policy_version,
        "request_timestamp": ts,
        "idempotency_key": idempotency_key or f"idem_sdk_{secrets.token_hex(7)}",
        "destination_classification": destination_classification,
        "data_classification": data_classification,
        "validated_parameters": dict(validated_parameters or {}),
    }
    return validate_contract_payload("action_envelope", payload)
