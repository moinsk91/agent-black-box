# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX Runtime Defense Python SDK (`abbx-runtime-defense` v0.1.0)."""

from .client import (
    AsyncRuntimeDefenseClient,
    EvaluationOutcome,
    ProtectedMcpToolAdapter,
    RuntimeDefenseClient,
)
from .contracts import (
    CONTRACT_VERSION,
    MAX_CONTRACT_PAYLOAD_BYTES,
    SdkDefenseConfig,
    build_action_envelope,
    canonicalize_json_string,
    canonicalize_value,
    compute_action_fingerprint_sha256,
    compute_schema_sha256,
    validate_contract_payload,
)
from .exceptions import (
    AbbxDefenseError,
    ApprovalRequiredError,
    ContractValidationError,
    GatewayTransportError,
    LeaseValidationError,
    PolicyBlockedError,
)

__version__ = "0.5.0"
SWARM_CONTRACT_VERSION = "1.5.0"
SUPPORTED_CONTRACT_VERSIONS: tuple[str, ...] = ("1.3", "1.4.0", "1.5.0", "1.6.0", "1.7.0")


def parse_contract_json_strict(raw_json: str) -> dict[str, object]:
    """Parse contract JSON rejecting duplicate keys and non-object roots (v0.5.0 Batch 26)."""
    import json

    def _no_dupes(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ContractValidationError(f"Duplicate JSON key '{k}' rejected in SDK contract.")
            out[k] = v
        return out

    parsed = json.loads(raw_json, object_pairs_hook=_no_dupes)
    if not isinstance(parsed, dict):
        raise ContractValidationError("SDK contract JSON root must be an object.")
    return parsed


def negotiate_contract_version(requested: str) -> str:
    """Negotiate a supported ABBX runtime defense contract version (v0.4.0 Batch 31)."""
    if requested in SUPPORTED_CONTRACT_VERSIONS:
        return requested
    raise ContractValidationError(f"Unsupported contract version '{requested}'. Supported: {SUPPORTED_CONTRACT_VERSIONS}")


def is_safe_to_auto_retry(*, is_destructive: bool, outcome_unknown: bool, attempt: int, max_attempts: int = 3) -> bool:
    """Prevent automatic unsafe retries of ambiguous or destructive mutations (Batch 31)."""
    if is_destructive or outcome_unknown:
        return False
    return attempt < max_attempts


def build_swarm_contract_reference(
    *,
    contract_kind: str,
    tenant_id: str,
    run_id: str,
    session_id: str,
    agent_id: str,
    reference_id: str,
    evidence_confidence: str = "VERIFIED",
) -> dict[str, object]:
    """Build a versioned v1.5.0 read-only swarm contract reference (no privileged containment auth in SDK)."""
    allowed_kinds = {
        "swarm_membership",
        "authority_context",
        "security_signal_correlation",
        "containment_plan_ref",
        "verification_status",
        "recovery_evidence",
    }
    if contract_kind not in allowed_kinds:
        raise ContractValidationError(f"Unsupported swarm contract_kind '{contract_kind}'.")
    return {
        "contract_version": SWARM_CONTRACT_VERSION,
        "contract_kind": contract_kind,
        "tenant_id": tenant_id,
        "run_id": run_id,
        "session_id": session_id,
        "agent_id": agent_id,
        "reference_id": reference_id,
        "evidence_confidence": evidence_confidence,
        "sdk_privileged_containment_auth_permitted": False,
    }

__all__ = [
    "AbbxDefenseError",
    "ApprovalRequiredError",
    "AsyncRuntimeDefenseClient",
    "CONTRACT_VERSION",
    "ContractValidationError",
    "EvaluationOutcome",
    "GatewayTransportError",
    "LeaseValidationError",
    "MAX_CONTRACT_PAYLOAD_BYTES",
    "PolicyBlockedError",
    "ProtectedMcpToolAdapter",
    "RuntimeDefenseClient",
    "SdkDefenseConfig",
    "__version__",
    "build_action_envelope",
    "canonicalize_json_string",
    "canonicalize_value",
    "compute_action_fingerprint_sha256",
    "compute_schema_sha256",
    "validate_contract_payload",
]
