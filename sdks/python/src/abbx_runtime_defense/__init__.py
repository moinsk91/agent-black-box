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

__version__ = "0.3.0"
SWARM_CONTRACT_VERSION = "1.5.0"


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
