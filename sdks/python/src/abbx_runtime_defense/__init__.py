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

__version__ = "0.1.0"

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
