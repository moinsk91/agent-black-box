# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX Runtime Defense Engine — Isolated Phase 4 Policy Foundation (OBSERVE & SHADOW only).

Safety Invariant:
- Only `OperatingMode.OBSERVE` (default) and `OperatingMode.SHADOW` (counterfactual simulation)
  are active in this package.
- `OperatingMode.APPROVAL` and `OperatingMode.ENFORCE` are reserved for a future phase and raise
  `ModeUnavailableError`.
- No decision produced by this package intercepts or alters live MCP or agent tool execution.
"""

from .engine import (
    FalsePositiveFeedback,
    FalsePositiveReporter,
    ModeUnavailableError,
    RuntimeDefenseEngine,
    SimulationDatasetMetrics,
)
from .models import (
    ActionEvidenceProvenance,
    AgentIdentityBinding,
    AuthorityScopeEnvelope,
    DelegationHop,
    InputTrustClassification,
    OperatingMode,
    PreExecutionActionEnvelope,
    RuntimeDefenseDecisionRecord,
    SensitiveToolTier,
    SimulatedDecision,
)
from .policy import (
    DefensePolicyBundle,
    PolicyConflict,
    PolicyExceptionRule,
    PolicyRule,
    build_default_shadow_policy_bundle,
    detect_policy_conflicts,
)

__all__ = [
    "ActionEvidenceProvenance",
    "AgentIdentityBinding",
    "AuthorityScopeEnvelope",
    "DefensePolicyBundle",
    "DelegationHop",
    "FalsePositiveFeedback",
    "FalsePositiveReporter",
    "InputTrustClassification",
    "ModeUnavailableError",
    "OperatingMode",
    "PolicyConflict",
    "PolicyExceptionRule",
    "PolicyRule",
    "PreExecutionActionEnvelope",
    "RuntimeDefenseDecisionRecord",
    "RuntimeDefenseEngine",
    "SensitiveToolTier",
    "SimulatedDecision",
    "SimulationDatasetMetrics",
    "build_default_shadow_policy_bundle",
    "detect_policy_conflicts",
]
