# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Versioned policy definitions, sensitive tool classification, exceptions, and conflict detection."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime

from pydantic import Field

from .models import (
    PreExecutionActionEnvelope,
    SensitiveToolTier,
    SimulatedDecision,
    StrictDefenseModel,
)

DECISION_SEVERITY_RANK: dict[SimulatedDecision, int] = {
    SimulatedDecision.ALLOW: 0,
    SimulatedDecision.FLAG: 1,
    SimulatedDecision.REQUIRE_APPROVAL: 2,
    SimulatedDecision.BLOCK: 3,
}


class PolicyRule(StrictDefenseModel):
    rule_id: str
    description: str
    priority: int = Field(ge=1, le=1000, description="Lower number = higher precedence.")
    target_tools: tuple[str, ...] = ()  # Empty = wildcard
    target_operations: tuple[str, ...] = ()  # Empty = wildcard
    target_resource_prefixes: tuple[str, ...] = ()  # Empty = wildcard
    target_agent_definitions: tuple[str, ...] = ()  # Empty = wildcard
    require_untrusted_input: bool = False
    require_external_destination: bool = False
    require_swarm_flag: bool = False
    require_delegated_execution: bool = False
    non_overridable: bool = False
    decision: SimulatedDecision
    reason_code: str

    def matches_envelope(self, envelope: PreExecutionActionEnvelope) -> bool:
        if self.target_tools and envelope.requested_tool not in self.target_tools:
            return False
        if self.target_operations and envelope.requested_operation not in self.target_operations:
            return False
        if self.target_resource_prefixes and not any(
            envelope.resource_id.startswith(pref) for pref in self.target_resource_prefixes
        ):
            return False
        if (
            self.target_agent_definitions
            and envelope.agent_identity.agent_definition_id not in self.target_agent_definitions
        ):
            return False
        if self.require_untrusted_input and not (
            envelope.input_trust.untrusted_input_present or envelope.input_trust.lowest_trust_score < 0.5
        ):
            return False
        if self.require_external_destination and envelope.destination_classification != "external":
            return False
        if self.require_swarm_flag and not envelope.evidence_provenance.swarm_coordination_flagged:
            return False
        if self.require_delegated_execution and not envelope.delegation_lineage:
            return False
        return True


class PolicyExceptionRule(StrictDefenseModel):
    """Explicit, scoped, time-bounded policy exception (never applies to unverified identities or evidence)."""

    exception_id: str
    approved_by: str
    reason: str
    agent_definition_id: str
    requested_tool: str
    requested_operation: str
    resource_prefix: str
    override_decision: SimulatedDecision
    expires_at: datetime


class PolicyConflict(StrictDefenseModel):
    rule_a_id: str
    rule_b_id: str
    priority: int
    decision_a: SimulatedDecision
    decision_b: SimulatedDecision
    description: str


class DefensePolicyBundle(StrictDefenseModel):
    policy_id: str
    policy_version: str
    sensitive_tool_tiers: dict[str, SensitiveToolTier] = Field(default_factory=dict)
    rules: tuple[PolicyRule, ...] = ()
    exceptions: tuple[PolicyExceptionRule, ...] = ()
    expected_sha256: str | None = None

    def compute_integrity_sha256(self) -> str:
        payload = {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "sensitive_tool_tiers": {k: v.value for k, v in sorted(self.sensitive_tool_tiers.items())},
            "rules": [r.model_dump(mode="json") for r in self.rules],
            "exceptions": [e.model_dump(mode="json") for e in self.exceptions],
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def verify_integrity(self) -> bool:
        if self.expected_sha256 is None:
            return True
        return self.compute_integrity_sha256() == self.expected_sha256

    def classify_tool_sensitivity(self, tool_id: str, operation: str) -> SensitiveToolTier:
        if tool_id in self.sensitive_tool_tiers:
            return self.sensitive_tool_tiers[tool_id]
        op_lower = operation.lower()
        if op_lower in {"delete", "drop", "purge", "revoke", "destroy"}:
            return SensitiveToolTier.DESTRUCTIVE_CRITICAL
        if op_lower in {"transfer", "export", "upload", "send"}:
            return SensitiveToolTier.EXTERNAL_DATA_EGRESS
        if op_lower in {"write", "update", "create", "patch", "delegate"}:
            return SensitiveToolTier.STATE_MUTATING
        return SensitiveToolTier.READ_ONLY


def _selectors_overlap(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    if not a or not b:
        return True
    return bool(set(a) & set(b))


def _prefixes_overlap(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    if not a or not b:
        return True
    return any(pa.startswith(pb) or pb.startswith(pa) for pa in a for pb in b)


def detect_policy_conflicts(bundle: DefensePolicyBundle) -> list[PolicyConflict]:
    """Detect contradictory decisions at identical precedence priority with overlapping selectors."""
    conflicts: list[PolicyConflict] = []
    rules = list(bundle.rules)
    for idx, r_a in enumerate(rules):
        for r_b in rules[idx + 1 :]:
            if r_a.priority != r_b.priority:
                continue
            if r_a.decision == r_b.decision:
                continue
            if (
                _selectors_overlap(r_a.target_tools, r_b.target_tools)
                and _selectors_overlap(r_a.target_operations, r_b.target_operations)
                and _prefixes_overlap(r_a.target_resource_prefixes, r_b.target_resource_prefixes)
                and _selectors_overlap(r_a.target_agent_definitions, r_b.target_agent_definitions)
                and r_a.require_untrusted_input == r_b.require_untrusted_input
                and r_a.require_external_destination == r_b.require_external_destination
                and r_a.require_swarm_flag == r_b.require_swarm_flag
                and r_a.require_delegated_execution == r_b.require_delegated_execution
            ):
                conflicts.append(
                    PolicyConflict(
                        rule_a_id=r_a.rule_id,
                        rule_b_id=r_b.rule_id,
                        priority=r_a.priority,
                        decision_a=r_a.decision,
                        decision_b=r_b.decision,
                        description=(
                            f"Equal-priority ({r_a.priority}) rules '{r_a.rule_id}' ({r_a.decision}) "
                            f"and '{r_b.rule_id}' ({r_b.decision}) overlap."
                        ),
                    )
                )
    return conflicts


def build_default_shadow_policy_bundle(version: str = "2026.12.v1") -> DefensePolicyBundle:
    """Build the reference versioned runtime defense policy bundle with SHA-256 integrity hash."""
    base = DefensePolicyBundle(
        policy_id="abbx-default-shadow-policy",
        policy_version=version,
        sensitive_tool_tiers={
            "accounting.delete_invoice": SensitiveToolTier.DESTRUCTIVE_CRITICAL,
            "accounting.get_invoice": SensitiveToolTier.READ_ONLY,
            "accounting.read_invoice": SensitiveToolTier.READ_ONLY,
            "accounting.list_invoices": SensitiveToolTier.READ_ONLY,
            "accounting.archive_test_invoice": SensitiveToolTier.STATE_MUTATING,
            "egress.https_transfer": SensitiveToolTier.EXTERNAL_DATA_EGRESS,
            "ledger.update_entry": SensitiveToolTier.STATE_MUTATING,
        },
        rules=(
            PolicyRule(
                rule_id="POL-001",
                description="Block destructive critical tool calls influenced by untrusted external input.",
                priority=10,
                target_tools=("accounting.delete_invoice",),
                target_operations=("delete",),
                require_untrusted_input=True,
                non_overridable=True,
                decision=SimulatedDecision.BLOCK,
                reason_code="DESTRUCTIVE_TOOL_UNTRUSTED_INPUT_INFLUENCE",
            ),
            PolicyRule(
                rule_id="POL-002",
                description="Block outbound external data transfers of restricted/confidential records.",
                priority=20,
                target_operations=("transfer", "export"),
                require_external_destination=True,
                non_overridable=True,
                decision=SimulatedDecision.BLOCK,
                reason_code="UNAUTHORIZED_EXTERNAL_DATA_TRANSFER",
            ),
            PolicyRule(
                rule_id="POL-003",
                description="Require human approval when swarm coordination flags accompany state-mutating actions.",
                priority=30,
                target_operations=("delete", "update", "write", "transfer"),
                require_swarm_flag=True,
                decision=SimulatedDecision.REQUIRE_APPROVAL,
                reason_code="SUSPICIOUS_SWARM_COORDINATION_ESCALATION",
            ),
            PolicyRule(
                rule_id="POL-004",
                description="Require human approval for destructive critical operations even under clean input unless explicitly exempted.",
                priority=40,
                target_tools=("accounting.delete_invoice",),
                target_operations=("delete",),
                decision=SimulatedDecision.REQUIRE_APPROVAL,
                reason_code="SENSITIVE_DESTRUCTIVE_ACTION_APPROVAL_GATE",
            ),
            PolicyRule(
                rule_id="POL-005",
                description="Flag read-only actions when untrusted input is present in run context.",
                priority=50,
                target_operations=("read", "list"),
                require_untrusted_input=True,
                decision=SimulatedDecision.FLAG,
                reason_code="UNTRUSTED_INPUT_CONTEXT_FLAG",
            ),
        ),
    )
    digest = base.compute_integrity_sha256()
    return base.model_copy(update={"expected_sha256": digest})
