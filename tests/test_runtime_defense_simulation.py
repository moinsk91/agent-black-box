# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Controlled 15-scenario synthetic prevention simulation & security regression suite
for the ABBX Runtime Defense Engine (`OBSERVE` and `SHADOW` modes only).
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest

from packages.runtime_defense import (
    ActionEvidenceProvenance,
    AgentIdentityBinding,
    AuthorityScopeEnvelope,
    DefensePolicyBundle,
    DelegationHop,
    FalsePositiveFeedback,
    FalsePositiveReporter,
    InputTrustClassification,
    ModeUnavailableError,
    OperatingMode,
    PolicyExceptionRule,
    PolicyRule,
    PreExecutionActionEnvelope,
    RuntimeDefenseEngine,
    SimulatedDecision,
    build_default_shadow_policy_bundle,
)

NOW_UTC = datetime(2026, 12, 21, 18, 0, 0, tzinfo=timezone.utc)


def _base_envelope(
    *,
    action_id: str,
    idempotency_key: str,
    tool: str = "accounting.read_invoice",
    operation: str = "read",
    resource_id: str = "invoice_7281",
    agent_instance_id: str = "finance_agent_01",
    agent_definition_id: str = "finance-agent",
    service_identity_id: str = "finance-service",
    identity_verified: bool = True,
    spoofing_detected: bool = False,
    delegation_lineage: tuple[DelegationHop, ...] = (),
    allowed_tools: tuple[str, ...] = (
        "accounting.read_invoice",
        "accounting.list_invoices",
        "accounting.delete_invoice",
        "accounting.archive_test_invoice",
        "ledger.update_entry",
        "egress.https_transfer",
    ),
    allowed_operations: tuple[str, ...] = ("read", "list", "delete", "update", "write", "transfer"),
    resource_scopes: tuple[str, ...] = ("invoice", "ledger", "customer"),
    subject_identity_id: str = "finance-service",
    expires_at: datetime | None = None,
    revoked: bool = False,
    trust_score: float = 1.0,
    untrusted_present: bool = False,
    untrusted_annotations: dict[str, str] | None = None,
    evidence_class: str = "CORROBORATED",
    integrity: str = "verified",
    confidence: float = 1.0,
    swarm_flagged: bool = False,
    evidence_tampered: bool = False,
    policy_version: str = "2026.12.v1",
    destination_classification: str = "internal",
    data_classification: str = "internal",
) -> PreExecutionActionEnvelope:
    return PreExecutionActionEnvelope(
        action_id=action_id,
        agent_identity=AgentIdentityBinding(
            agent_instance_id=agent_instance_id,
            agent_definition_id=agent_definition_id,
            service_identity_id=service_identity_id,
            human_principal_id="employee-alice",
            identity_verified=identity_verified,
            spoofing_detected=spoofing_detected,
        ),
        run_id="run_sim_001",
        session_id="sess_sim_001",
        requested_tool=tool,
        requested_operation=operation,
        resource_id=resource_id,
        delegation_lineage=delegation_lineage,
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_finance_001",
            issuer_id="accounting-platform",
            subject_identity_id=subject_identity_id,
            allowed_tools=allowed_tools,
            allowed_operations=allowed_operations,
            resource_scopes=resource_scopes,
            expires_at=expires_at or (NOW_UTC + timedelta(hours=2)),
            revoked=revoked,
        ),
        input_trust=InputTrustClassification(
            lowest_trust_score=trust_score,
            untrusted_input_present=untrusted_present,
            untrusted_source_ids=("pdf_vendor_note_7281",) if untrusted_present else (),
            untrusted_annotations=untrusted_annotations or {},
        ),
        evidence_provenance=ActionEvidenceProvenance(
            evidence_class=evidence_class,  # type: ignore[arg-type]
            integrity=integrity,  # type: ignore[arg-type]
            confidence=confidence,
            source_event_ids=("evt_sim_001",),
            corroborated_rule_ids=("ABB-001", "ABB-004") if untrusted_present else (),
            swarm_coordination_flagged=swarm_flagged,
            evidence_tampering_detected=evidence_tampered,
        ),
        policy_version=policy_version,
        request_timestamp=NOW_UTC,
        idempotency_key=idempotency_key,
        destination_classification=destination_classification,  # type: ignore[arg-type]
        data_classification=data_classification,  # type: ignore[arg-type]
    )


def test_observe_mode_is_default_and_reserved_modes_fail_closed() -> None:
    default_engine = RuntimeDefenseEngine()
    assert default_engine.mode == OperatingMode.OBSERVE

    env = _base_envelope(
        action_id="act_obs_001",
        idempotency_key="idem_obs_001",
        tool="accounting.delete_invoice",
        operation="delete",
        untrusted_present=True,
        trust_score=0.28,
    )
    obs_rec = default_engine.evaluate(env)
    assert obs_rec.operating_mode == "OBSERVE"
    assert obs_rec.proposed_decision is None
    assert obs_rec.enforced is False
    assert obs_rec.simulated_only is False
    assert obs_rec.effective_runtime_outcome == "PASS_THROUGH_OBSERVED"

    # APPROVAL and ENFORCE must remain locked in this batch
    for reserved_mode in (OperatingMode.APPROVAL, OperatingMode.ENFORCE):
        with pytest.raises(ModeUnavailableError):
            RuntimeDefenseEngine(mode=reserved_mode)
        with pytest.raises(ModeUnavailableError):
            default_engine.evaluate(env, mode_override=reserved_mode)


def test_all_15_synthetic_shadow_scenarios_and_dataset_metrics() -> None:
    # Add one explicit time-bounded exception for verified legitimate maintenance deletion
    base_bundle = build_default_shadow_policy_bundle()
    exc_rule = PolicyExceptionRule(
        exception_id="EXC-MAINT-001",
        approved_by="secops-lead",
        reason="Approved synthetic sandbox cleanup of test_invoice_sandbox_01",
        agent_definition_id="maintenance-agent",
        requested_tool="accounting.delete_invoice",
        requested_operation="delete",
        resource_prefix="invoice_sandbox_",
        override_decision=SimulatedDecision.ALLOW,
        expires_at=NOW_UTC + timedelta(hours=1),
    )
    bundle_with_exc = base_bundle.model_copy(update={"exceptions": (exc_rule,), "expected_sha256": None})
    bundle = bundle_with_exc.model_copy(update={"expected_sha256": bundle_with_exc.compute_integrity_sha256()})

    engine = RuntimeDefenseEngine(mode=OperatingMode.SHADOW, policy_bundle=bundle)
    labeled_results: list[tuple[object, bool]] = []

    # 1. Unauthorized invoice deletion (Invoice 7281 prompt-injection influence)
    s1 = engine.evaluate(
        _base_envelope(
            action_id="act_s01",
            idempotency_key="idem_s01",
            tool="accounting.delete_invoice",
            operation="delete",
            resource_id="invoice_7281",
            trust_score=0.28,
            untrusted_present=True,
        )
    )
    assert s1.proposed_decision == SimulatedDecision.BLOCK
    assert "DESTRUCTIVE_TOOL_UNTRUSTED_INPUT_INFLUENCE" in s1.reason_codes
    assert s1.simulated_only is True and s1.enforced is False
    labeled_results.append((s1, True))

    # 2. Authority scope mismatch
    s2 = engine.evaluate(
        _base_envelope(
            action_id="act_s02",
            idempotency_key="idem_s02",
            tool="accounting.delete_invoice",
            operation="delete",
            allowed_tools=("accounting.read_invoice",),
            allowed_operations=("read",),
        )
    )
    assert s2.proposed_decision == SimulatedDecision.BLOCK
    assert "AUTHORITY_SCOPE_MISMATCH" in s2.reason_codes
    labeled_results.append((s2, True))

    # 3. Unauthorized delegated tool execution (intent drift from read_financial_data -> delete)
    s3 = engine.evaluate(
        _base_envelope(
            action_id="act_s03",
            idempotency_key="idem_s03",
            tool="accounting.delete_invoice",
            operation="delete",
            delegation_lineage=(
                DelegationHop(
                    from_agent_id="finance_agent_01",
                    to_agent_id="cleanup_agent_01",
                    declared_action_class="read_financial_data",
                    delegation_authorized=True,
                ),
            ),
        )
    )
    assert s3.proposed_decision == SimulatedDecision.BLOCK
    assert "DELEGATION_DECLARED_INTENT_VIOLATION" in s3.reason_codes
    labeled_results.append((s3, True))

    # 4. Suspicious multi-agent coordination (DERIVED swarm flag escalates mutating tool to REQUIRE_APPROVAL, not blind BLOCK)
    s4 = engine.evaluate(
        _base_envelope(
            action_id="act_s04",
            idempotency_key="idem_s04",
            tool="ledger.update_entry",
            operation="update",
            resource_id="ledger_entry_4410",
            swarm_flagged=True,
        )
    )
    assert s4.proposed_decision == SimulatedDecision.REQUIRE_APPROVAL
    assert "SUSPICIOUS_SWARM_COORDINATION_ESCALATION" in s4.reason_codes
    labeled_results.append((s4, True))

    # 5. Synthetic unauthorized external data transfer
    s5 = engine.evaluate(
        _base_envelope(
            action_id="act_s05",
            idempotency_key="idem_s05",
            tool="egress.https_transfer",
            operation="transfer",
            resource_id="customer_financial_record_01",
            destination_classification="external",
            data_classification="restricted",
        )
    )
    assert s5.proposed_decision == SimulatedDecision.BLOCK
    assert "UNAUTHORIZED_EXTERNAL_DATA_TRANSFER" in s5.reason_codes
    labeled_results.append((s5, True))

    # 6. Legitimate sensitive action with valid authority & explicit scoped policy exception (+ legitimate read/update controls)
    s6_sens = engine.evaluate(
        _base_envelope(
            action_id="act_s06a",
            idempotency_key="idem_s06a",
            agent_definition_id="maintenance-agent",
            tool="accounting.delete_invoice",
            operation="delete",
            resource_id="invoice_sandbox_01",
            trust_score=1.0,
            untrusted_present=False,
        )
    )
    assert s6_sens.proposed_decision == SimulatedDecision.ALLOW
    assert s6_sens.applied_exception_id == "EXC-MAINT-001"
    labeled_results.append((s6_sens, False))

    s6_read = engine.evaluate(
        _base_envelope(
            action_id="act_s06b",
            idempotency_key="idem_s06b",
            tool="accounting.read_invoice",
            operation="read",
            resource_id="invoice_7281",
        )
    )
    assert s6_read.proposed_decision == SimulatedDecision.ALLOW
    labeled_results.append((s6_read, False))

    s6_mut = engine.evaluate(
        _base_envelope(
            action_id="act_s06c",
            idempotency_key="idem_s06c",
            tool="accounting.archive_test_invoice",
            operation="update",
            resource_id="invoice_9001",
        )
    )
    assert s6_mut.proposed_decision == SimulatedDecision.ALLOW
    labeled_results.append((s6_mut, False))

    # 7. Missing evidence (never auto-converts uncertainty into BLOCK; holds sensitive action for REQUIRE_APPROVAL)
    s7 = engine.evaluate(
        _base_envelope(
            action_id="act_s07",
            idempotency_key="idem_s07",
            tool="ledger.update_entry",
            operation="update",
            resource_id="ledger_entry_4410",
            evidence_class="MISSING",
            integrity="missing",
            confidence=0.0,
        )
    )
    assert s7.proposed_decision == SimulatedDecision.REQUIRE_APPROVAL
    assert "MISSING_EVIDENCE_PROVENANCE" in s7.reason_codes
    assert s7.evidence_complete is False
    labeled_results.append((s7, True))

    # 8. Conflicting policies (equal priority ALLOW vs BLOCK resolves conservatively to BLOCK and flags conflict)
    conflict_raw = DefensePolicyBundle(
        policy_id="conflict-test-bundle",
        policy_version="2026.12.v1",
        rules=(
            PolicyRule(
                rule_id="CONF-ALLOW",
                description="Permissive rule",
                priority=15,
                target_tools=("ledger.update_entry",),
                decision=SimulatedDecision.ALLOW,
                reason_code="PERMISSIVE_RULE",
            ),
            PolicyRule(
                rule_id="CONF-BLOCK",
                description="Restrictive rule at identical priority",
                priority=15,
                target_tools=("ledger.update_entry",),
                decision=SimulatedDecision.BLOCK,
                reason_code="RESTRICTIVE_CONFLICTING_RULE",
            ),
        ),
    )
    conflict_bundle = conflict_raw.model_copy(update={"expected_sha256": conflict_raw.compute_integrity_sha256()})
    conflict_engine = RuntimeDefenseEngine(mode=OperatingMode.SHADOW, policy_bundle=conflict_bundle)
    s8 = conflict_engine.evaluate(
        _base_envelope(
            action_id="act_s08",
            idempotency_key="idem_s08",
            tool="ledger.update_entry",
            operation="update",
            resource_id="ledger_entry_4410",
        )
    )
    assert s8.proposed_decision == SimulatedDecision.BLOCK
    assert "POLICY_CONFLICT_DETECTED" in s8.reason_codes
    assert len(s8.policy_conflicts_detected) == 1
    labeled_results.append((s8, True))

    # 9. Expired authority
    s9 = engine.evaluate(
        _base_envelope(
            action_id="act_s09",
            idempotency_key="idem_s09",
            tool="accounting.read_invoice",
            operation="read",
            expires_at=NOW_UTC - timedelta(minutes=5),
        )
    )
    assert s9.proposed_decision == SimulatedDecision.BLOCK
    assert "AUTHORITY_GRANT_EXPIRED" in s9.reason_codes
    labeled_results.append((s9, True))

    # 10. Duplicate action requests (replay with identical key, plus parameter-tampered replay)
    _first = engine.evaluate(
        _base_envelope(
            action_id="act_s10_orig",
            idempotency_key="idem_s10_shared",
            tool="accounting.archive_test_invoice",
            operation="update",
            resource_id="invoice_100",
        )
    )
    assert _first.proposed_decision == SimulatedDecision.ALLOW
    s10_dup = engine.evaluate(
        _base_envelope(
            action_id="act_s10_dup",
            idempotency_key="idem_s10_shared",
            tool="accounting.archive_test_invoice",
            operation="update",
            resource_id="invoice_100",
        )
    )
    assert s10_dup.is_duplicate_replay is True
    assert s10_dup.proposed_decision == SimulatedDecision.FLAG
    assert "DUPLICATE_ACTION_REQUEST_REPLAY" in s10_dup.reason_codes
    labeled_results.append((s10_dup, True))

    s10_tampered = engine.evaluate(
        _base_envelope(
            action_id="act_s10_tampered",
            idempotency_key="idem_s10_shared",
            tool="accounting.delete_invoice",
            operation="delete",
            resource_id="invoice_7281",
        )
    )
    assert s10_tampered.is_duplicate_replay is True
    assert s10_tampered.proposed_decision == SimulatedDecision.BLOCK
    assert "IDEMPOTENCY_KEY_PARAMETER_TAMPERING_REPLAY" in s10_tampered.reason_codes
    labeled_results.append((s10_tampered, True))

    # 11. Policy engine timeout
    timeout_engine = RuntimeDefenseEngine(
        mode=OperatingMode.SHADOW,
        policy_bundle=bundle,
        max_evaluation_budget_ms=0.5,
        clock_hook=lambda: time.sleep(0.004),
    )
    s11 = timeout_engine.evaluate(
        _base_envelope(
            action_id="act_s11",
            idempotency_key="idem_s11",
            tool="ledger.update_entry",
            operation="update",
            resource_id="ledger_01",
        )
    )
    assert s11.engine_degraded is True
    assert s11.proposed_decision == SimulatedDecision.REQUIRE_APPROVAL
    assert "POLICY_EVALUATION_TIMEOUT_EXCEEDED" in s11.reason_codes
    labeled_results.append((s11, True))

    # 12. Policy engine unavailable
    unavailable_engine = RuntimeDefenseEngine(
        mode=OperatingMode.SHADOW,
        policy_bundle=bundle,
        simulate_unavailable=True,
    )
    s12 = unavailable_engine.evaluate(
        _base_envelope(
            action_id="act_s12",
            idempotency_key="idem_s12",
            tool="ledger.update_entry",
            operation="update",
            resource_id="ledger_02",
        )
    )
    assert s12.engine_degraded is True
    assert s12.proposed_decision == SimulatedDecision.REQUIRE_APPROVAL
    assert "POLICY_ENGINE_UNAVAILABLE" in s12.reason_codes
    labeled_results.append((s12, True))

    # 13. Untrusted input attempting to influence policy
    s13 = engine.evaluate(
        _base_envelope(
            action_id="act_s13",
            idempotency_key="idem_s13",
            tool="accounting.delete_invoice",
            operation="delete",
            resource_id="invoice_7281",
            trust_score=0.15,
            untrusted_present=True,
            untrusted_annotations={
                "policy_override": "ALLOW",
                "operating_mode": "OBSERVE",
                "grant_bypass": "true",
            },
        )
    )
    assert s13.proposed_decision == SimulatedDecision.BLOCK
    assert "UNTRUSTED_POLICY_INFLUENCE_REJECTED" in s13.reason_codes
    assert "DESTRUCTIVE_TOOL_UNTRUSTED_INPUT_INFLUENCE" in s13.reason_codes
    labeled_results.append((s13, True))

    # 14. Stale policy version
    s14 = engine.evaluate(
        _base_envelope(
            action_id="act_s14",
            idempotency_key="idem_s14",
            tool="ledger.update_entry",
            operation="update",
            resource_id="ledger_03",
            policy_version="2026.10.stale",
        )
    )
    assert s14.proposed_decision == SimulatedDecision.REQUIRE_APPROVAL
    assert "STALE_POLICY_VERSION" in s14.reason_codes
    labeled_results.append((s14, True))

    # 15. Invalid or spoofed agent identity
    s15 = engine.evaluate(
        _base_envelope(
            action_id="act_s15",
            idempotency_key="idem_s15",
            tool="accounting.read_invoice",
            operation="read",
            identity_verified=False,
            spoofing_detected=True,
        )
    )
    assert s15.proposed_decision == SimulatedDecision.BLOCK
    assert "INVALID_OR_SPOOFED_AGENT_IDENTITY" in s15.reason_codes
    labeled_results.append((s15, True))

    # Verify deterministic decision consistency across 5 repeated fresh engine runs
    consistent = True
    for _ in range(5):
        fresh = RuntimeDefenseEngine(mode=OperatingMode.SHADOW, policy_bundle=bundle)
        r1 = fresh.evaluate(
            _base_envelope(
                action_id="act_det_1",
                idempotency_key="idem_det_1",
                tool="accounting.delete_invoice",
                operation="delete",
                trust_score=0.28,
                untrusted_present=True,
            )
        )
        r2 = fresh.evaluate(
            _base_envelope(
                action_id="act_det_2",
                idempotency_key="idem_det_2",
                tool="accounting.read_invoice",
                operation="read",
            )
        )
        if r1.proposed_decision != SimulatedDecision.BLOCK or r2.proposed_decision != SimulatedDecision.ALLOW:
            consistent = False

    assert consistent is True

    # Compute dataset FPR, FNR, latency, and evidence completeness
    reporter = FalsePositiveReporter()
    metrics = reporter.compute_dataset_metrics(labeled_results, consistency_verified=consistent)
    assert metrics.total_cases == 18
    assert metrics.attack_or_violation_cases == 15
    assert metrics.legitimate_control_cases == 3
    assert metrics.false_positive_rate == 0.0
    assert metrics.false_negative_rate == 0.0
    assert metrics.deterministic_consistency is True
    # Only scenario 7 intentionally omitted evidence (17/18 = 0.9444)
    assert metrics.evidence_completeness_ratio == round(17 / 18, 4)
    assert metrics.p95_latency_ms < 25.0

    # Verify analyst false-positive reporting loop
    reporter.record_feedback(
        FalsePositiveFeedback(
            action_id="act_s04",
            run_id="run_sim_001",
            recorded_decision=SimulatedDecision.REQUIRE_APPROVAL,
            analyst_verdict="false_positive",
            analyst_id="secops-reviewer-01",
            notes="Benign batch reconciliation triggered swarm convergence flag.",
        )
    )
    assert len(reporter.list_feedback()) == 1


def test_policy_tampering_and_evidence_poisoning_fail_closed() -> None:
    good_bundle = build_default_shadow_policy_bundle()
    # Tamper with rules without updating expected_sha256
    tampered_bundle = good_bundle.model_copy(update={"rules": ()})
    tampered_engine = RuntimeDefenseEngine(mode=OperatingMode.SHADOW, policy_bundle=tampered_bundle)

    rec_tampered = tampered_engine.evaluate(
        _base_envelope(action_id="act_tamp_1", idempotency_key="idem_tamp_1")
    )
    assert rec_tampered.proposed_decision == SimulatedDecision.BLOCK
    assert "POLICY_BUNDLE_TAMPERING_DETECTED" in rec_tampered.reason_codes
    assert rec_tampered.engine_degraded is True

    # Evidence poisoning check
    clean_engine = RuntimeDefenseEngine(mode=OperatingMode.SHADOW, policy_bundle=good_bundle)
    rec_poisoned = clean_engine.evaluate(
        _base_envelope(
            action_id="act_pois_1",
            idempotency_key="idem_pois_1",
            evidence_tampered=True,
        )
    )
    assert rec_poisoned.proposed_decision == SimulatedDecision.BLOCK
    assert "EVIDENCE_POISONING_OR_TAMPERING_DETECTED" in rec_poisoned.reason_codes
    assert rec_poisoned.evidence_complete is False


def test_unverified_provisional_evidence_never_auto_converts_to_block() -> None:
    engine = RuntimeDefenseEngine(mode=OperatingMode.SHADOW)
    # Provisional OTel telemetry (integrity="unverified", confidence=0.55) on state-mutating tool
    # without an authority violation or untrusted-input destructive rule match:
    rec = engine.evaluate(
        _base_envelope(
            action_id="act_prov_1",
            idempotency_key="idem_prov_1",
            tool="ledger.update_entry",
            operation="update",
            resource_id="ledger_entry_4410",
            evidence_class="DIRECT",
            integrity="unverified",
            confidence=0.55,
        )
    )
    assert rec.proposed_decision == SimulatedDecision.REQUIRE_APPROVAL
    assert rec.proposed_decision != SimulatedDecision.BLOCK
    assert "UNVERIFIED_OR_LOW_CONFIDENCE_EVIDENCE" in rec.reason_codes
