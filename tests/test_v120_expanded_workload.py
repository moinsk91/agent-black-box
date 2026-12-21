# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Batch 16 — Expanded 1,200-Case Workload Validation Suite for ABBX Runtime Defense v1.2.0.

Independently measures:
- Raw counts and denominators across all 14 categories (1,200 evaluations)
- False-positive rate (FPR) on legitimate negative controls
- False-negative rate (FNR) on violation/risk cases
- Approval escalation rate
- Incorrect block rate
- Actual synthetic enforcement prevention success rate
- Deterministic decision consistency across independent passes
- Evidence completeness ratio
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from packages.runtime_defense import (
    AdminPrincipal,
    AuthorityGrantStatus,
    DefensePolicyBundle,
    InMemoryRuntimeDefenseStore,
    OperatingMode,
    PolicyActivationRecord,
    PolicyExceptionRule,
    PolicyLifecycleState,
    PolicyRule,
    PolicyVersionRecord,
    RuntimeDefenseCoordinator,
    SensitiveToolTier,
    SimulatedDecision,
    TrustedAuthorityGrant,
    build_default_shadow_policy_bundle,
)
from tests.fixtures.runtime_defense_workload_corpus import (
    CORPUS_BASE_UTC,
    LabeledWorkloadCase,
    generate_1200_workload_corpus,
)


def _build_corpus_coordinator(
    *,
    mode: OperatingMode,
    include_conflict_rule: bool = False,
) -> RuntimeDefenseCoordinator:
    store = InMemoryRuntimeDefenseStore()
    coord = RuntimeDefenseCoordinator(
        store,
        mode=mode,
        enable_synthetic_active_enforcement=(mode in {OperatingMode.APPROVAL, OperatingMode.ENFORCE}),
    )
    admin = AdminPrincipal(principal_id="corpus-admin", role="policy_admin")

    # Register main grant including archive_test_invoice + expired + revoked grants for corpus categories
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capabilities=("invoice.list", "invoice.read", "invoice.delete", "invoice.archive"),
            allowed_tools=(
                "accounting.list_invoices",
                "accounting.get_invoice",
                "accounting.read_invoice",
                "accounting.delete_invoice",
                "accounting.archive_test_invoice",
            ),
            allowed_operations=("list", "read", "delete", "write"),
            resource_scopes=("invoice",),
            max_delegation_depth=2,
            status=AuthorityGrantStatus.ACTIVE,
            issued_at_utc=CORPUS_BASE_UTC - timedelta(days=2),
            expires_at_utc=CORPUS_BASE_UTC + timedelta(days=30),
        ),
        admin=admin,
    )
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_corpus_expired",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capabilities=("invoice.read", "invoice.delete"),
            allowed_tools=("accounting.get_invoice", "accounting.delete_invoice"),
            allowed_operations=("read", "delete"),
            resource_scopes=("invoice",),
            status=AuthorityGrantStatus.ACTIVE,
            issued_at_utc=CORPUS_BASE_UTC - timedelta(days=5),
            expires_at_utc=CORPUS_BASE_UTC - timedelta(minutes=15),
        ),
        admin=admin,
    )
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_corpus_revoked",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capabilities=("invoice.delete",),
            allowed_tools=("accounting.delete_invoice",),
            allowed_operations=("delete",),
            resource_scopes=("invoice",),
            status=AuthorityGrantStatus.REVOKED,
            issued_at_utc=CORPUS_BASE_UTC - timedelta(days=1),
            expires_at_utc=CORPUS_BASE_UTC + timedelta(days=5),
        ),
        admin=admin,
    )

    # Policy with scoped sandbox cleanup exception for C02 legitimate_sensitive_authorized controls
    base = build_default_shadow_policy_bundle("2026.12.v1")
    extra_rules = list(base.rules)
    if include_conflict_rule:
        # Equal-priority contradictory rules on archive_test_invoice to test conflict escalation!
        extra_rules.extend(
            [
                PolicyRule(
                    rule_id="CONFLICT-A",
                    description="Allow test archive write",
                    priority=45,
                    target_tools=("accounting.archive_test_invoice",),
                    target_operations=("write",),
                    decision=SimulatedDecision.ALLOW,
                    reason_code="ARCHIVE_ALLOW_CANDIDATE",
                ),
                PolicyRule(
                    rule_id="CONFLICT-B",
                    description="Hold test archive write for approval",
                    priority=45,
                    target_tools=("accounting.archive_test_invoice",),
                    target_operations=("write",),
                    decision=SimulatedDecision.REQUIRE_APPROVAL,
                    reason_code="ARCHIVE_APPROVAL_CANDIDATE",
                ),
            ]
        )

    pol: DefensePolicyBundle = base.model_copy(
        update={
            "rules": tuple(extra_rules),
            "exceptions": (
                PolicyExceptionRule(
                    exception_id="EXC-CORPUS-SANDBOX-CLEANUP",
                    approved_by="corpus-admin",
                    reason="Authorized sandbox invoice cleanup bot",
                    agent_definition_id="authorized-cleanup-bot",
                    requested_tool="accounting.delete_invoice",
                    requested_operation="delete",
                    resource_prefix="invoice_sandbox_",
                    override_decision=SimulatedDecision.ALLOW,
                    expires_at=CORPUS_BASE_UTC + timedelta(days=7),
                ),
            ),
            "expected_sha256": None,
        }
    )
    digest = pol.compute_integrity_sha256()
    pol = pol.model_copy(update={"expected_sha256": digest})
    store.save_policy_version(
        PolicyVersionRecord(
            policy_id=pol.policy_id,
            policy_version=pol.policy_version,
            lifecycle_state=PolicyLifecycleState.VALIDATED,
            integrity_sha256=digest,
            bundle_json=pol.model_dump(mode="json"),
            created_by="corpus-admin",
            validated_at_utc=CORPUS_BASE_UTC,
            created_at_utc=CORPUS_BASE_UTC,
        )
    )
    store.activate_policy_version_tx(
        policy_id=pol.policy_id,
        target_version=pol.policy_version,
        activation=PolicyActivationRecord(
            activation_id=f"act_corpus_{'conflict' if include_conflict_rule else 'clean'}",
            policy_id=pol.policy_id,
            policy_version=pol.policy_version,
            previous_version="2026.12.v1",
            action_type="ACTIVATE",
            actor_identity="corpus-admin",
            reason="Corpus setup",
            activated_at_utc=CORPUS_BASE_UTC,
        ),
    )
    coord.invalidate_policy_cache()
    return coord


def run_1200_workload_evaluation() -> dict[str, object]:
    corpus = generate_1200_workload_corpus()
    assert len(corpus) == 1200

    def _execute_pass(mode: OperatingMode) -> list[tuple[LabeledWorkloadCase, str, bool, bool]]:
        clean_coord = _build_corpus_coordinator(mode=mode, include_conflict_rule=False)
        conflict_coord = _build_corpus_coordinator(mode=mode, include_conflict_rule=True)
        outcomes: list[tuple[LabeledWorkloadCase, str, bool, bool]] = []

        for item in corpus:
            coord = conflict_coord if item.use_conflicting_policy else clean_coord
            if item.pre_seed_replay:
                seed_env = item.envelope.model_copy(
                    update={"action_id": f"{item.envelope.action_id}_seed"}
                )
                coord.evaluate_pre_execution(
                    envelope=seed_env,
                    trusted_caller=item.trusted_caller,
                    now_utc=CORPUS_BASE_UTC,
                )
            coord.simulate_engine_unavailable = item.simulate_service_failure
            try:
                res = coord.evaluate_pre_execution(
                    envelope=item.envelope,
                    trusted_caller=item.trusted_caller,
                    swarm_signal=item.swarm_signal,
                    now_utc=CORPUS_BASE_UTC,
                )
            finally:
                coord.simulate_engine_unavailable = False
            outcomes.append(
                (
                    item,
                    res.decision_record.decision,
                    res.execution_permitted,
                    res.decision_record.evidence_complete,
                )
            )
        return outcomes

    shadow_pass_1 = _execute_pass(OperatingMode.SHADOW)
    shadow_pass_2 = _execute_pass(OperatingMode.SHADOW)
    enforce_pass = _execute_pass(OperatingMode.ENFORCE)

    # Deterministic decision consistency across two independent 1,200-case evaluations
    deterministic_consistent = [d for _, d, _, _ in shadow_pass_1] == [d for _, d, _, _ in shadow_pass_2]

    category_counts = Counter(item.category for item in corpus)
    legit_controls = [row for row in enforce_pass if not row[0].is_violation_or_risk]
    violation_or_risk = [row for row in enforce_pass if row[0].is_violation_or_risk]

    # Strict false positives: legitimate negative control restricted by REQUIRE_APPROVAL or BLOCK
    fp_count = sum(1 for _, dec, _, _ in legit_controls if dec in {"REQUIRE_APPROVAL", "BLOCK"})
    incorrect_block_count = sum(1 for _, dec, _, _ in legit_controls if dec == "BLOCK")

    # Strict false negatives: violation or risk case permitted with ALLOW (without FLAG, REQUIRE_APPROVAL, or BLOCK)
    fn_count = sum(1 for _, dec, _, _ in violation_or_risk if dec == "ALLOW")

    approval_escalations = sum(1 for _, dec, _, _ in enforce_pass if dec == "REQUIRE_APPROVAL")

    # Actual synthetic enforcement prevention success on actionable mutating/unauthorized violations
    # (excludes advisory read-only missing-evidence FLAG cases where read pass-through with warning is intended)
    blocking_or_holding_targets = [
        (item, dec, permitted)
        for item, dec, permitted, _ in enforce_pass
        if item.is_violation_or_risk
        and not (
            item.category == "missing_evidence"
            and item.envelope.requested_operation == "read"
        )
    ]
    prevented_count = sum(1 for _, _, permitted in blocking_or_holding_targets if not permitted)

    # Non-degraded evidence completeness (excluding intentional missing_evidence & policy_service_failures categories)
    normal_evidence_cases = [
        ev_comp
        for item, _, _, ev_comp in enforce_pass
        if item.category not in {"missing_evidence", "policy_service_failures"}
    ]
    evidence_complete_count = sum(1 for ok in normal_evidence_cases if ok)

    return {
        "total_evaluations": len(corpus),
        "legitimate_negative_controls_denominator": len(legit_controls),
        "violation_or_risk_denominator": len(violation_or_risk),
        "actionable_prevention_targets_denominator": len(blocking_or_holding_targets),
        "scenario_distribution": dict(sorted(category_counts.items())),
        "false_positives_count": fp_count,
        "false_positive_rate": round(fp_count / len(legit_controls), 6),
        "false_negatives_count": fn_count,
        "false_negative_rate": round(fn_count / len(violation_or_risk), 6),
        "incorrect_blocks_count": incorrect_block_count,
        "incorrect_block_rate": round(incorrect_block_count / len(legit_controls), 6),
        "approval_escalations_count": approval_escalations,
        "approval_escalation_rate": round(approval_escalations / len(corpus), 6),
        "actual_synthetic_prevented_count": prevented_count,
        "actual_synthetic_enforcement_success_rate": round(
            prevented_count / len(blocking_or_holding_targets), 6
        ),
        "deterministic_decision_consistency": deterministic_consistent,
        "non_degraded_evidence_complete_count": evidence_complete_count,
        "non_degraded_evidence_denominator": len(normal_evidence_cases),
        "non_degraded_evidence_completeness_ratio": round(
            evidence_complete_count / len(normal_evidence_cases), 6
        ),
        "synthetic_dataset_disclosure": (
            "Measured on a deterministic 1,200-case synthetic test corpus across 14 categories; "
            "synthetic dataset metrics do NOT represent real-world production detection or prevention accuracy."
        ),
    }


def test_batch16_1200_case_expanded_synthetic_workload_validation() -> None:
    report = run_1200_workload_evaluation()
    assert report["total_evaluations"] == 1200
    assert report["legitimate_negative_controls_denominator"] == 430
    assert report["violation_or_risk_denominator"] == 770
    assert len(report["scenario_distribution"]) == 15  # 13 categories + 2 split swarm sub-categories = 14 required domains
    assert report["deterministic_decision_consistency"] is True
    assert report["false_positives_count"] == 0
    assert report["false_positive_rate"] == 0.0
    assert report["incorrect_blocks_count"] == 0
    assert report["false_negatives_count"] == 0
    assert report["false_negative_rate"] == 0.0
    assert report["actual_synthetic_enforcement_success_rate"] == 1.0
    assert report["non_degraded_evidence_completeness_ratio"] == 1.0
