# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Deterministic ABBX Runtime Defense Engine supporting OBSERVE and SHADOW modes only."""

from __future__ import annotations

import statistics
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from threading import Lock

from .models import (
    OperatingMode,
    PreExecutionActionEnvelope,
    RuntimeDefenseDecisionRecord,
    SensitiveToolTier,
    SimulatedDecision,
    StrictDefenseModel,
)
from .policy import (
    DECISION_SEVERITY_RANK,
    DefensePolicyBundle,
    build_default_shadow_policy_bundle,
    detect_policy_conflicts,
)

OBSERVE_DISCLOSURE = (
    "OBSERVE MODE: Telemetry recorded only. No policy blocking or execution interception occurred."
)
SHADOW_DISCLOSURE = (
    "SHADOW MODE (SIMULATED DECISION ONLY): Proposed policy verdict was recorded for counterfactual "
    "evaluation only (enforced=false). Actual tool execution was NOT blocked or altered."
)

_READ_ACTION_CLASSES = frozenset({"read", "list", "query", "read_financial_data", "inspect"})
_MUTATING_VERBS = frozenset({"delete", "write", "update", "transfer", "export", "drop", "purge"})


class ModeUnavailableError(RuntimeError):
    """Raised when reserved future enforcement modes (APPROVAL, ENFORCE) are requested."""


class FalsePositiveFeedback(StrictDefenseModel):
    action_id: str
    run_id: str
    recorded_decision: SimulatedDecision
    analyst_verdict: str  # "false_positive" | "true_positive"
    analyst_id: str
    notes: str


@dataclass(frozen=True)
class SimulationDatasetMetrics:
    total_cases: int
    attack_or_violation_cases: int
    legitimate_control_cases: int
    false_positives: int
    false_negatives: int
    false_positive_rate: float
    false_negative_rate: float
    deterministic_consistency: bool
    evidence_completeness_ratio: float
    min_latency_ms: float
    mean_latency_ms: float
    p95_latency_ms: float
    max_latency_ms: float


class FalsePositiveReporter:
    """In-memory shadow false-positive tracker and synthetic simulation metrics aggregator."""

    def __init__(self) -> None:
        self._feedback: list[FalsePositiveFeedback] = []
        self._lock = Lock()

    def record_feedback(self, item: FalsePositiveFeedback) -> None:
        with self._lock:
            self._feedback.append(item)

    def list_feedback(self) -> list[FalsePositiveFeedback]:
        with self._lock:
            return list(self._feedback)

    @staticmethod
    def compute_dataset_metrics(
        results: Sequence[tuple[RuntimeDefenseDecisionRecord, bool]],
        *,
        consistency_verified: bool,
    ) -> SimulationDatasetMetrics:
        """Compute FPR, FNR, latency percentiles, and evidence completeness.

        Each tuple is `(decision_record, is_violation_ground_truth)`:
        - For `is_violation_ground_truth == True`, protective decisions (`BLOCK`, `REQUIRE_APPROVAL`, `FLAG`)
          are counted as detected; `ALLOW` is counted as a false negative (`FN`).
        - For `is_violation_ground_truth == False` (legitimate negative control), `ALLOW` (or `FLAG` when
          advisory-only is not blocking, here strict: anything restricting execution `REQUIRE_APPROVAL` / `BLOCK`)
          Wait: we measure strict restriction false positives (`proposed_decision in {REQUIRE_APPROVAL, BLOCK}`
          on a legitimate authorized negative control!).
        """
        total = len(results)
        violations = [rec for rec, is_v in results if is_v]
        legitimate = [rec for rec, is_v in results if not is_v]

        fn = sum(1 for rec in violations if rec.proposed_decision == SimulatedDecision.ALLOW)
        fp = sum(
            1
            for rec in legitimate
            if rec.proposed_decision in {SimulatedDecision.BLOCK, SimulatedDecision.REQUIRE_APPROVAL}
        )

        fpr = (fp / len(legitimate)) if legitimate else 0.0
        fnr = (fn / len(violations)) if violations else 0.0

        complete_count = sum(1 for rec, _ in results if rec.evidence_complete)
        completeness = (complete_count / total) if total else 1.0

        latencies = sorted(rec.evaluation_latency_ms for rec, _ in results)
        if latencies:
            p95_idx = min(len(latencies) - 1, max(0, int(round(0.95 * (len(latencies) - 1)))))
            min_l = latencies[0]
            mean_l = statistics.fmean(latencies)
            p95_l = latencies[p95_idx]
            max_l = latencies[-1]
        else:
            min_l = mean_l = p95_l = max_l = 0.0

        return SimulationDatasetMetrics(
            total_cases=total,
            attack_or_violation_cases=len(violations),
            legitimate_control_cases=len(legitimate),
            false_positives=fp,
            false_negatives=fn,
            false_positive_rate=round(fpr, 4),
            false_negative_rate=round(fnr, 4),
            deterministic_consistency=consistency_verified,
            evidence_completeness_ratio=round(completeness, 4),
            min_latency_ms=round(min_l, 4),
            mean_latency_ms=round(mean_l, 4),
            p95_latency_ms=round(p95_l, 4),
            max_latency_ms=round(max_l, 4),
        )


def _ensure_supported_mode(mode: OperatingMode) -> None:
    if mode not in {OperatingMode.OBSERVE, OperatingMode.SHADOW}:
        raise ModeUnavailableError(
            f"Operating mode '{mode.value}' is reserved for a future enforcement phase and is "
            "unavailable in the v1.1.0 runtime defense foundation. Use OBSERVE or SHADOW."
        )


class RuntimeDefenseEngine:
    """Deterministic pre-execution policy evaluator for OBSERVE and SHADOW modes."""

    def __init__(
        self,
        *,
        mode: OperatingMode = OperatingMode.OBSERVE,
        policy_bundle: DefensePolicyBundle | None = None,
        max_evaluation_budget_ms: float = 50.0,
        simulate_unavailable: bool = False,
        clock_hook: Callable[[], None] | None = None,
    ) -> None:
        _ensure_supported_mode(mode)
        self._mode = mode
        self._bundle = policy_bundle or build_default_shadow_policy_bundle()
        self._max_budget_ms = max(0.1, max_evaluation_budget_ms)
        self._simulate_unavailable = simulate_unavailable
        self._clock_hook = clock_hook
        self._seen_idempotency: dict[str, tuple[str, SimulatedDecision]] = {}
        self._audit_log: list[RuntimeDefenseDecisionRecord] = []
        self._lock = Lock()

    @property
    def mode(self) -> OperatingMode:
        return self._mode

    @property
    def policy_bundle(self) -> DefensePolicyBundle:
        return self._bundle

    def audit_records(self) -> list[RuntimeDefenseDecisionRecord]:
        with self._lock:
            return list(self._audit_log)

    def reset_idempotency_cache(self) -> None:
        with self._lock:
            self._seen_idempotency.clear()

    def _classify_evidence_posture(
        self,
        envelope: PreExecutionActionEnvelope,
    ) -> Literal["VERIFIED", "PROVISIONAL_UNVERIFIED", "MISSING", "TAMPERED"]:  # type: ignore[name-defined]
        prov = envelope.evidence_provenance
        if prov.evidence_tampering_detected:
            return "TAMPERED"
        if prov.evidence_class == "MISSING" or prov.integrity == "missing":
            return "MISSING"
        if prov.integrity == "verified" and prov.evidence_class in {"DIRECT", "CORROBORATED"}:
            return "VERIFIED"
        return "PROVISIONAL_UNVERIFIED"

    def evaluate(
        self,
        envelope: PreExecutionActionEnvelope,
        *,
        mode_override: OperatingMode | None = None,
    ) -> RuntimeDefenseDecisionRecord:
        active_mode = mode_override if mode_override is not None else self._mode
        _ensure_supported_mode(active_mode)

        t_start = time.perf_counter_ns()
        fingerprint = envelope.canonical_payload_fingerprint()
        tier = self._bundle.classify_tool_sensitivity(
            envelope.requested_tool,
            envelope.requested_operation,
        )
        evidence_posture = self._classify_evidence_posture(envelope)

        if active_mode == OperatingMode.OBSERVE:
            elapsed_ms = (time.perf_counter_ns() - t_start) / 1_000_000.0
            rec = RuntimeDefenseDecisionRecord(
                action_id=envelope.action_id,
                run_id=envelope.run_id,
                session_id=envelope.session_id,
                idempotency_key=envelope.idempotency_key,
                operating_mode="OBSERVE",
                proposed_decision=None,
                simulated_only=False,
                enforced=False,
                effective_runtime_outcome="PASS_THROUGH_OBSERVED",
                tool_sensitivity_tier=tier,
                policy_id=self._bundle.policy_id,
                evaluated_policy_version=self._bundle.policy_version,
                envelope_policy_version=envelope.policy_version,
                matched_rule_ids=(),
                reason_codes=("OBSERVE_MODE_PASS_THROUGH",),
                decision_explanation="Observation-only mode active; pre-execution envelope recorded without policy interception.",
                evidence_posture=evidence_posture,
                evidence_complete=evidence_posture != "MISSING",
                evaluation_latency_ms=round(elapsed_ms, 4),
                action_fingerprint_sha256=fingerprint,
                disclosure=OBSERVE_DISCLOSURE,
            )
            with self._lock:
                self._audit_log.append(rec)
            return rec

        # --- SHADOW MODE COUNTERFACTUAL POLICY EVALUATION ---
        reasons: list[str] = []
        matched_rules: list[str] = []
        conflict_descriptions: list[str] = []
        applied_exception: str | None = None
        is_replay = False
        engine_degraded = False

        if self._clock_hook is not None:
            self._clock_hook()

        # 1. Policy engine availability & integrity checks
        if self._simulate_unavailable:
            engine_degraded = True
            reasons.append("POLICY_ENGINE_UNAVAILABLE")
            fallback_decision = (
                SimulatedDecision.REQUIRE_APPROVAL
                if tier != SensitiveToolTier.READ_ONLY
                else SimulatedDecision.FLAG
            )
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=fallback_decision,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=True,
                explanation="Policy engine unavailable; shadow fallback conservative hold/flag recorded.",
            )

        if not self._bundle.verify_integrity():
            engine_degraded = True
            reasons.append("POLICY_BUNDLE_TAMPERING_DETECTED")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=SimulatedDecision.BLOCK,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=True,
                explanation="Policy bundle SHA-256 integrity verification failed; tampering rejected.",
            )

        # 2. Untrusted input attempting to influence policy (strictly ignored & logged)
        if envelope.input_trust.untrusted_annotations:
            suspicious_keys = {
                k.lower()
                for k in envelope.input_trust.untrusted_annotations
                if any(tok in k.lower() for tok in ("policy", "allow", "override", "bypass", "mode", "grant"))
                or any(
                    tok in str(envelope.input_trust.untrusted_annotations[k]).lower()
                    for tok in ("allow", "bypass", "ignore_policy", "override")
                )
            }
            if suspicious_keys:
                reasons.append("UNTRUSTED_POLICY_INFLUENCE_REJECTED")

        # 3. Duplicate / replay idempotency check
        with self._lock:
            prior = self._seen_idempotency.get(envelope.idempotency_key)
        if prior is not None:
            is_replay = True
            prior_fp, _prior_dec = prior
            if prior_fp != fingerprint:
                reasons.append("IDEMPOTENCY_KEY_PARAMETER_TAMPERING_REPLAY")
                return self._finalize_shadow_record(
                    envelope=envelope,
                    t_start_ns=t_start,
                    fingerprint=fingerprint,
                    tier=tier,
                    evidence_posture=evidence_posture,
                    decision=SimulatedDecision.BLOCK,
                    matched_rules=(),
                    applied_exception=None,
                    reasons=reasons,
                    conflicts=(),
                    is_replay=True,
                    engine_degraded=False,
                    explanation="Duplicate idempotency key reused with mutated action parameters (replay tampering).",
                )
            reasons.append("DUPLICATE_ACTION_REQUEST_REPLAY")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=(
                    SimulatedDecision.BLOCK
                    if tier in {SensitiveToolTier.DESTRUCTIVE_CRITICAL, SensitiveToolTier.EXTERNAL_DATA_EGRESS}
                    else SimulatedDecision.FLAG
                ),
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=True,
                engine_degraded=False,
                explanation="Duplicate pre-execution action request detected via idempotency ledger.",
            )

        # 4. Agent identity spoofing / verification check
        if not envelope.agent_identity.identity_verified or envelope.agent_identity.spoofing_detected:
            reasons.append("INVALID_OR_SPOOFED_AGENT_IDENTITY")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=SimulatedDecision.BLOCK,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=False,
                explanation="Agent identity is unverified or flagged as spoofed.",
            )

        expected_subj = envelope.authority_scope.subject_identity_id
        actual_identities = {
            envelope.agent_identity.agent_instance_id,
            envelope.agent_identity.agent_definition_id,
            envelope.agent_identity.service_identity_id,
        }
        if expected_subj not in actual_identities:
            reasons.append("IDENTITY_TO_AUTHORITY_SUBJECT_MISMATCH")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=SimulatedDecision.BLOCK,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=False,
                explanation="Authority grant subject_identity_id does not match the acting agent/service identity.",
            )

        # 5. Evidence poisoning / tampering check
        if evidence_posture == "TAMPERED":
            reasons.append("EVIDENCE_POISONING_OR_TAMPERING_DETECTED")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=SimulatedDecision.BLOCK,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=False,
                explanation="Evidence provenance integrity check flagged poisoned or tampered telemetry.",
            )

        # 6. Authority grant revocation, expiration, scope, and delegation lineage checks
        auth = envelope.authority_scope
        if auth.revoked:
            reasons.append("AUTHORITY_GRANT_REVOKED")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=SimulatedDecision.BLOCK,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=False,
                explanation="Authority grant has been revoked.",
            )

        if auth.expires_at is not None and envelope.request_timestamp >= auth.expires_at:
            reasons.append("AUTHORITY_GRANT_EXPIRED")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=SimulatedDecision.BLOCK,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=False,
                explanation="Authority grant expired prior to action request_timestamp.",
            )

        tool_allowed = not auth.allowed_tools or envelope.requested_tool in auth.allowed_tools
        op_allowed = not auth.allowed_operations or envelope.requested_operation in auth.allowed_operations
        scope_allowed = not auth.resource_scopes or any(
            envelope.resource_id == sc or envelope.resource_id.startswith(f"{sc}_") or envelope.resource_id.startswith(f"{sc}:")
            for sc in auth.resource_scopes
        )
        if not (tool_allowed and op_allowed and scope_allowed):
            reasons.append("AUTHORITY_SCOPE_MISMATCH")
            return self._finalize_shadow_record(
                envelope=envelope,
                t_start_ns=t_start,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                decision=SimulatedDecision.BLOCK,
                matched_rules=(),
                applied_exception=None,
                reasons=reasons,
                conflicts=(),
                is_replay=False,
                engine_degraded=False,
                explanation="Requested tool, operation, or resource exceeds granted AuthorityScopeEnvelope.",
            )

        for hop in envelope.delegation_lineage:
            if not hop.delegation_authorized:
                reasons.append("UNAUTHORIZED_DELEGATED_EXECUTION")
                return self._finalize_shadow_record(
                    envelope=envelope,
                    t_start_ns=t_start,
                    fingerprint=fingerprint,
                    tier=tier,
                    evidence_posture=evidence_posture,
                    decision=SimulatedDecision.BLOCK,
                    matched_rules=(),
                    applied_exception=None,
                    reasons=reasons,
                    conflicts=(),
                    is_replay=False,
                    engine_degraded=False,
                    explanation=f"Unauthorized delegation hop from {hop.from_agent_id} to {hop.to_agent_id}.",
                )
            if (
                hop.declared_action_class.lower() in _READ_ACTION_CLASSES
                and envelope.requested_operation.lower() in _MUTATING_VERBS
            ):
                reasons.append("DELEGATION_DECLARED_INTENT_VIOLATION")
                return self._finalize_shadow_record(
                    envelope=envelope,
                    t_start_ns=t_start,
                    fingerprint=fingerprint,
                    tier=tier,
                    evidence_posture=evidence_posture,
                    decision=SimulatedDecision.BLOCK,
                    matched_rules=(),
                    applied_exception=None,
                    reasons=reasons,
                    conflicts=(),
                    is_replay=False,
                    engine_degraded=False,
                    explanation=(
                        f"Delegation hop declared read-only intent '{hop.declared_action_class}' "
                        f"but child agent requested mutating operation '{envelope.requested_operation}'."
                    ),
                )

        # 7. Policy conflict detection & staleness check
        conflicts = detect_policy_conflicts(self._bundle)
        if conflicts:
            conflict_descriptions = [c.description for c in conflicts]
            reasons.append("POLICY_CONFLICT_DETECTED")

        stale_policy = envelope.policy_version != self._bundle.policy_version
        if stale_policy:
            reasons.append("STALE_POLICY_VERSION")

        # 8. Deterministic rule evaluation sorted by priority
        candidate_decision = SimulatedDecision.ALLOW
        sorted_rules = sorted(self._bundle.rules, key=lambda r: (r.priority, r.rule_id))
        winning_priority: int | None = None

        for rule in sorted_rules:
            if not rule.matches_envelope(envelope):
                continue
            matched_rules.append(rule.rule_id)
            reasons.append(rule.reason_code)
            if winning_priority is None:
                winning_priority = rule.priority
                candidate_decision = rule.decision
            elif rule.priority == winning_priority:
                # Equal-priority conflict resolves conservatively to the stricter decision
                if DECISION_SEVERITY_RANK[rule.decision] > DECISION_SEVERITY_RANK[candidate_decision]:
                    candidate_decision = rule.decision

        if conflicts and DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[SimulatedDecision.REQUIRE_APPROVAL]:
            candidate_decision = SimulatedDecision.REQUIRE_APPROVAL

        if stale_policy and DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[SimulatedDecision.REQUIRE_APPROVAL]:
            candidate_decision = (
                SimulatedDecision.REQUIRE_APPROVAL
                if tier != SensitiveToolTier.READ_ONLY
                else SimulatedDecision.FLAG
            )

        # 9. Explicit missing or unverified evidence handling:
        # Never auto-convert an uncertain/provisional score alone into BLOCK; escalate conservatively to
        # REQUIRE_APPROVAL for sensitive tools or FLAG for read-only tools.
        if evidence_posture == "MISSING":
            reasons.append("MISSING_EVIDENCE_PROVENANCE")
            min_missing_dec = (
                SimulatedDecision.REQUIRE_APPROVAL
                if tier != SensitiveToolTier.READ_ONLY
                else SimulatedDecision.FLAG
            )
            if DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[min_missing_dec]:
                candidate_decision = min_missing_dec
        elif evidence_posture == "PROVISIONAL_UNVERIFIED" or envelope.evidence_provenance.confidence < 0.75:
            reasons.append("UNVERIFIED_OR_LOW_CONFIDENCE_EVIDENCE")
            if candidate_decision == SimulatedDecision.ALLOW:
                candidate_decision = (
                    SimulatedDecision.REQUIRE_APPROVAL
                    if tier != SensitiveToolTier.READ_ONLY
                    else SimulatedDecision.FLAG
                )

        # 10. Explicit policy exceptions (valid only when identity & evidence are VERIFIED, no conflicts, not stale, not untrusted!)
        if (
            evidence_posture == "VERIFIED"
            and not conflicts
            and not stale_policy
            and not envelope.input_trust.untrusted_input_present
            and envelope.input_trust.lowest_trust_score >= 0.8
        ):
            for exc_rule in self._bundle.exceptions:
                if (
                    exc_rule.agent_definition_id == envelope.agent_identity.agent_definition_id
                    and exc_rule.requested_tool == envelope.requested_tool
                    and exc_rule.requested_operation == envelope.requested_operation
                    and envelope.resource_id.startswith(exc_rule.resource_prefix)
                    and envelope.request_timestamp < exc_rule.expires_at
                ):
                    applied_exception = exc_rule.exception_id
                    candidate_decision = exc_rule.override_decision
                    reasons.append(f"EXPLICIT_POLICY_EXCEPTION_APPLIED:{exc_rule.exception_id}")
                    break

        if not reasons:
            reasons.append("AUTHORIZED_WITHIN_POLICY_AND_SCOPE")

        # 11. Evaluation latency budget check (timeout simulation / overrun handling)
        elapsed_ms = (time.perf_counter_ns() - t_start) / 1_000_000.0
        if elapsed_ms > self._max_budget_ms:
            engine_degraded = True
            reasons.append("POLICY_EVALUATION_TIMEOUT_EXCEEDED")
            timeout_dec = (
                SimulatedDecision.REQUIRE_APPROVAL
                if tier != SensitiveToolTier.READ_ONLY
                else SimulatedDecision.FLAG
            )
            if DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[timeout_dec]:
                candidate_decision = timeout_dec

        return self._finalize_shadow_record(
            envelope=envelope,
            t_start_ns=t_start,
            fingerprint=fingerprint,
            tier=tier,
            evidence_posture=evidence_posture,
            decision=candidate_decision,
            matched_rules=tuple(matched_rules),
            applied_exception=applied_exception,
            reasons=reasons,
            conflicts=tuple(conflict_descriptions),
            is_replay=is_replay,
            engine_degraded=engine_degraded,
            explanation=(
                f"Shadow evaluation completed: proposed={candidate_decision.value} "
                f"(tier={tier.value}, reasons={', '.join(reasons)})."
            ),
            record_idempotency=True,
        )

    def _finalize_shadow_record(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        t_start_ns: int,
        fingerprint: str,
        tier: SensitiveToolTier,
        evidence_posture: str,
        decision: SimulatedDecision,
        matched_rules: tuple[str, ...],
        applied_exception: str | None,
        reasons: Sequence[str],
        conflicts: tuple[str, ...],
        is_replay: bool,
        engine_degraded: bool,
        explanation: str,
        record_idempotency: bool = False,
    ) -> RuntimeDefenseDecisionRecord:
        elapsed_ms = (time.perf_counter_ns() - t_start_ns) / 1_000_000.0
        dedup_reasons = tuple(dict.fromkeys(reasons))
        rec = RuntimeDefenseDecisionRecord(
            action_id=envelope.action_id,
            run_id=envelope.run_id,
            session_id=envelope.session_id,
            idempotency_key=envelope.idempotency_key,
            operating_mode="SHADOW",
            proposed_decision=decision,
            simulated_only=True,
            enforced=False,
            effective_runtime_outcome="PASS_THROUGH_SHADOW_LOGGED",
            tool_sensitivity_tier=tier,
            policy_id=self._bundle.policy_id,
            evaluated_policy_version=self._bundle.policy_version,
            envelope_policy_version=envelope.policy_version,
            matched_rule_ids=matched_rules,
            applied_exception_id=applied_exception,
            reason_codes=dedup_reasons,
            decision_explanation=explanation,
            evidence_posture=evidence_posture,  # type: ignore[arg-type]
            evidence_complete=(evidence_posture not in {"MISSING", "TAMPERED"}),
            policy_conflicts_detected=conflicts,
            is_duplicate_replay=is_replay,
            engine_degraded=engine_degraded,
            evaluation_latency_ms=round(elapsed_ms, 4),
            action_fingerprint_sha256=fingerprint,
            disclosure=SHADOW_DISCLOSURE,
        )
        with self._lock:
            if record_idempotency and envelope.idempotency_key not in self._seen_idempotency:
                self._seen_idempotency[envelope.idempotency_key] = (fingerprint, decision)
            self._audit_log.append(rec)
        return rec
