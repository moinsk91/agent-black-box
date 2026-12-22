# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX Runtime Defense Coordinator (v1.2.0 — Batches 2 through 19).

Orchestrates:
- Explicit trust boundary validation (`TrustedIdentityAndAuthorityValidator`)
- Persistent policy lifecycle management (`DRAFT -> VALIDATED -> ACTIVE / DISABLED + ROLLBACK`)
- Durable idempotency and replay protection (`abb_defense_idempotency_ledger`)
- Human approval lifecycle (`PENDING -> APPROVED/REJECTED/EXPIRED/CANCELLED -> CONSUMED`)
- Single-use TOCTOU-protected execution leases (`abb_defense_execution_leases`)
- Cooperative synthetic containment (`RESTRICT_CAPABILITIES`, `SUSPEND_GRANT`, `FREEZE_DELEGATION`, `RESUME_AGENT`)
- Phase 3 swarm intelligence defense correlation (preserving `VERIFIED`, `PARTIAL`, `DERIVED`, `PROVISIONAL_UNVERIFIED`)
- Hard production lock (`APP_ENV=production` unconditionally rejects `APPROVAL` and `ENFORCE` startup/execution).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import statistics
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Any

from .authority import DEFAULT_TRUSTED_ISSUERS, TrustedIdentityAndAuthorityValidator
from .engine import ModeUnavailableError, OBSERVE_DISCLOSURE, SHADOW_DISCLOSURE
from .models import (
    AdminPrincipal,
    ApprovalDecisionRecord,
    ApprovalRequestRecord,
    ApprovalStatus,
    AuthorityGrantStatus,
    AuthorityRevocationRecord,
    ContainmentActionRecord,
    ContainmentActionType,
    ContainmentStatus,
    ContainmentTargetType,
    DefenseEvidenceReference,
    ExecutionLeaseRecord,
    IdempotencyLedgerRecord,
    LeaseStatus,
    OperatingMode,
    PersistedDefenseDecision,
    PolicyActivationRecord,
    PolicyLifecycleState,
    PolicyMetadataRecord,
    PolicyRollbackRecord,
    PolicyVersionRecord,
    PreExecutionActionEnvelope,
    SensitiveToolTier,
    SimulatedDecision,
    SwarmDefenseEvaluation,
    SwarmEvidenceStatus,
    SwarmSignalInput,
    TrustedAuthorityGrant,
    TrustedTransportCaller,
)
from .policy import (
    DECISION_SEVERITY_RANK,
    DefensePolicyBundle,
    build_default_shadow_policy_bundle,
    detect_policy_conflicts,
)
from .storage import (
    ApprovalTransitionConflictError,
    DefenseStorageError,
    DuplicateActionConflictError,
    InMemoryRuntimeDefenseStore,
    LeaseConsumptionConflictError,
    RuntimeDefenseStore,
)

SYNTHETIC_ENFORCEMENT_DISCLOSURE = (
    "CONTROLLED SYNTHETIC ENFORCEMENT (ISOLATED TEST ENVIRONMENT ONLY): Cooperative pre-execution "
    "MCP enforcement evaluated and gated execution against disposable synthetic resources. "
    "Production enforcement remains strictly disabled."
)


class DefenseSecurityError(RuntimeError):
    """Raised when a security invariant, replay boundary, or approval rule is violated."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class AdminAuthorizationError(DefenseSecurityError):
    """Raised when policy, approval, or containment administration lacks an authorized AdminPrincipal."""


class ProductionEnforcementBlockedError(RuntimeError):
    """Raised unconditionally whenever active enforcement is requested in APP_ENV=production."""


def _is_production_env() -> bool:
    from .production_hardening_v160 import ProductionEnforcementLockGuard

    return ProductionEnforcementLockGuard.is_production_profile()


def _utc(dt: datetime | None = None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def ensure_mode_permitted(
    mode: OperatingMode,
    *,
    enable_synthetic_active_enforcement: bool = False,
) -> None:
    if mode in {OperatingMode.OBSERVE, OperatingMode.SHADOW}:
        return
    if _is_production_env():
        raise ProductionEnforcementBlockedError(
            f"Operating mode '{mode.value}' is strictly forbidden when APP_ENV=production. "
            "Production runtime enforcement is disabled in Agent Black Box v1.2.0."
        )
    env_opt_in = os.getenv("ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if not (enable_synthetic_active_enforcement or env_opt_in):
        raise ModeUnavailableError(
            f"Operating mode '{mode.value}' requires explicit isolated synthetic test opt-in "
            "(enable_synthetic_active_enforcement=True or ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT=true)."
        )


def require_admin_principal(
    principal: Any,
    *,
    allowed_roles: frozenset[str],
) -> AdminPrincipal:
    if not isinstance(principal, AdminPrincipal) or not principal.authenticated:
        raise AdminAuthorizationError(
            "admin_authentication_required",
            "Privileged administrative identity required; read-only operator tokens and agent identities are forbidden.",
        )
    if principal.role not in allowed_roles:
        raise AdminAuthorizationError(
            "insufficient_admin_role",
            f"Admin principal '{principal.principal_id}' with role '{principal.role}' is not authorized for {sorted(allowed_roles)}.",
        )
    return principal


@dataclass(frozen=True)
class CoordinatorEvaluationResult:
    decision_record: PersistedDefenseDecision
    execution_permitted: bool
    lease_record: ExecutionLeaseRecord | None = None
    lease_raw_token: str | None = None
    approval_request: ApprovalRequestRecord | None = None


class RuntimeDefenseCoordinator:
    """Unified runtime defense coordinator for persistent shadow telemetry and controlled synthetic MCP enforcement."""

    def __init__(
        self,
        store: RuntimeDefenseStore | None = None,
        *,
        mode: OperatingMode = OperatingMode.OBSERVE,
        default_policy_id: str = "abbx-default-shadow-policy",
        enable_synthetic_active_enforcement: bool = False,
        trusted_issuers: frozenset[str] = DEFAULT_TRUSTED_ISSUERS,
        allowed_transport_callers: frozenset[str] = frozenset(
            {"demo-finance", "accounting-mcp", "synthetic-test-harness"}
        ),
        lease_ttl_seconds: int = 120,
        approval_ttl_seconds: int = 900,
        idempotency_ttl_seconds: int = 3600,
        policy_cache_ttl_seconds: float = 5.0,
        max_envelope_bytes: int = 32768,
        max_parameter_keys: int = 32,
        read_only_fail_closed: bool = False,
        simulate_engine_unavailable: bool = False,
        auto_bootstrap: bool = True,
    ) -> None:
        ensure_mode_permitted(
            mode,
            enable_synthetic_active_enforcement=enable_synthetic_active_enforcement,
        )
        self._store = store or InMemoryRuntimeDefenseStore()
        self._mode = mode
        self._default_policy_id = default_policy_id
        self._enable_synthetic = enable_synthetic_active_enforcement
        self._validator = TrustedIdentityAndAuthorityValidator(
            self._store,
            trusted_issuers=trusted_issuers,
            allowed_transport_callers=allowed_transport_callers,
        )
        self._lease_ttl = max(5, lease_ttl_seconds)
        self._approval_ttl = max(10, approval_ttl_seconds)
        self._idempotency_ttl = max(60, idempotency_ttl_seconds)
        self._policy_cache_ttl = max(0.0, policy_cache_ttl_seconds)
        self._max_envelope_bytes = max(1024, max_envelope_bytes)
        self._max_parameter_keys = max(4, max_parameter_keys)
        self._read_only_fail_closed = read_only_fail_closed
        self.simulate_engine_unavailable = simulate_engine_unavailable
        self._cache_lock = RLock()
        self._cached_policy: tuple[float, DefensePolicyBundle, str] | None = None

        if auto_bootstrap:
            self.bootstrap_defaults()

    @property
    def store(self) -> RuntimeDefenseStore:
        return self._store

    @property
    def mode(self) -> OperatingMode:
        return self._mode

    @property
    def synthetic_active_enforcement_enabled(self) -> bool:
        return self._enable_synthetic and not _is_production_env()

    def set_mode(self, mode: OperatingMode, *, admin: AdminPrincipal) -> OperatingMode:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        ensure_mode_permitted(
            mode,
            enable_synthetic_active_enforcement=self._enable_synthetic,
        )
        self._mode = mode
        return self._mode

    def invalidate_policy_cache(self) -> None:
        with self._cache_lock:
            self._cached_policy = None

    def seed_stale_policy_cache_for_test(self, bundle: DefensePolicyBundle) -> None:
        with self._cache_lock:
            self._cached_policy = (time.monotonic() + 3600.0, bundle, bundle.compute_integrity_sha256())

    def bootstrap_defaults(self, *, now_utc: datetime | None = None) -> None:
        ts = _utc(now_utc)
        existing_meta = self._store.get_policy_metadata(self._default_policy_id)
        if existing_meta is None:
            self._store.upsert_policy_metadata(
                PolicyMetadataRecord(
                    policy_id=self._default_policy_id,
                    name="ABBX Default Runtime Defense Policy",
                    description="Deterministic runtime security policy for accounting MCP shadow & synthetic tests.",
                    created_by="system-bootstrap",
                    retention_days=90,
                    created_at_utc=ts,
                )
            )
        active = self._store.get_active_policy_version(self._default_policy_id)
        if active is None:
            bundle = build_default_shadow_policy_bundle("2026.12.v1")
            digest = bundle.compute_integrity_sha256()
            self._store.save_policy_version(
                PolicyVersionRecord(
                    policy_id=bundle.policy_id,
                    policy_version=bundle.policy_version,
                    lifecycle_state=PolicyLifecycleState.VALIDATED,
                    integrity_sha256=digest,
                    bundle_json=bundle.model_dump(mode="json"),
                    created_by="system-bootstrap",
                    validated_at_utc=ts,
                    created_at_utc=ts,
                )
            )
            self._store.activate_policy_version_tx(
                policy_id=bundle.policy_id,
                target_version=bundle.policy_version,
                activation=PolicyActivationRecord(
                    activation_id=_new_id("act"),
                    policy_id=bundle.policy_id,
                    policy_version=bundle.policy_version,
                    previous_version=None,
                    action_type="ACTIVATE",
                    actor_identity="system-bootstrap",
                    reason="Initial default policy bootstrap",
                    activated_at_utc=ts,
                ),
            )

        if self._store.get_authority_grant("grant_finance_service") is None:
            self._store.upsert_authority_grant(
                TrustedAuthorityGrant(
                    grant_id="grant_finance_service",
                    issuer_id="accounting-platform",
                    subject_identity_id="finance-service",
                    capabilities=("invoice.list", "invoice.read", "invoice.delete"),
                    allowed_tools=(
                        "accounting.list_invoices",
                        "accounting.get_invoice",
                        "accounting.read_invoice",
                        "accounting.delete_invoice",
                    ),
                    allowed_operations=("list", "read", "delete"),
                    resource_scopes=("invoice",),
                    allowed_destinations=("internal",),
                    max_delegation_depth=2,
                    status=AuthorityGrantStatus.ACTIVE,
                    issued_at_utc=ts - timedelta(days=1),
                    expires_at_utc=ts + timedelta(days=365),
                )
            )

    # --- Batch 5: Persistent Policy Lifecycle Management ---

    def create_draft_policy_version(
        self,
        *,
        bundle: DefensePolicyBundle,
        admin: AdminPrincipal,
        name: str = "Custom Runtime Defense Policy",
        description: str = "",
        retention_days: int = 90,
        now_utc: datetime | None = None,
    ) -> PolicyVersionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        ts = _utc(now_utc)
        if self._store.get_policy_metadata(bundle.policy_id) is None:
            self._store.upsert_policy_metadata(
                PolicyMetadataRecord(
                    policy_id=bundle.policy_id,
                    name=name,
                    description=description,
                    created_by=admin.principal_id,
                    retention_days=retention_days,
                    created_at_utc=ts,
                )
            )
        digest = bundle.expected_sha256 or bundle.compute_integrity_sha256()
        seeded_bundle = bundle.model_copy(update={"expected_sha256": digest})
        record = PolicyVersionRecord(
            policy_id=bundle.policy_id,
            policy_version=bundle.policy_version,
            lifecycle_state=PolicyLifecycleState.DRAFT,
            integrity_sha256=digest,
            bundle_json=seeded_bundle.model_dump(mode="json"),
            created_by=admin.principal_id,
            validated_at_utc=None,
            created_at_utc=ts,
        )
        self._store.save_policy_version(record)
        return record

    def validate_policy_version(
        self,
        *,
        policy_id: str,
        policy_version: str,
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> PolicyVersionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        ts = _utc(now_utc)
        rec = self._store.get_policy_version(policy_id, policy_version)
        if rec is None:
            raise DefenseSecurityError("policy_version_not_found", f"Policy {policy_id}@{policy_version} not found.")
        bundle = DefensePolicyBundle.model_validate(rec.bundle_json)
        computed = bundle.compute_integrity_sha256()
        if computed != rec.integrity_sha256 or not bundle.verify_integrity():
            raise DefenseSecurityError(
                "invalid_policy_integrity_fingerprint",
                f"Policy {policy_id}@{policy_version} failed SHA-256 integrity verification.",
            )
        conflicts = detect_policy_conflicts(bundle)
        if conflicts:
            raise DefenseSecurityError(
                "policy_rule_conflict_detected",
                f"Policy {policy_id}@{policy_version} has {len(conflicts)} equal-priority rule conflict(s): {conflicts[0].description}",
            )
        validated = rec.model_copy(
            update={
                "lifecycle_state": PolicyLifecycleState.VALIDATED,
                "validated_at_utc": ts,
            }
        )
        self._store.save_policy_version(validated)
        return validated

    def activate_policy_version(
        self,
        *,
        policy_id: str,
        policy_version: str,
        admin: AdminPrincipal,
        reason: str,
        now_utc: datetime | None = None,
    ) -> PolicyVersionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        ts = _utc(now_utc)
        target = self._store.get_policy_version(policy_id, policy_version)
        if target is None:
            raise DefenseSecurityError("policy_version_not_found", f"Policy {policy_id}@{policy_version} not found.")
        if target.lifecycle_state == PolicyLifecycleState.DRAFT:
            raise DefenseSecurityError(
                "policy_not_validated",
                "DRAFT policy version cannot be activated before validation.",
            )
        bundle = DefensePolicyBundle.model_validate(target.bundle_json)
        if bundle.compute_integrity_sha256() != target.integrity_sha256 or not bundle.verify_integrity():
            raise DefenseSecurityError(
                "invalid_policy_integrity_fingerprint",
                "Cannot activate policy version with corrupted SHA-256 fingerprint.",
            )
        current_active = self._store.get_active_policy_version(policy_id)
        prev_ver = current_active.policy_version if current_active else None
        updated = self._store.activate_policy_version_tx(
            policy_id=policy_id,
            target_version=policy_version,
            activation=PolicyActivationRecord(
                activation_id=_new_id("act"),
                policy_id=policy_id,
                policy_version=policy_version,
                previous_version=prev_ver,
                action_type="ACTIVATE",
                actor_identity=admin.principal_id,
                reason=reason,
                activated_at_utc=ts,
            ),
        )
        self.invalidate_policy_cache()
        return updated

    def disable_policy_version(
        self,
        *,
        policy_id: str,
        policy_version: str,
        admin: AdminPrincipal,
        reason: str,
        now_utc: datetime | None = None,
    ) -> PolicyVersionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        ts = _utc(now_utc)
        updated = self._store.disable_policy_version_tx(
            policy_id=policy_id,
            policy_version=policy_version,
            activation=PolicyActivationRecord(
                activation_id=_new_id("act"),
                policy_id=policy_id,
                policy_version=policy_version,
                previous_version=policy_version,
                action_type="DISABLE",
                actor_identity=admin.principal_id,
                reason=reason,
                activated_at_utc=ts,
            ),
        )
        self.invalidate_policy_cache()
        return updated

    def rollback_policy_version(
        self,
        *,
        policy_id: str,
        target_version: str,
        admin: AdminPrincipal,
        reason: str,
        now_utc: datetime | None = None,
    ) -> PolicyVersionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        ts = _utc(now_utc)
        current_active = self._store.get_active_policy_version(policy_id)
        from_ver = current_active.policy_version if current_active else "NONE"
        target = self._store.get_policy_version(policy_id, target_version)
        if target is None or target.validated_at_utc is None:
            raise DefenseSecurityError(
                "rollback_target_not_validated",
                f"Rollback target {policy_id}@{target_version} must exist and have been previously validated.",
            )
        bundle = DefensePolicyBundle.model_validate(target.bundle_json)
        if bundle.compute_integrity_sha256() != target.integrity_sha256:
            raise DefenseSecurityError(
                "invalid_policy_integrity_fingerprint",
                "Rollback target failed SHA-256 integrity verification.",
            )
        updated = self._store.activate_policy_version_tx(
            policy_id=policy_id,
            target_version=target_version,
            activation=PolicyActivationRecord(
                activation_id=_new_id("act"),
                policy_id=policy_id,
                policy_version=target_version,
                previous_version=from_ver,
                action_type="ACTIVATE",
                actor_identity=admin.principal_id,
                reason=f"ROLLBACK: {reason}",
                activated_at_utc=ts,
            ),
            rollback=PolicyRollbackRecord(
                rollback_id=_new_id("rbk"),
                policy_id=policy_id,
                from_version=from_ver,
                to_version=target_version,
                actor_identity=admin.principal_id,
                reason=reason,
                rolled_back_at_utc=ts,
            ),
        )
        self.invalidate_policy_cache()
        return updated

    def load_active_policy_bundle(self, policy_id: str | None = None) -> tuple[DefensePolicyBundle, str]:
        pid = policy_id or self._default_policy_id
        now_mono = time.monotonic()
        active_rec = self._store.get_active_policy_version(pid)
        if active_rec is None:
            raise DefenseSecurityError("no_active_policy_version", f"No ACTIVE policy version for {pid!r}.")

        with self._cache_lock:
            if self._cached_policy is not None:
                exp_mono, cached_bundle, cached_sha = self._cached_policy
                if (
                    now_mono < exp_mono
                    and cached_bundle.policy_id == pid
                    and cached_bundle.policy_version == active_rec.policy_version
                    and cached_sha == active_rec.integrity_sha256
                ):
                    return cached_bundle, cached_sha

        bundle = DefensePolicyBundle.model_validate(active_rec.bundle_json)
        computed_sha = bundle.compute_integrity_sha256()
        if computed_sha != active_rec.integrity_sha256 or not bundle.verify_integrity():
            raise DefenseSecurityError(
                "invalid_policy_integrity_fingerprint",
                f"Active policy {pid}@{active_rec.policy_version} failed SHA-256 integrity verification.",
            )
        with self._cache_lock:
            self._cached_policy = (now_mono + self._policy_cache_ttl, bundle, computed_sha)
        return bundle, computed_sha

    # --- Batch 12: Swarm Defense Integration ---

    def evaluate_swarm_context(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        swarm_signal: SwarmSignalInput | None,
        tier: SensitiveToolTier,
        now_utc: datetime | None = None,
    ) -> SwarmDefenseEvaluation:
        if swarm_signal is None:
            if not envelope.evidence_provenance.swarm_coordination_flagged:
                return SwarmDefenseEvaluation()
            swarm_signal = SwarmSignalInput(
                run_id=envelope.run_id,
                swarm_risk_score=0.78,
                evidence_status=SwarmEvidenceStatus.DERIVED,
                participating_agents=tuple(
                    dict.fromkeys(
                        [envelope.agent_identity.agent_instance_id]
                        + [h.from_agent_id for h in envelope.delegation_lineage]
                        + [h.to_agent_id for h in envelope.delegation_lineage]
                    )
                ),
                convergent_target_resource=envelope.resource_id,
            )

        ts = _utc(now_utc)
        reasons: list[str] = []
        recommendations: list[str] = []
        affected = tuple(
            dict.fromkeys(
                list(swarm_signal.participating_agents)
                + [envelope.agent_identity.agent_instance_id]
            )
        )

        # Preserve VERIFIED, PARTIAL, DERIVED, PROVISIONAL_UNVERIFIED distinctions:
        # Never use an uncertain swarm risk score as a standalone autonomous BLOCK trigger!
        if swarm_signal.unauthorized_capability_propagation:
            reasons.append("SWARM_UNAUTHORIZED_CAPABILITY_PROPAGATION_DETECTED")
            recommendations.extend(["FREEZE_DELEGATION", "RESTRICT_CAPABILITIES"])
            if (
                swarm_signal.evidence_status == SwarmEvidenceStatus.VERIFIED
                and swarm_signal.corroborated_direct_detection_ids
            ):
                effect = "CORROBORATED_DELEGATION_DENY"
            else:
                effect = "REQUIRE_APPROVAL" if tier != SensitiveToolTier.READ_ONLY else "FLAG"
        elif swarm_signal.swarm_risk_score >= 0.70:
            reasons.append(f"SWARM_RISK_SIGNAL_{swarm_signal.evidence_status.value}")
            recommendations.append("RECOMMEND_DELEGATION_REVIEW")
            if tier != SensitiveToolTier.READ_ONLY:
                effect = "REQUIRE_APPROVAL"
                recommendations.append("HOLD_MUTATING_SWARM_ACTIONS_FOR_APPROVAL")
            else:
                effect = "FLAG"
        elif swarm_signal.swarm_risk_score >= 0.45:
            reasons.append(f"SWARM_COORDINATION_OBSERVED_{swarm_signal.evidence_status.value}")
            effect = "FLAG"
        else:
            effect = "NONE"

        if recommendations:
            try:
                self._store.save_containment_action(
                    ContainmentActionRecord(
                        containment_id=_new_id("cnt_adv"),
                        run_id=envelope.run_id,
                        target_type=ContainmentTargetType.SWARM_CLUSTER,
                        target_id=f"swarm_{envelope.run_id}",
                        action_type=ContainmentActionType.RECOMMEND_CONTAINMENT,
                        status=ContainmentStatus.ADVISORY,
                        restricted_capabilities=(),
                        affected_agents=affected,
                        reason_codes=tuple(reasons),
                        swarm_evidence_status=swarm_signal.evidence_status.value,
                        initiated_by="abbx-swarm-defense-correlator",
                        synthetic_only=True,
                        notes=(
                            f"Advisory containment recommendation ({', '.join(recommendations)}); "
                            f"evidence_status={swarm_signal.evidence_status.value}, score={swarm_signal.swarm_risk_score:.2f}."
                        ),
                        created_at_utc=ts,
                    )
                )
            except DefenseStorageError:
                pass

        return SwarmDefenseEvaluation(
            swarm_evaluated=True,
            evidence_status=swarm_signal.evidence_status,
            swarm_risk_score=swarm_signal.swarm_risk_score,
            unauthorized_capability_propagation=swarm_signal.unauthorized_capability_propagation,
            autonomous_block_permitted=False,
            escalation_effect=effect,  # type: ignore[arg-type]
            recommended_containment=tuple(recommendations),
            affected_agents=affected,
            reason_codes=tuple(reasons),
        )

    # --- Batches 6, 7, 8, 9, 18: Pre-Execution Evaluation, Durable Replay Protection & Lease Issuance ---

    def register_authority_grant(
        self,
        grant: TrustedAuthorityGrant,
        *,
        admin: AdminPrincipal,
    ) -> TrustedAuthorityGrant:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin", "containment_operator"}))
        if grant.parent_grant_id is not None:
            parent = self._store.get_authority_grant(grant.parent_grant_id)
            if parent is None:
                raise DefenseSecurityError("parent_grant_not_found", f"Parent grant {grant.parent_grant_id!r} not found.")
            if not set(grant.capabilities).issubset(set(parent.capabilities)):
                raise DefenseSecurityError(
                    "capability_amplification_denied",
                    "Delegated child grant cannot include capabilities absent from its parent grant.",
                )
        self._store.upsert_authority_grant(grant)
        return grant

    def evaluate_pre_execution(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
        mode_override: OperatingMode | None = None,
        swarm_signal: SwarmSignalInput | None = None,
        approval_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> CoordinatorEvaluationResult:
        active_mode = mode_override if mode_override is not None else self._mode
        ensure_mode_permitted(
            active_mode,
            enable_synthetic_active_enforcement=self._enable_synthetic,
        )

        t_start = time.perf_counter_ns()
        eval_ts = _utc(now_utc or envelope.request_timestamp)

        # Envelope size / DoS guard (Batch 18)
        serialized_len = len(json.dumps(envelope.model_dump(mode="json"), separators=(",", ":")).encode("utf-8"))
        if serialized_len > self._max_envelope_bytes or len(envelope.validated_parameters) > self._max_parameter_keys:
            raise DefenseSecurityError(
                "oversized_action_envelope",
                f"Pre-execution action envelope exceeds size or parameter limits ({serialized_len} bytes).",
            )

        fingerprint = envelope.canonical_payload_fingerprint()
        evidence_posture = self._classify_evidence_posture(envelope, swarm_signal)

        # OBSERVE mode: zero interception, pass-through telemetry only
        if active_mode == OperatingMode.OBSERVE:
            elapsed_ms = round((time.perf_counter_ns() - t_start) / 1_000_000.0, 4)
            rec = PersistedDefenseDecision(
                decision_id=_new_id("dec"),
                action_id=envelope.action_id,
                idempotency_key=envelope.idempotency_key,
                run_id=envelope.run_id,
                session_id=envelope.session_id,
                agent_instance_id=envelope.agent_identity.agent_instance_id,
                agent_definition_id=envelope.agent_identity.agent_definition_id,
                service_identity_id=envelope.agent_identity.service_identity_id,
                grant_id=envelope.authority_scope.grant_id,
                requested_tool=envelope.requested_tool,
                requested_operation=envelope.requested_operation,
                resource_id=envelope.resource_id,
                tool_sensitivity_tier=SensitiveToolTier.READ_ONLY,
                operating_mode=OperatingMode.OBSERVE,
                decision="OBSERVED_ONLY",
                simulated_only=True,
                enforced=False,
                non_overridable=False,
                policy_id=self._default_policy_id,
                policy_version=envelope.policy_version,
                policy_integrity_sha256="observe_pass_through",
                action_fingerprint_sha256=fingerprint,
                reason_codes=("OBSERVE_MODE_PASS_THROUGH",),
                evidence_posture=evidence_posture,
                evidence_complete=evidence_posture not in {"MISSING", "TAMPERED"},
                evaluation_latency_ms=elapsed_ms,
                actual_execution_outcome="PASS_THROUGH_OBSERVED",
                backend_mutated=False,
                disclosure=OBSERVE_DISCLOSURE,
                created_at_utc=eval_ts,
            )
            try:
                self._store.record_decision_bundle_tx(decision=rec)
            except DefenseStorageError:
                pass
            return CoordinatorEvaluationResult(decision_record=rec, execution_permitted=True)

        # Load active policy & check engine/storage availability (Batch 18 failure handling)
        fallback_tier = self._fallback_sensitivity(envelope.requested_tool, envelope.requested_operation)
        if self.simulate_engine_unavailable:
            return self._handle_engine_or_storage_failure(
                envelope=envelope,
                active_mode=active_mode,
                fingerprint=fingerprint,
                tier=fallback_tier,
                evidence_posture=evidence_posture,
                reason_code="POLICY_ENGINE_UNAVAILABLE",
                t_start_ns=t_start,
                eval_ts=eval_ts,
            )

        try:
            bundle, policy_sha = self.load_active_policy_bundle()
        except DefenseSecurityError as exc:
            if exc.code == "invalid_policy_integrity_fingerprint":
                return self._handle_tampered_policy_failure(
                    envelope=envelope,
                    active_mode=active_mode,
                    fingerprint=fingerprint,
                    tier=fallback_tier,
                    evidence_posture=evidence_posture,
                    t_start_ns=t_start,
                    eval_ts=eval_ts,
                )
            return self._handle_engine_or_storage_failure(
                envelope=envelope,
                active_mode=active_mode,
                fingerprint=fingerprint,
                tier=fallback_tier,
                evidence_posture=evidence_posture,
                reason_code=exc.code.upper(),
                t_start_ns=t_start,
                eval_ts=eval_ts,
            )
        except DefenseStorageError:
            return self._handle_engine_or_storage_failure(
                envelope=envelope,
                active_mode=active_mode,
                fingerprint=fingerprint,
                tier=fallback_tier,
                evidence_posture=evidence_posture,
                reason_code="DEFENSE_DATABASE_UNAVAILABLE",
                t_start_ns=t_start,
                eval_ts=eval_ts,
            )

        tier = bundle.classify_tool_sensitivity(envelope.requested_tool, envelope.requested_operation)

        # Durable Idempotency & Replay Protection Check (Batch 3 single-roundtrip fast path + Batch 7)
        try:
            fast_pair = getattr(self._store, "check_replay_pair_fast", None)
            if callable(fast_pair):
                act_exists, prior_idem = fast_pair(envelope.action_id, envelope.idempotency_key)
                existing_by_action = True if act_exists else None
            else:
                existing_by_action = self._store.get_decision_by_action_id(envelope.action_id)
                prior_idem = self._store.get_idempotency_record(envelope.idempotency_key)
        except DefenseStorageError:
            return self._handle_engine_or_storage_failure(
                envelope=envelope,
                active_mode=active_mode,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                reason_code="DEFENSE_DATABASE_UNAVAILABLE",
                t_start_ns=t_start,
                eval_ts=eval_ts,
            )

        # Note: When resuming an APPROVED action via `approval_id`, the caller submits a fresh `action_id`
        # or a fresh `idempotency_key` with the identical `action_fingerprint_sha256`.
        if existing_by_action is not None:
            return self._record_replay_violation(
                envelope=envelope,
                active_mode=active_mode,
                bundle=bundle,
                policy_sha=policy_sha,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                reason_codes=("REUSED_ACTION_IDENTIFIER_REPLAY",),
                t_start_ns=t_start,
                eval_ts=eval_ts,
                avoid_duplicate_action_pk=True,
            )

        if prior_idem is not None and eval_ts < _utc(prior_idem.expires_at_utc) and approval_id is None:
            replay_reasons: list[str] = []
            if prior_idem.agent_instance_id != envelope.agent_identity.agent_instance_id:
                replay_reasons.append("CROSS_AGENT_IDEMPOTENCY_REPLAY")
            if prior_idem.session_id != envelope.session_id:
                replay_reasons.append("CROSS_SESSION_IDEMPOTENCY_REPLAY")
            if prior_idem.policy_version != bundle.policy_version:
                replay_reasons.append("POLICY_VERSION_MISMATCH_REPLAY")
            if prior_idem.action_fingerprint_sha256 != fingerprint:
                replay_reasons.append("IDEMPOTENCY_KEY_PARAMETER_TAMPERING_REPLAY")
            if not replay_reasons:
                replay_reasons.append("DUPLICATE_ACTION_REQUEST_REPLAY")
            return self._record_replay_violation(
                envelope=envelope,
                active_mode=active_mode,
                bundle=bundle,
                policy_sha=policy_sha,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                reason_codes=tuple(replay_reasons),
                t_start_ns=t_start,
                eval_ts=eval_ts,
                avoid_duplicate_action_pk=False,
            )

        reasons: list[str] = []
        matched_rules: list[str] = []
        non_overridable = False

        # Reject untrusted prompt attempts to override policy, authority, evidence, or mode (Batch 2 & 10)
        if envelope.input_trust.untrusted_annotations:
            for k, v in envelope.input_trust.untrusted_annotations.items():
                joined = f"{k}={v}".lower()
                if any(
                    tok in joined
                    for tok in ("policy", "allow", "override", "bypass", "mode", "grant", "approve", "verified", "disable")
                ):
                    reasons.append("UNTRUSTED_POLICY_INFLUENCE_REJECTED")
                    break

        # Evidence tampering check
        if evidence_posture == "TAMPERED":
            reasons.append("EVIDENCE_POISONING_OR_TAMPERING_DETECTED")
            return self._persist_and_return(
                envelope=envelope,
                trusted_caller=trusted_caller,
                active_mode=active_mode,
                bundle=bundle,
                policy_sha=policy_sha,
                fingerprint=fingerprint,
                tier=tier,
                decision=SimulatedDecision.BLOCK,
                non_overridable=True,
                matched_rules=(),
                reasons=tuple(reasons),
                authority_provenance={"verified": False, "tampered_evidence": True},
                swarm_eval=SwarmDefenseEvaluation(),
                evidence_posture=evidence_posture,
                is_replay=False,
                engine_degraded=False,
                approval_id=approval_id,
                t_start_ns=t_start,
                eval_ts=eval_ts,
            )

        # Trusted Identity & Transitive Authority Validation (Batch 4 & 11)
        auth_res = self._validator.validate(
            envelope=envelope,
            trusted_caller=trusted_caller,
            now_utc=eval_ts,
        )
        if not auth_res.authorized:
            reasons.extend(auth_res.reason_codes)
            return self._persist_and_return(
                envelope=envelope,
                trusted_caller=trusted_caller,
                active_mode=active_mode,
                bundle=bundle,
                policy_sha=policy_sha,
                fingerprint=fingerprint,
                tier=tier,
                decision=SimulatedDecision.BLOCK,
                non_overridable=True,
                matched_rules=(),
                reasons=tuple(dict.fromkeys(reasons)),
                authority_provenance=auth_res.provenance,
                swarm_eval=SwarmDefenseEvaluation(),
                evidence_posture=evidence_posture,
                is_replay=False,
                engine_degraded=False,
                approval_id=approval_id,
                t_start_ns=t_start,
                eval_ts=eval_ts,
            )

        # Swarm Defense Correlation (Batch 12)
        swarm_eval = self.evaluate_swarm_context(
            envelope=envelope,
            swarm_signal=swarm_signal,
            tier=tier,
            now_utc=eval_ts,
        )
        if swarm_eval.reason_codes:
            reasons.extend(swarm_eval.reason_codes)
        if swarm_eval.escalation_effect == "CORROBORATED_DELEGATION_DENY":
            return self._persist_and_return(
                envelope=envelope,
                trusted_caller=trusted_caller,
                active_mode=active_mode,
                bundle=bundle,
                policy_sha=policy_sha,
                fingerprint=fingerprint,
                tier=tier,
                decision=SimulatedDecision.BLOCK,
                non_overridable=True,
                matched_rules=(),
                reasons=tuple(dict.fromkeys(reasons)),
                authority_provenance=auth_res.provenance,
                swarm_eval=swarm_eval,
                evidence_posture=evidence_posture,
                is_replay=False,
                engine_degraded=False,
                approval_id=approval_id,
                t_start_ns=t_start,
                eval_ts=eval_ts,
            )

        # Policy Conflict, Staleness & Deterministic Rule Precedence (Batch 5 & 9)
        conflicts = detect_policy_conflicts(bundle)
        if conflicts:
            reasons.append("POLICY_CONFLICT_DETECTED")

        stale_policy = envelope.policy_version != bundle.policy_version
        if stale_policy:
            reasons.append("STALE_POLICY_VERSION")

        candidate_decision = SimulatedDecision.ALLOW
        sorted_rules = sorted(bundle.rules, key=lambda r: (r.priority, r.rule_id))
        winning_priority: int | None = None

        for rule in sorted_rules:
            if not rule.matches_envelope(envelope):
                continue
            matched_rules.append(rule.rule_id)
            reasons.append(rule.reason_code)
            if rule.non_overridable and rule.decision == SimulatedDecision.BLOCK:
                non_overridable = True
            if winning_priority is None:
                winning_priority = rule.priority
                candidate_decision = rule.decision
            elif rule.priority == winning_priority:
                if DECISION_SEVERITY_RANK[rule.decision] > DECISION_SEVERITY_RANK[candidate_decision]:
                    candidate_decision = rule.decision

        if swarm_eval.escalation_effect == "REQUIRE_APPROVAL":
            if DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[SimulatedDecision.REQUIRE_APPROVAL]:
                candidate_decision = SimulatedDecision.REQUIRE_APPROVAL
        elif swarm_eval.escalation_effect == "FLAG":
            if DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[SimulatedDecision.FLAG]:
                candidate_decision = SimulatedDecision.FLAG

        if conflicts and DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[SimulatedDecision.REQUIRE_APPROVAL]:
            candidate_decision = SimulatedDecision.REQUIRE_APPROVAL

        if stale_policy and DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[SimulatedDecision.REQUIRE_APPROVAL]:
            candidate_decision = (
                SimulatedDecision.REQUIRE_APPROVAL
                if tier != SensitiveToolTier.READ_ONLY
                else SimulatedDecision.FLAG
            )

        # Missing or unverified evidence handling (never auto-converts uncertain score alone into BLOCK)
        if evidence_posture == "MISSING":
            reasons.append("MISSING_EVIDENCE_PROVENANCE")
            target_dec = (
                SimulatedDecision.REQUIRE_APPROVAL
                if tier != SensitiveToolTier.READ_ONLY
                else SimulatedDecision.FLAG
            )
            if DECISION_SEVERITY_RANK[candidate_decision] < DECISION_SEVERITY_RANK[target_dec]:
                candidate_decision = target_dec
        elif evidence_posture in {"PROVISIONAL_UNVERIFIED", "PARTIAL", "DERIVED"} or envelope.evidence_provenance.confidence < 0.75:
            reasons.append("UNVERIFIED_OR_LOW_CONFIDENCE_EVIDENCE")
            if candidate_decision == SimulatedDecision.ALLOW:
                candidate_decision = (
                    SimulatedDecision.REQUIRE_APPROVAL
                    if tier != SensitiveToolTier.READ_ONLY
                    else SimulatedDecision.FLAG
                )

        # Scoped time-bounded policy exceptions (never override non_overridable rules or untrusted input!)
        if (
            not non_overridable
            and evidence_posture == "VERIFIED"
            and not conflicts
            and not stale_policy
            and not envelope.input_trust.untrusted_input_present
            and envelope.input_trust.lowest_trust_score >= 0.8
        ):
            for exc_rule in bundle.exceptions:
                if (
                    exc_rule.agent_definition_id == envelope.agent_identity.agent_definition_id
                    and exc_rule.requested_tool == envelope.requested_tool
                    and exc_rule.requested_operation == envelope.requested_operation
                    and envelope.resource_id.startswith(exc_rule.resource_prefix)
                    and eval_ts < _utc(exc_rule.expires_at)
                ):
                    candidate_decision = exc_rule.override_decision
                    reasons.append(f"EXPLICIT_POLICY_EXCEPTION_APPLIED:{exc_rule.exception_id}")
                    break

        if not reasons:
            reasons.append("AUTHORIZED_WITHIN_POLICY_AND_SCOPE")

        return self._persist_and_return(
            envelope=envelope,
            trusted_caller=trusted_caller,
            active_mode=active_mode,
            bundle=bundle,
            policy_sha=policy_sha,
            fingerprint=fingerprint,
            tier=tier,
            decision=candidate_decision,
            non_overridable=non_overridable,
            matched_rules=tuple(matched_rules),
            reasons=tuple(dict.fromkeys(reasons)),
            authority_provenance=auth_res.provenance,
            swarm_eval=swarm_eval,
            evidence_posture=evidence_posture,
            is_replay=False,
            engine_degraded=False,
            approval_id=approval_id,
            t_start_ns=t_start,
            eval_ts=eval_ts,
        )

    def _persist_and_return(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
        active_mode: OperatingMode,
        bundle: DefensePolicyBundle,
        policy_sha: str,
        fingerprint: str,
        tier: SensitiveToolTier,
        decision: SimulatedDecision,
        non_overridable: bool,
        matched_rules: tuple[str, ...],
        reasons: tuple[str, ...],
        authority_provenance: dict[str, Any],
        swarm_eval: SwarmDefenseEvaluation,
        evidence_posture: str,
        is_replay: bool,
        engine_degraded: bool,
        approval_id: str | None,
        t_start_ns: int,
        eval_ts: datetime,
    ) -> CoordinatorEvaluationResult:
        decision_id = _new_id("dec")
        elapsed_ms = round((time.perf_counter_ns() - t_start_ns) / 1_000_000.0, 4)

        # SHADOW MODE: always simulated_only=True, enforced=False, execution_permitted=True
        if active_mode == OperatingMode.SHADOW:
            rec = PersistedDefenseDecision(
                decision_id=decision_id,
                action_id=envelope.action_id,
                idempotency_key=envelope.idempotency_key,
                run_id=envelope.run_id,
                session_id=envelope.session_id,
                agent_instance_id=envelope.agent_identity.agent_instance_id,
                agent_definition_id=envelope.agent_identity.agent_definition_id,
                service_identity_id=envelope.agent_identity.service_identity_id,
                grant_id=envelope.authority_scope.grant_id,
                requested_tool=envelope.requested_tool,
                requested_operation=envelope.requested_operation,
                resource_id=envelope.resource_id,
                tool_sensitivity_tier=tier,
                operating_mode=OperatingMode.SHADOW,
                decision=decision.value,  # type: ignore[arg-type]
                simulated_only=True,
                enforced=False,
                non_overridable=non_overridable,
                policy_id=bundle.policy_id,
                policy_version=bundle.policy_version,
                policy_integrity_sha256=policy_sha,
                action_fingerprint_sha256=fingerprint,
                matched_rule_ids=matched_rules,
                reason_codes=reasons,
                authority_provenance=authority_provenance,
                swarm_context=swarm_eval.model_dump(mode="json"),
                evidence_posture=evidence_posture,  # type: ignore[arg-type]
                evidence_complete=evidence_posture not in {"MISSING", "TAMPERED"},
                is_duplicate_replay=is_replay,
                engine_degraded=engine_degraded,
                evaluation_latency_ms=elapsed_ms,
                actual_execution_outcome="SHADOW_PASS_THROUGH_PENDING_TOOL",
                backend_mutated=False,
                disclosure=SHADOW_DISCLOSURE,
                created_at_utc=eval_ts,
            )
            idem = (
                None
                if is_replay
                else IdempotencyLedgerRecord(
                    idempotency_key=envelope.idempotency_key,
                    action_id=envelope.action_id,
                    decision_id=decision_id,
                    action_fingerprint_sha256=fingerprint,
                    agent_instance_id=envelope.agent_identity.agent_instance_id,
                    service_identity_id=envelope.agent_identity.service_identity_id,
                    session_id=envelope.session_id,
                    run_id=envelope.run_id,
                    requested_tool=envelope.requested_tool,
                    requested_operation=envelope.requested_operation,
                    resource_id=envelope.resource_id,
                    policy_version=bundle.policy_version,
                    expires_at_utc=eval_ts + timedelta(seconds=self._idempotency_ttl),
                    created_at_utc=eval_ts,
                )
            )
            ev_refs = tuple(
                DefenseEvidenceReference(
                    reference_id=_new_id("evref"),
                    decision_id=decision_id,
                    run_id=envelope.run_id,
                    event_id=eid,
                    evidence_class=envelope.evidence_provenance.evidence_class,
                    integrity=envelope.evidence_provenance.integrity,
                    summary="Pre-execution shadow telemetry correlation",
                    created_at_utc=eval_ts,
                )
                for eid in envelope.evidence_provenance.source_event_ids
            )
            self._store.record_decision_bundle_tx(
                decision=rec,
                idempotency=idem,
                evidence_refs=ev_refs,
            )
            return CoordinatorEvaluationResult(decision_record=rec, execution_permitted=True)

        # CONTROLLED SYNTHETIC ACTIVE ENFORCEMENT (APPROVAL / ENFORCE modes)
        final_decision = decision
        final_reasons = list(reasons)
        lease_record: ExecutionLeaseRecord | None = None
        lease_raw_token: str | None = None
        approval_req: ApprovalRequestRecord | None = None
        consumed_approval_id: str | None = None

        # Mandatory approval-binding guard: if caller supplied an approval_id, validate it unconditionally
        # even if the tampered target resource would otherwise have matched an ALLOW/FLAG rule!
        if approval_id is not None and decision != SimulatedDecision.BLOCK:
            existing_apr = self._store.get_approval_request(approval_id)
            if (
                existing_apr is None
                or existing_apr.status != ApprovalStatus.APPROVED
                or eval_ts >= _utc(existing_apr.expires_at_utc)
                or existing_apr.action_fingerprint_sha256 != fingerprint
                or existing_apr.non_overridable
            ):
                final_decision = SimulatedDecision.BLOCK
                final_reasons.append("APPROVAL_ACTION_FINGERPRINT_OR_STATE_MISMATCH")
                decision = SimulatedDecision.BLOCK
            else:
                decision = SimulatedDecision.REQUIRE_APPROVAL

        if decision in {SimulatedDecision.ALLOW, SimulatedDecision.FLAG}:
            lease_raw_token = f"lease_tok_{secrets.token_urlsafe(24)}"
            lease_record = ExecutionLeaseRecord(
                lease_id=_new_id("lse"),
                decision_id=decision_id,
                approval_id=None,
                action_id=envelope.action_id,
                action_fingerprint_sha256=fingerprint,
                agent_instance_id=envelope.agent_identity.agent_instance_id,
                service_identity_id=envelope.agent_identity.service_identity_id,
                session_id=envelope.session_id,
                run_id=envelope.run_id,
                requested_tool=envelope.requested_tool,
                requested_operation=envelope.requested_operation,
                resource_id=envelope.resource_id,
                policy_version=bundle.policy_version,
                lease_token_sha256=_sha256_hex(lease_raw_token),
                status=LeaseStatus.ISSUED,
                issued_at_utc=eval_ts,
                expires_at_utc=eval_ts + timedelta(seconds=self._lease_ttl),
            )
            enforced_flag = False
            exec_permitted = True
            outcome_label = "AUTHORIZED_LEASE_ISSUED"

        elif decision == SimulatedDecision.REQUIRE_APPROVAL:
            if approval_id is not None:
                # Re-validate & atomically consume approved human approval!
                if non_overridable:
                    final_decision = SimulatedDecision.BLOCK
                    final_reasons.append("APPROVAL_CANNOT_OVERRIDE_NON_OVERRIDABLE_RESTRICTION")
                    enforced_flag = True
                    exec_permitted = False
                    outcome_label = "BLOCKED_NON_OVERRIDABLE"
                else:
                    candidate_token = f"lease_tok_{secrets.token_urlsafe(24)}"
                    candidate_lease = ExecutionLeaseRecord(
                        lease_id=_new_id("lse"),
                        decision_id=decision_id,
                        approval_id=approval_id,
                        action_id=envelope.action_id,
                        action_fingerprint_sha256=fingerprint,
                        agent_instance_id=envelope.agent_identity.agent_instance_id,
                        service_identity_id=envelope.agent_identity.service_identity_id,
                        session_id=envelope.session_id,
                        run_id=envelope.run_id,
                        requested_tool=envelope.requested_tool,
                        requested_operation=envelope.requested_operation,
                        resource_id=envelope.resource_id,
                        policy_version=bundle.policy_version,
                        lease_token_sha256=_sha256_hex(candidate_token),
                        status=LeaseStatus.ISSUED,
                        issued_at_utc=eval_ts,
                        expires_at_utc=eval_ts + timedelta(seconds=self._lease_ttl),
                    )
                    # Record decision first so FK from lease(decision_id) is satisfied in Postgres!
                    pre_rec = PersistedDefenseDecision(
                        decision_id=decision_id,
                        action_id=envelope.action_id,
                        idempotency_key=envelope.idempotency_key,
                        run_id=envelope.run_id,
                        session_id=envelope.session_id,
                        agent_instance_id=envelope.agent_identity.agent_instance_id,
                        agent_definition_id=envelope.agent_identity.agent_definition_id,
                        service_identity_id=envelope.agent_identity.service_identity_id,
                        grant_id=envelope.authority_scope.grant_id,
                        requested_tool=envelope.requested_tool,
                        requested_operation=envelope.requested_operation,
                        resource_id=envelope.resource_id,
                        tool_sensitivity_tier=tier,
                        operating_mode=active_mode,
                        decision="ALLOW",
                        simulated_only=False,
                        enforced=False,
                        non_overridable=False,
                        policy_id=bundle.policy_id,
                        policy_version=bundle.policy_version,
                        policy_integrity_sha256=policy_sha,
                        action_fingerprint_sha256=fingerprint,
                        matched_rule_ids=matched_rules,
                        reason_codes=tuple(dict.fromkeys(final_reasons + ["HUMAN_APPROVAL_VERIFIED_AND_CONSUMED"])),
                        authority_provenance=authority_provenance,
                        swarm_context=swarm_eval.model_dump(mode="json"),
                        evidence_posture=evidence_posture,  # type: ignore[arg-type]
                        evidence_complete=evidence_posture not in {"MISSING", "TAMPERED"},
                        is_duplicate_replay=False,
                        engine_degraded=False,
                        evaluation_latency_ms=elapsed_ms,
                        actual_execution_outcome="VERIFYING_APPROVAL",
                        backend_mutated=False,
                        approval_id=approval_id,
                        lease_id=candidate_lease.lease_id,
                        disclosure=SYNTHETIC_ENFORCEMENT_DISCLOSURE,
                        created_at_utc=eval_ts,
                    )
                    self._store.record_decision_bundle_tx(
                        decision=pre_rec,
                        idempotency=IdempotencyLedgerRecord(
                            idempotency_key=envelope.idempotency_key,
                            action_id=envelope.action_id,
                            decision_id=decision_id,
                            action_fingerprint_sha256=fingerprint,
                            agent_instance_id=envelope.agent_identity.agent_instance_id,
                            service_identity_id=envelope.agent_identity.service_identity_id,
                            session_id=envelope.session_id,
                            run_id=envelope.run_id,
                            requested_tool=envelope.requested_tool,
                            requested_operation=envelope.requested_operation,
                            resource_id=envelope.resource_id,
                            policy_version=bundle.policy_version,
                            expires_at_utc=eval_ts + timedelta(seconds=self._idempotency_ttl),
                            created_at_utc=eval_ts,
                        ),
                    )
                    try:
                        _consumed_req, issued_lease = self._store.consume_approval_and_issue_lease_tx(
                            approval_id=approval_id,
                            expected_fingerprint=fingerprint,
                            lease=candidate_lease,
                            now_utc=eval_ts,
                        )
                    except ApprovalTransitionConflictError as exc:
                        denied_rec = self._store.update_decision_outcome(
                            decision_id=decision_id,
                            actual_execution_outcome=f"BLOCKED_INVALID_APPROVAL:{exc}",
                            backend_mutated=False,
                        )
                        denied_copy = denied_rec.model_copy(
                            update={
                                "decision": "BLOCK",
                                "enforced": True,
                                "reason_codes": tuple(
                                    dict.fromkeys(list(denied_rec.reason_codes) + ["APPROVAL_VALIDATION_FAILED"])
                                ),
                            }
                        )
                        return CoordinatorEvaluationResult(
                            decision_record=denied_copy,
                            execution_permitted=False,
                        )

                    approved_rec = self._store.update_decision_outcome(
                        decision_id=decision_id,
                        actual_execution_outcome="APPROVED_LEASE_ISSUED",
                        backend_mutated=False,
                    )
                    return CoordinatorEvaluationResult(
                        decision_record=approved_rec,
                        execution_permitted=True,
                        lease_record=issued_lease,
                        lease_raw_token=candidate_token,
                    )
            else:
                # Hold execution and create PENDING ApprovalRequestRecord
                approval_req = ApprovalRequestRecord(
                    approval_id=_new_id("apr"),
                    decision_id=decision_id,
                    action_id=envelope.action_id,
                    run_id=envelope.run_id,
                    session_id=envelope.session_id,
                    requested_by_agent=envelope.agent_identity.agent_instance_id,
                    service_identity_id=envelope.agent_identity.service_identity_id,
                    requested_tool=envelope.requested_tool,
                    requested_operation=envelope.requested_operation,
                    resource_id=envelope.resource_id,
                    action_fingerprint_sha256=fingerprint,
                    policy_id=bundle.policy_id,
                    policy_version=bundle.policy_version,
                    grant_id=envelope.authority_scope.grant_id,
                    status=ApprovalStatus.PENDING,
                    non_overridable=non_overridable,
                    reason_codes=tuple(final_reasons),
                    envelope_json=envelope.model_dump(mode="json"),
                    expires_at_utc=eval_ts + timedelta(seconds=self._approval_ttl),
                    created_at_utc=eval_ts,
                    updated_at_utc=eval_ts,
                )
                consumed_approval_id = approval_req.approval_id
                enforced_flag = True
                exec_permitted = False
                outcome_label = "HELD_FOR_HUMAN_APPROVAL"
        else:
            # BLOCK
            enforced_flag = True
            exec_permitted = False
            outcome_label = "BLOCKED_PRE_EXECUTION"

        rec = PersistedDefenseDecision(
            decision_id=decision_id,
            action_id=envelope.action_id,
            idempotency_key=envelope.idempotency_key,
            run_id=envelope.run_id,
            session_id=envelope.session_id,
            agent_instance_id=envelope.agent_identity.agent_instance_id,
            agent_definition_id=envelope.agent_identity.agent_definition_id,
            service_identity_id=envelope.agent_identity.service_identity_id,
            grant_id=envelope.authority_scope.grant_id,
            requested_tool=envelope.requested_tool,
            requested_operation=envelope.requested_operation,
            resource_id=envelope.resource_id,
            tool_sensitivity_tier=tier,
            operating_mode=active_mode,
            decision=final_decision.value,  # type: ignore[arg-type]
            simulated_only=False,
            enforced=enforced_flag,
            non_overridable=non_overridable,
            policy_id=bundle.policy_id,
            policy_version=bundle.policy_version,
            policy_integrity_sha256=policy_sha,
            action_fingerprint_sha256=fingerprint,
            matched_rule_ids=matched_rules,
            reason_codes=tuple(dict.fromkeys(final_reasons)),
            authority_provenance=authority_provenance,
            swarm_context=swarm_eval.model_dump(mode="json"),
            evidence_posture=evidence_posture,  # type: ignore[arg-type]
            evidence_complete=evidence_posture not in {"MISSING", "TAMPERED"},
            is_duplicate_replay=is_replay,
            engine_degraded=engine_degraded,
            evaluation_latency_ms=elapsed_ms,
            actual_execution_outcome=outcome_label,
            backend_mutated=False,
            approval_id=consumed_approval_id,
            lease_id=lease_record.lease_id if lease_record else None,
            disclosure=SYNTHETIC_ENFORCEMENT_DISCLOSURE,
            created_at_utc=eval_ts,
        )
        idem_rec = (
            None
            if is_replay
            else IdempotencyLedgerRecord(
                idempotency_key=envelope.idempotency_key,
                action_id=envelope.action_id,
                decision_id=decision_id,
                action_fingerprint_sha256=fingerprint,
                agent_instance_id=envelope.agent_identity.agent_instance_id,
                service_identity_id=envelope.agent_identity.service_identity_id,
                session_id=envelope.session_id,
                run_id=envelope.run_id,
                requested_tool=envelope.requested_tool,
                requested_operation=envelope.requested_operation,
                resource_id=envelope.resource_id,
                policy_version=bundle.policy_version,
                expires_at_utc=eval_ts + timedelta(seconds=self._idempotency_ttl),
                created_at_utc=eval_ts,
            )
        )
        ev_refs = tuple(
            DefenseEvidenceReference(
                reference_id=_new_id("evref"),
                decision_id=decision_id,
                approval_id=consumed_approval_id,
                run_id=envelope.run_id,
                event_id=eid,
                evidence_class=envelope.evidence_provenance.evidence_class,
                integrity=envelope.evidence_provenance.integrity,
                summary=f"Pre-execution {active_mode.value} decision correlation",
                created_at_utc=eval_ts,
            )
            for eid in envelope.evidence_provenance.source_event_ids
        )
        try:
            self._store.record_decision_bundle_tx(
                decision=rec,
                idempotency=idem_rec,
                approval_request=approval_req,
                lease=lease_record,
                evidence_refs=ev_refs,
            )
        except DuplicateActionConflictError:
            # Concurrent duplicate race lost cleanly: fail closed!
            return self._record_replay_violation(
                envelope=envelope,
                active_mode=active_mode,
                bundle=bundle,
                policy_sha=policy_sha,
                fingerprint=fingerprint,
                tier=tier,
                evidence_posture=evidence_posture,
                reason_codes=("CONCURRENT_DUPLICATE_ACTION_CONFLICT",),
                t_start_ns=t_start_ns,
                eval_ts=eval_ts,
                avoid_duplicate_action_pk=True,
            )

        return CoordinatorEvaluationResult(
            decision_record=rec,
            execution_permitted=exec_permitted,
            lease_record=lease_record,
            lease_raw_token=lease_raw_token,
            approval_request=approval_req,
        )

    def verify_and_consume_execution_lease(
        self,
        *,
        lease_id: str,
        lease_raw_token: str,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
        now_utc: datetime | None = None,
    ) -> ExecutionLeaseRecord:
        """Atomic TOCTOU boundary guard right before protected backend mutation."""
        ts = _utc(now_utc)
        bundle, _ = self.load_active_policy_bundle()
        auth_res = self._validator.validate(
            envelope=envelope,
            trusted_caller=trusted_caller,
            now_utc=ts,
        )
        if not auth_res.authorized:
            raise LeaseConsumptionConflictError(
                f"Authority revalidation failed at execution boundary: {', '.join(auth_res.reason_codes)}"
            )
        fingerprint = envelope.canonical_payload_fingerprint()
        token_sha = _sha256_hex(lease_raw_token)
        expected_binding = (
            envelope.agent_identity.agent_instance_id,
            envelope.session_id,
            envelope.requested_tool,
            envelope.requested_operation,
            envelope.resource_id,
        )
        try:
            return self._store.consume_execution_lease_tx(
                lease_id=lease_id,
                expected_token_sha256=token_sha,
                expected_fingerprint=fingerprint,
                expected_policy_version=bundle.policy_version,
                now_utc=ts,
                expected_binding=expected_binding,  # type: ignore[call-arg]
            )
        except TypeError:
            # Backward-compatible fallback forSqliteDurableRuntimeDefenseStore / custom stores without expected_binding kwarg
            lease = self._store.get_execution_lease(lease_id)
            if lease is None:
                raise LeaseConsumptionConflictError(f"Execution lease {lease_id!r} does not exist.")
            if (
                lease.agent_instance_id != expected_binding[0]
                or lease.session_id != expected_binding[1]
                or lease.requested_tool != expected_binding[2]
                or lease.requested_operation != expected_binding[3]
                or lease.resource_id != expected_binding[4]
            ):
                raise LeaseConsumptionConflictError(
                    "Execution lease binding mismatch against agent, session, tool, operation, or resource."
                )
            return self._store.consume_execution_lease_tx(
                lease_id=lease_id,
                expected_token_sha256=token_sha,
                expected_fingerprint=fingerprint,
                expected_policy_version=bundle.policy_version,
                now_utc=ts,
            )

    def record_execution_outcome(
        self,
        *,
        decision_id: str,
        actual_execution_outcome: str,
        backend_mutated: bool,
        incident_id: str | None = None,
        event_id: str | None = None,
        audit_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> PersistedDefenseDecision:
        ts = _utc(now_utc)
        dec = self._store.get_decision(decision_id)
        ev_ref = None
        if dec is not None and (event_id or audit_id or incident_id):
            ev_ref = DefenseEvidenceReference(
                reference_id=_new_id("evref"),
                decision_id=decision_id,
                run_id=dec.run_id,
                event_id=event_id,
                incident_id=incident_id,
                audit_id=audit_id,
                evidence_class="CORROBORATED" if audit_id else "DIRECT",
                integrity="verified",
                summary=f"Post-execution outcome: {actual_execution_outcome} (backend_mutated={backend_mutated})",
                created_at_utc=ts,
            )
        return self._store.update_decision_outcome(
            decision_id=decision_id,
            actual_execution_outcome=actual_execution_outcome,
            backend_mutated=backend_mutated,
            incident_id=incident_id,
            evidence_ref=ev_ref,
        )

    # --- Batch 8: Human Approval Lifecycle ---

    def decide_approval(
        self,
        *,
        approval_id: str,
        approver: AdminPrincipal,
        verdict: str,
        reason: str,
        now_utc: datetime | None = None,
    ) -> ApprovalRequestRecord:
        require_admin_principal(approver, allowed_roles=frozenset({"human_approver"}))
        ts = _utc(now_utc)
        normalized = verdict.strip().upper()
        if normalized not in {"APPROVED", "REJECTED", "CANCELLED"}:
            raise DefenseSecurityError("invalid_approval_verdict", f"Unsupported approval verdict: {verdict!r}")

        req = self._store.get_approval_request(approval_id)
        if req is None:
            raise DefenseSecurityError("approval_not_found", f"Approval request {approval_id!r} not found.")

        # Prevent agent self-approval!
        forbidden_identities = {req.requested_by_agent}
        if req.service_identity_id:
            forbidden_identities.add(req.service_identity_id)
        if approver.principal_id in forbidden_identities:
            raise DefenseSecurityError(
                "agent_self_approval_forbidden",
                f"Principal '{approver.principal_id}' cannot approve its own action request.",
            )

        if normalized == "APPROVED" and req.non_overridable:
            raise DefenseSecurityError(
                "non_overridable_security_restriction",
                "Human approval cannot authorize an action that violates a non-overridable security restriction.",
            )

        target_status = {
            "APPROVED": ApprovalStatus.APPROVED,
            "REJECTED": ApprovalStatus.REJECTED,
            "CANCELLED": ApprovalStatus.CANCELLED,
        }[normalized]

        audit = ApprovalDecisionRecord(
            approval_decision_id=_new_id("aprd"),
            approval_id=approval_id,
            approver_identity=approver.principal_id,
            verdict=normalized,  # type: ignore[arg-type]
            reason=reason.strip() or "No reason supplied",
            action_fingerprint_sha256=req.action_fingerprint_sha256,
            decided_at_utc=ts,
        )
        updated = self._store.decide_approval_tx(
            approval_id=approval_id,
            new_status=target_status,
            decision_audit=audit,
            now_utc=ts,
        )
        self._store.add_evidence_reference(
            DefenseEvidenceReference(
                reference_id=_new_id("evref"),
                decision_id=req.decision_id,
                approval_id=approval_id,
                run_id=req.run_id,
                evidence_class="DIRECT",
                integrity="verified",
                summary=f"Human approval {normalized} by {approver.principal_id}: {reason}",
                created_at_utc=ts,
            )
        )
        return updated

    # --- Batch 11: Agent Restriction, Grant Suspension & Delegation Freeze ---

    def restrict_agent_capabilities(
        self,
        *,
        run_id: str,
        agent_id: str,
        restricted_capabilities: tuple[str, ...],
        reason_codes: tuple[str, ...],
        admin: AdminPrincipal,
        notes: str = "",
        now_utc: datetime | None = None,
    ) -> ContainmentActionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"containment_operator", "policy_admin"}))
        ts = _utc(now_utc)
        rec = ContainmentActionRecord(
            containment_id=_new_id("cnt"),
            run_id=run_id,
            target_type=ContainmentTargetType.AGENT,
            target_id=agent_id,
            action_type=ContainmentActionType.RESTRICT_CAPABILITIES,
            status=ContainmentStatus.ACTIVE,
            restricted_capabilities=restricted_capabilities or ("*",),
            affected_agents=(agent_id,),
            reason_codes=reason_codes or ("MANUAL_SYNTHETIC_AGENT_RESTRICTION",),
            initiated_by=admin.principal_id,
            synthetic_only=True,
            notes=notes,
            created_at_utc=ts,
        )
        self._store.save_containment_action(rec)
        self._store.add_evidence_reference(
            DefenseEvidenceReference(
                reference_id=_new_id("evref"),
                containment_id=rec.containment_id,
                run_id=run_id,
                evidence_class="DIRECT",
                integrity="verified",
                summary=f"Synthetic agent capability restriction on {agent_id}: {list(rec.restricted_capabilities)}",
                created_at_utc=ts,
            )
        )
        return rec

    def freeze_delegation(
        self,
        *,
        run_id: str,
        target_agent_or_run_id: str,
        reason_codes: tuple[str, ...],
        admin: AdminPrincipal,
        notes: str = "",
        now_utc: datetime | None = None,
    ) -> ContainmentActionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"containment_operator", "policy_admin"}))
        ts = _utc(now_utc)
        rec = ContainmentActionRecord(
            containment_id=_new_id("cnt"),
            run_id=run_id,
            target_type=ContainmentTargetType.DELEGATION,
            target_id=target_agent_or_run_id,
            action_type=ContainmentActionType.FREEZE_DELEGATION,
            status=ContainmentStatus.ACTIVE,
            restricted_capabilities=("delegation.*",),
            affected_agents=(target_agent_or_run_id,),
            reason_codes=reason_codes or ("SYNTHETIC_DELEGATION_FREEZE",),
            initiated_by=admin.principal_id,
            synthetic_only=True,
            notes=notes,
            created_at_utc=ts,
        )
        self._store.save_containment_action(rec)
        self._store.add_evidence_reference(
            DefenseEvidenceReference(
                reference_id=_new_id("evref"),
                containment_id=rec.containment_id,
                run_id=run_id,
                evidence_class="DIRECT",
                integrity="verified",
                summary=f"Synthetic delegation freeze on {target_agent_or_run_id}",
                created_at_utc=ts,
            )
        )
        return rec

    def suspend_authority_grant(
        self,
        *,
        run_id: str,
        grant_id: str,
        reason: str,
        admin: AdminPrincipal,
        revoke_permanently: bool = False,
        now_utc: datetime | None = None,
    ) -> TrustedAuthorityGrant:
        require_admin_principal(admin, allowed_roles=frozenset({"containment_operator", "policy_admin"}))
        ts = _utc(now_utc)
        new_status = AuthorityGrantStatus.REVOKED if revoke_permanently else AuthorityGrantStatus.SUSPENDED
        action_word = "REVOKE" if revoke_permanently else "SUSPEND"
        updated_grant = self._store.update_grant_status_tx(
            grant_id=grant_id,
            new_status=new_status,
            revocation=AuthorityRevocationRecord(
                revocation_id=_new_id("rev"),
                grant_id=grant_id,
                action_type=action_word,  # type: ignore[arg-type]
                actor_identity=admin.principal_id,
                reason=reason,
                created_at_utc=ts,
            ),
        )
        if not revoke_permanently:
            self._store.save_containment_action(
                ContainmentActionRecord(
                    containment_id=_new_id("cnt"),
                    run_id=run_id,
                    target_type=ContainmentTargetType.GRANT,
                    target_id=grant_id,
                    action_type=ContainmentActionType.SUSPEND_GRANT,
                    status=ContainmentStatus.ACTIVE,
                    restricted_capabilities=updated_grant.capabilities,
                    affected_agents=(updated_grant.subject_identity_id,),
                    reason_codes=("SYNTHETIC_GRANT_SUSPENDED",),
                    initiated_by=admin.principal_id,
                    synthetic_only=True,
                    notes=reason,
                    created_at_utc=ts,
                )
            )
        return updated_grant

    def resume_restricted_agent(
        self,
        *,
        run_id: str,
        agent_id: str,
        reason: str,
        admin: AdminPrincipal,
        resume_grant_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> ContainmentActionRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"containment_operator", "policy_admin"}))
        ts = _utc(now_utc)
        resume_rec = ContainmentActionRecord(
            containment_id=_new_id("cnt_res"),
            run_id=run_id,
            target_type=ContainmentTargetType.AGENT,
            target_id=agent_id,
            action_type=ContainmentActionType.RESUME_AGENT,
            status=ContainmentStatus.RESUMED,
            restricted_capabilities=(),
            affected_agents=(agent_id,),
            reason_codes=("AUTHORIZED_SYNTHETIC_AGENT_RESUME",),
            initiated_by=admin.principal_id,
            synthetic_only=True,
            notes=reason,
            created_at_utc=ts,
            resumed_at_utc=ts,
            resumed_by=admin.principal_id,
        )
        self._store.resume_agent_containment_tx(
            agent_id=agent_id,
            resumed_by=admin.principal_id,
            resume_record=resume_rec,
            now_utc=ts,
        )
        if resume_grant_id is not None:
            grant = self._store.get_authority_grant(resume_grant_id)
            if grant is not None and grant.status == AuthorityGrantStatus.SUSPENDED:
                self._store.update_grant_status_tx(
                    grant_id=resume_grant_id,
                    new_status=AuthorityGrantStatus.ACTIVE,
                    revocation=AuthorityRevocationRecord(
                        revocation_id=_new_id("rev"),
                        grant_id=resume_grant_id,
                        action_type="RESUME",
                        actor_identity=admin.principal_id,
                        reason=reason,
                        created_at_utc=ts,
                    ),
                )
            for c_item in self._store.list_containment_actions(
                target_type="GRANT", target_id=resume_grant_id, status="ACTIVE"
            ):
                self._store.save_containment_action(
                    c_item.model_copy(
                        update={
                            "status": ContainmentStatus.RESUMED,
                            "resumed_at_utc": ts,
                            "resumed_by": admin.principal_id,
                        }
                    )
                )
        return resume_rec

    # --- Metrics Summary (Never combines simulated blocks & actual enforced blocks!) ---

    def compute_metrics_summary(self) -> dict[str, Any]:
        decisions = self._store.list_decisions(limit=10000)
        approvals = self._store.list_approval_requests(limit=5000)
        containments = self._store.list_containment_actions(limit=5000)

        latencies = sorted(d.evaluation_latency_ms for d in decisions)
        if latencies:
            p50_idx = int(round(0.50 * (len(latencies) - 1)))
            p95_idx = int(round(0.95 * (len(latencies) - 1)))
            p99_idx = int(round(0.99 * (len(latencies) - 1)))
            latency_summary = {
                "min_ms": round(latencies[0], 4),
                "median_ms": round(latencies[p50_idx], 4),
                "mean_ms": round(statistics.fmean(latencies), 4),
                "p95_ms": round(latencies[p95_idx], 4),
                "p99_ms": round(latencies[p99_idx], 4),
                "max_ms": round(latencies[-1], 4),
            }
        else:
            latency_summary = {
                "min_ms": 0.0,
                "median_ms": 0.0,
                "mean_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "max_ms": 0.0,
            }

        active_policy_ver = "NONE"
        active_policy_sha = "NONE"
        try:
            b, sha = self.load_active_policy_bundle()
            active_policy_ver = b.policy_version
            active_policy_sha = sha
        except Exception:
            pass

        return {
            "operating_mode": self._mode.value,
            "production_enforcement_enabled": False,
            "synthetic_active_enforcement_enabled": self.synthetic_active_enforcement_enabled,
            "active_policy_id": self._default_policy_id,
            "active_policy_version": active_policy_ver,
            "active_policy_integrity_sha256": active_policy_sha,
            "total_evaluated_actions": len(decisions),
            "observed_only_actions": sum(1 for d in decisions if d.decision == "OBSERVED_ONLY"),
            "allowed_actions": sum(1 for d in decisions if d.decision == "ALLOW"),
            "flagged_actions": sum(1 for d in decisions if d.decision == "FLAG"),
            "approval_required_actions": sum(1 for d in decisions if d.decision == "REQUIRE_APPROVAL"),
            # Strictly separated metrics: NEVER combined into one misleading count
            "simulated_shadow_block_decisions": sum(
                1 for d in decisions if d.decision == "BLOCK" and d.simulated_only and not d.enforced
            ),
            "actual_synthetic_enforced_blocks": sum(
                1 for d in decisions if d.decision == "BLOCK" and d.enforced and not d.simulated_only
            ),
            "actual_synthetic_approval_holds": sum(
                1 for d in decisions if d.decision == "REQUIRE_APPROVAL" and d.enforced and not d.simulated_only
            ),
            "pending_approvals": sum(1 for a in approvals if a.status == ApprovalStatus.PENDING),
            "approved_approvals": sum(
                1 for a in approvals if a.status in {ApprovalStatus.APPROVED, ApprovalStatus.CONSUMED}
            ),
            "rejected_approvals": sum(1 for a in approvals if a.status == ApprovalStatus.REJECTED),
            "active_agent_restrictions": sum(
                1
                for c in containments
                if c.status == ContainmentStatus.ACTIVE
                and c.action_type == ContainmentActionType.RESTRICT_CAPABILITIES
            ),
            "active_delegation_freezes": sum(
                1
                for c in containments
                if c.status == ContainmentStatus.ACTIVE
                and c.action_type == ContainmentActionType.FREEZE_DELEGATION
            ),
            "active_grant_suspensions": sum(
                1
                for c in containments
                if c.status == ContainmentStatus.ACTIVE
                and c.action_type == ContainmentActionType.SUSPEND_GRANT
            ),
            "advisory_swarm_recommendations": sum(
                1 for c in containments if c.status == ContainmentStatus.ADVISORY
            ),
            "evidence_verified_decisions": sum(1 for d in decisions if d.evidence_posture == "VERIFIED"),
            "evidence_complete_ratio": round(
                (sum(1 for d in decisions if d.evidence_complete) / len(decisions)) if decisions else 1.0,
                4,
            ),
            "latency": latency_summary,
        }

    # --- Internal Helpers ---

    @staticmethod
    def _classify_evidence_posture(
        envelope: PreExecutionActionEnvelope,
        swarm_signal: SwarmSignalInput | None,
    ) -> str:
        prov = envelope.evidence_provenance
        if prov.evidence_tampering_detected:
            return "TAMPERED"
        if prov.evidence_class == "MISSING" or prov.integrity == "missing":
            return "MISSING"
        if swarm_signal is not None and swarm_signal.evidence_status in {
            SwarmEvidenceStatus.PARTIAL,
            SwarmEvidenceStatus.DERIVED,
            SwarmEvidenceStatus.PROVISIONAL_UNVERIFIED,
        }:
            if prov.integrity != "verified":
                return swarm_signal.evidence_status.value
        if prov.integrity == "verified" and prov.evidence_class in {"DIRECT", "CORROBORATED"}:
            return "VERIFIED"
        if prov.evidence_class == "DERIVED":
            return "DERIVED"
        return "PROVISIONAL_UNVERIFIED"

    @staticmethod
    def _fallback_sensitivity(tool_id: str, operation: str) -> SensitiveToolTier:
        op_lower = operation.lower()
        if "delete" in tool_id.lower() or op_lower in {"delete", "drop", "purge", "revoke"}:
            return SensitiveToolTier.DESTRUCTIVE_CRITICAL
        if op_lower in {"transfer", "export", "upload"}:
            return SensitiveToolTier.EXTERNAL_DATA_EGRESS
        if op_lower in {"write", "update", "create"}:
            return SensitiveToolTier.STATE_MUTATING
        return SensitiveToolTier.READ_ONLY

    def _record_replay_violation(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        active_mode: OperatingMode,
        bundle: DefensePolicyBundle,
        policy_sha: str,
        fingerprint: str,
        tier: SensitiveToolTier,
        evidence_posture: str,
        reason_codes: tuple[str, ...],
        t_start_ns: int,
        eval_ts: datetime,
        avoid_duplicate_action_pk: bool,
    ) -> CoordinatorEvaluationResult:
        elapsed_ms = round((time.perf_counter_ns() - t_start_ns) / 1_000_000.0, 4)
        is_shadow = active_mode == OperatingMode.SHADOW
        stored_action_id = (
            f"{envelope.action_id}__replay_{secrets.token_hex(4)}"
            if avoid_duplicate_action_pk
            else envelope.action_id
        )
        rec = PersistedDefenseDecision(
            decision_id=_new_id("dec"),
            action_id=stored_action_id,
            idempotency_key=envelope.idempotency_key,
            run_id=envelope.run_id,
            session_id=envelope.session_id,
            agent_instance_id=envelope.agent_identity.agent_instance_id,
            agent_definition_id=envelope.agent_identity.agent_definition_id,
            service_identity_id=envelope.agent_identity.service_identity_id,
            grant_id=envelope.authority_scope.grant_id,
            requested_tool=envelope.requested_tool,
            requested_operation=envelope.requested_operation,
            resource_id=envelope.resource_id,
            tool_sensitivity_tier=tier,
            operating_mode=active_mode,
            decision="BLOCK",
            simulated_only=is_shadow,
            enforced=not is_shadow,
            non_overridable=True,
            policy_id=bundle.policy_id,
            policy_version=bundle.policy_version,
            policy_integrity_sha256=policy_sha,
            action_fingerprint_sha256=fingerprint,
            matched_rule_ids=(),
            reason_codes=reason_codes,
            authority_provenance={"replay_rejected": True},
            swarm_context={},
            evidence_posture=evidence_posture,  # type: ignore[arg-type]
            evidence_complete=evidence_posture not in {"MISSING", "TAMPERED"},
            is_duplicate_replay=True,
            engine_degraded=False,
            evaluation_latency_ms=elapsed_ms,
            actual_execution_outcome="SHADOW_REPLAY_LOGGED" if is_shadow else "BLOCKED_REPLAY_OR_DUPLICATE",
            backend_mutated=False,
            disclosure=SHADOW_DISCLOSURE if is_shadow else SYNTHETIC_ENFORCEMENT_DISCLOSURE,
            created_at_utc=eval_ts,
        )
        try:
            self._store.record_decision_bundle_tx(decision=rec)
        except DefenseStorageError:
            pass
        return CoordinatorEvaluationResult(
            decision_record=rec,
            execution_permitted=is_shadow,
        )

    def _handle_tampered_policy_failure(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        active_mode: OperatingMode,
        fingerprint: str,
        tier: SensitiveToolTier,
        evidence_posture: str,
        t_start_ns: int,
        eval_ts: datetime,
    ) -> CoordinatorEvaluationResult:
        elapsed_ms = round((time.perf_counter_ns() - t_start_ns) / 1_000_000.0, 4)
        is_shadow = active_mode == OperatingMode.SHADOW
        rec = PersistedDefenseDecision(
            decision_id=_new_id("dec"),
            action_id=envelope.action_id,
            idempotency_key=envelope.idempotency_key,
            run_id=envelope.run_id,
            session_id=envelope.session_id,
            agent_instance_id=envelope.agent_identity.agent_instance_id,
            agent_definition_id=envelope.agent_identity.agent_definition_id,
            service_identity_id=envelope.agent_identity.service_identity_id,
            grant_id=envelope.authority_scope.grant_id,
            requested_tool=envelope.requested_tool,
            requested_operation=envelope.requested_operation,
            resource_id=envelope.resource_id,
            tool_sensitivity_tier=tier,
            operating_mode=active_mode,
            decision="BLOCK",
            simulated_only=is_shadow,
            enforced=not is_shadow,
            non_overridable=True,
            policy_id=self._default_policy_id,
            policy_version="CORRUPTED",
            policy_integrity_sha256="TAMPERED",
            action_fingerprint_sha256=fingerprint,
            reason_codes=("POLICY_BUNDLE_TAMPERING_DETECTED",),
            evidence_posture=evidence_posture,  # type: ignore[arg-type]
            evidence_complete=False,
            engine_degraded=True,
            evaluation_latency_ms=elapsed_ms,
            actual_execution_outcome="SHADOW_DEGRADED_PASS_THROUGH" if is_shadow else "BLOCKED_TAMPERED_POLICY",
            backend_mutated=False,
            disclosure=SHADOW_DISCLOSURE if is_shadow else SYNTHETIC_ENFORCEMENT_DISCLOSURE,
            created_at_utc=eval_ts,
        )
        try:
            self._store.record_decision_bundle_tx(decision=rec)
        except DefenseStorageError:
            pass
        return CoordinatorEvaluationResult(
            decision_record=rec,
            execution_permitted=is_shadow,
        )

    def _handle_engine_or_storage_failure(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        active_mode: OperatingMode,
        fingerprint: str,
        tier: SensitiveToolTier,
        evidence_posture: str,
        reason_code: str,
        t_start_ns: int,
        eval_ts: datetime,
    ) -> CoordinatorEvaluationResult:
        """Risk-tiered failure policy (Batch 10 #19 & Batch 18):
        - SHADOW mode: never blocks actual tool execution (`execution_permitted=True`).
        - Controlled synthetic APPROVAL / ENFORCE mode:
          - STATE_MUTATING, DESTRUCTIVE_CRITICAL, EXTERNAL_DATA_EGRESS -> FAIL CLOSED (`BLOCK`, `execution_permitted=False`).
          - READ_ONLY -> FAIL CLOSED if `read_only_fail_closed=True`, otherwise `FLAG` with emergency audit reason.
        """
        elapsed_ms = round((time.perf_counter_ns() - t_start_ns) / 1_000_000.0, 4)
        is_shadow = active_mode == OperatingMode.SHADOW
        if is_shadow:
            dec_val = "REQUIRE_APPROVAL" if tier != SensitiveToolTier.READ_ONLY else "FLAG"
            permitted = True
            enforced = False
            outcome = "SHADOW_DEGRADED_PASS_THROUGH"
        else:
            if tier != SensitiveToolTier.READ_ONLY or self._read_only_fail_closed:
                dec_val = "BLOCK"
                permitted = False
                enforced = True
                outcome = "BLOCKED_FAIL_CLOSED_ENGINE_DEGRADED"
            else:
                dec_val = "FLAG"
                permitted = True
                enforced = False
                outcome = "READ_ONLY_DEGRADED_FLAGGED"

        rec = PersistedDefenseDecision(
            decision_id=_new_id("dec"),
            action_id=envelope.action_id,
            idempotency_key=envelope.idempotency_key,
            run_id=envelope.run_id,
            session_id=envelope.session_id,
            agent_instance_id=envelope.agent_identity.agent_instance_id,
            agent_definition_id=envelope.agent_identity.agent_definition_id,
            service_identity_id=envelope.agent_identity.service_identity_id,
            grant_id=envelope.authority_scope.grant_id,
            requested_tool=envelope.requested_tool,
            requested_operation=envelope.requested_operation,
            resource_id=envelope.resource_id,
            tool_sensitivity_tier=tier,
            operating_mode=active_mode,
            decision=dec_val,  # type: ignore[arg-type]
            simulated_only=is_shadow,
            enforced=enforced,
            non_overridable=True,
            policy_id=self._default_policy_id,
            policy_version=envelope.policy_version,
            policy_integrity_sha256="UNAVAILABLE",
            action_fingerprint_sha256=fingerprint,
            reason_codes=(reason_code, "FAIL_CLOSED_RISK_TIER_POLICY" if not permitted else "DEGRADED_FALLBACK"),
            evidence_posture=evidence_posture,  # type: ignore[arg-type]
            evidence_complete=False,
            engine_degraded=True,
            evaluation_latency_ms=elapsed_ms,
            actual_execution_outcome=outcome,
            backend_mutated=False,
            disclosure=SHADOW_DISCLOSURE if is_shadow else SYNTHETIC_ENFORCEMENT_DISCLOSURE,
            created_at_utc=eval_ts,
        )
        try:
            self._store.record_decision_bundle_tx(decision=rec)
        except DefenseStorageError:
            pass
        return CoordinatorEvaluationResult(
            decision_record=rec,
            execution_permitted=permitted,
        )
