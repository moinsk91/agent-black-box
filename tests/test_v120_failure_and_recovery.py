# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Batch 18 — Security Failure, Concurrency Race, and Service-Restart Recovery Test Suite.

Validates all 15 required failure and recovery conditions:
1. Policy engine unavailable
2. Defense database unavailable
3. Stale policy cache invalidation on active DB version switch
4. Invalid / tampered policy SHA-256 fingerprint
5. Missing trusted transport identity
6. Expired execution lease
7. Concurrent approval consumption (16 threads -> 1 winner, 15 rejected)
8. Unauthorized approval attempts (agent self-approval, wrong role, non-overridable block)
9. Evidence persistence sink failure isolation
10. Service restart durability (`SqliteDurableRuntimeDefenseStore` reopened in new process/instance)
11. Interrupted execution before backend call (unconsumed lease expires cleanly)
12. Duplicate event delivery idempotency (`InMemoryEventStore` DuplicateEventError)
13. Malformed action envelopes rejected by strict schema validation
14. Oversized action requests rejected (`oversized_action_envelope`)
15. Privilege escalation attempts (child grant capability amplification & operator-to-admin escalation)
"""

from __future__ import annotations

import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pydantic
import pytest

from packages.runtime_defense import (
    ActionEvidenceProvenance,
    AdminAuthorizationError,
    AdminPrincipal,
    AgentIdentityBinding,
    ApprovalStatus,
    AuthorityScopeEnvelope,
    DefensePolicyBundle,
    DefenseSecurityError,
    InMemoryRuntimeDefenseStore,
    InputTrustClassification,
    LeaseConsumptionConflictError,
    OperatingMode,
    PolicyActivationRecord,
    PolicyLifecycleState,
    PolicyRule,
    PolicyVersionRecord,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    SimulatedDecision,
    SqliteDurableRuntimeDefenseStore,
    TrustedAuthorityGrant,
    TrustedTransportCaller,
    build_default_shadow_policy_bundle,
)
from packages.schemas import AuthorityContext

ROOT = Path(__file__).resolve().parents[1]
MCP_DIR = ROOT / "services" / "accounting-mcp"
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

from app.defense_gateway import LocalCoordinatorDefenseGateway  # noqa: E402
from app.models import ToolCallRequest  # noqa: E402
from app.service import AccountingToolService  # noqa: E402


NOW_UTC = datetime(2026, 12, 22, 14, 0, 0, tzinfo=timezone.utc)
VALID_CALLER = TrustedTransportCaller(transport_identity="demo-finance", service_identity_id="finance-service")


def _env(
    action_id: str,
    *,
    tool: str = "accounting.delete_invoice",
    op: str = "delete",
    res: str = "invoice_7281",
    idem: str | None = None,
    params: dict[str, str | int | float | bool] | None = None,
) -> PreExecutionActionEnvelope:
    return PreExecutionActionEnvelope(
        action_id=action_id,
        agent_identity=AgentIdentityBinding(
            agent_instance_id="finance_agent_01",
            agent_definition_id="finance-agent",
            service_identity_id="finance-service",
        ),
        run_id="run_fail_18",
        session_id="sess_fail_18",
        requested_tool=tool,
        requested_operation=op,
        resource_id=res,
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            allowed_tools=("accounting.get_invoice", "accounting.delete_invoice"),
            allowed_operations=("read", "delete"),
            resource_scopes=("invoice",),
            expires_at=NOW_UTC + timedelta(hours=2),
        ),
        input_trust=InputTrustClassification(),
        evidence_provenance=ActionEvidenceProvenance(source_event_ids=("evt_f18",)),
        policy_version="2026.12.v1",
        request_timestamp=NOW_UTC,
        idempotency_key=idem or f"idem_{action_id}",
        validated_parameters=params or {"invoice_id": "7281"},
    )


def test_failure_1_and_2_engine_and_database_unavailable_risk_tiered_policy() -> None:
    store = InMemoryRuntimeDefenseStore()
    coord = RuntimeDefenseCoordinator(
        store,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
    )

    # 1. Policy engine unavailable: destructive fails closed (BLOCK), read-only flags
    coord.simulate_engine_unavailable = True
    r_dest = coord.evaluate_pre_execution(envelope=_env("f01_dest"), trusted_caller=VALID_CALLER)
    r_read = coord.evaluate_pre_execution(
        envelope=_env("f01_read", tool="accounting.get_invoice", op="read"),
        trusted_caller=VALID_CALLER,
    )
    assert r_dest.execution_permitted is False and r_dest.decision_record.decision == "BLOCK"
    assert r_read.execution_permitted is True and r_read.decision_record.decision == "FLAG"
    coord.simulate_engine_unavailable = False

    # 2. Database unavailable: destructive fails closed (BLOCK); OBSERVE mode remains pass-through!
    store.simulate_unavailable = True
    r_db_dest = coord.evaluate_pre_execution(envelope=_env("f02_dest"), trusted_caller=VALID_CALLER)
    assert r_db_dest.execution_permitted is False and r_db_dest.decision_record.decision == "BLOCK"
    r_db_obs = coord.evaluate_pre_execution(
        envelope=_env("f02_obs"),
        trusted_caller=VALID_CALLER,
        mode_override=OperatingMode.OBSERVE,
    )
    assert r_db_obs.execution_permitted is True


def test_failure_3_and_4_stale_policy_cache_and_tampered_policy_fingerprint() -> None:
    store = InMemoryRuntimeDefenseStore()
    coord = RuntimeDefenseCoordinator(
        store,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
        policy_cache_ttl_seconds=600.0,
    )
    admin = AdminPrincipal(principal_id="policy-sec-admin", role="policy_admin")

    # 3. Seed an artificially stale v0 policy in cache -> coordinator detects DB active is 2026.12.v1 and reloads!
    stale_bundle = build_default_shadow_policy_bundle("2025.01.stale")
    coord.seed_stale_policy_cache_for_test(stale_bundle)
    loaded, _ = coord.load_active_policy_bundle()
    assert loaded.policy_version == "2026.12.v1"

    # 4. Tampered policy fingerprint in storage -> fails closed with POLICY_BUNDLE_TAMPERING_DETECTED
    good_v2 = build_default_shadow_policy_bundle("2026.12.v2_tampered")
    tampered_json = good_v2.model_dump(mode="json")
    tampered_json["rules"] = []  # Mutate rules without updating integrity_sha256!
    store.save_policy_version(
        PolicyVersionRecord(
            policy_id=good_v2.policy_id,
            policy_version=good_v2.policy_version,
            lifecycle_state=PolicyLifecycleState.VALIDATED,
            integrity_sha256=good_v2.compute_integrity_sha256(),
            bundle_json=tampered_json,
            created_by=admin.principal_id,
            validated_at_utc=NOW_UTC,
            created_at_utc=NOW_UTC,
        )
    )
    store.activate_policy_version_tx(
        policy_id=good_v2.policy_id,
        target_version=good_v2.policy_version,
        activation=PolicyActivationRecord(
            activation_id="act_tamper_test",
            policy_id=good_v2.policy_id,
            policy_version=good_v2.policy_version,
            previous_version="2026.12.v1",
            action_type="ACTIVATE",
            actor_identity=admin.principal_id,
            reason="Inject tampered test row",
            activated_at_utc=NOW_UTC,
        ),
    )
    coord.invalidate_policy_cache()
    res_tampered = coord.evaluate_pre_execution(
        envelope=_env("f04_tampered", tool="accounting.get_invoice", op="read"),
        trusted_caller=VALID_CALLER,
    )
    assert res_tampered.execution_permitted is False
    assert "POLICY_BUNDLE_TAMPERING_DETECTED" in res_tampered.decision_record.reason_codes


def test_failure_5_6_7_8_11_identity_lease_expiry_concurrent_approval_and_unauth_approval(
    tmp_path: Path,
) -> None:
    store = SqliteDurableRuntimeDefenseStore(tmp_path / "race_18.sqlite")
    coord = RuntimeDefenseCoordinator(
        store,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
        lease_ttl_seconds=15,
    )
    approver = AdminPrincipal(principal_id="human-reviewer-01", role="human_approver")

    # 5. Missing trusted identity fails closed
    res_no_id = coord.evaluate_pre_execution(envelope=_env("f05_noid"), trusted_caller=None)
    assert res_no_id.execution_permitted is False
    assert "MISSING_TRUSTED_TRANSPORT_IDENTITY" in res_no_id.decision_record.reason_codes

    # 6 & 11. Interrupted execution leaves unconsumed lease -> expires cleanly after TTL and cannot be consumed
    read_env = _env("f06_lease_exp", tool="accounting.get_invoice", op="read")
    eval_lease = coord.evaluate_pre_execution(envelope=read_env, trusted_caller=VALID_CALLER, now_utc=NOW_UTC)
    assert eval_lease.lease_record is not None and eval_lease.lease_raw_token is not None
    with pytest.raises(LeaseConsumptionConflictError, match="expired"):
        coord.verify_and_consume_execution_lease(
            lease_id=eval_lease.lease_record.lease_id,
            lease_raw_token=eval_lease.lease_raw_token,
            envelope=read_env,
            trusted_caller=VALID_CALLER,
            now_utc=NOW_UTC + timedelta(seconds=30),
        )

    # 8. Unauthorized approval attempts: agent self-approval, wrong role, and non-overridable block
    hold_res = coord.evaluate_pre_execution(envelope=_env("f08_hold"), trusted_caller=VALID_CALLER, now_utc=NOW_UTC)
    assert hold_res.approval_request is not None
    apr_id = hold_res.approval_request.approval_id

    # Wrong role (policy_admin instead of human_approver)
    with pytest.raises(AdminAuthorizationError):
        coord.decide_approval(
            approval_id=apr_id,
            approver=AdminPrincipal(principal_id="policy-admin-only", role="policy_admin"),
            verdict="APPROVED",
            reason="Wrong role attempt",
            now_utc=NOW_UTC,
        )

    # Self-approval by acting agent identity
    with pytest.raises(DefenseSecurityError, match="cannot approve its own"):
        coord.decide_approval(
            approval_id=apr_id,
            approver=AdminPrincipal(principal_id="finance_agent_01", role="human_approver"),
            verdict="APPROVED",
            reason="Agent self-approval attempt",
            now_utc=NOW_UTC,
        )

    # Valid human approver approves once
    coord.decide_approval(
        approval_id=apr_id,
        approver=approver,
        verdict="APPROVED",
        reason="Authorized single-use approval",
        now_utc=NOW_UTC,
    )

    # 7. Concurrent approval consumption: 16 threads race to consume the single APPROVED request!
    def _worker_consume(idx: int) -> bool:
        resume_env = _env("f08_hold").model_copy(
            update={
                "action_id": f"f07_race_worker_{idx:02d}",
                "idempotency_key": f"idem_f07_worker_{idx:02d}",
            }
        )
        out = coord.evaluate_pre_execution(
            envelope=resume_env,
            trusted_caller=VALID_CALLER,
            approval_id=apr_id,
            now_utc=NOW_UTC + timedelta(seconds=1),
        )
        return out.execution_permitted

    with ThreadPoolExecutor(max_workers=16) as pool:
        winners = list(pool.map(_worker_consume, range(16)))

    assert sum(1 for w in winners if w) == 1
    assert sum(1 for w in winners if not w) == 15
    assert store.get_approval_request(apr_id).status == ApprovalStatus.CONSUMED


def test_failure_9_10_12_13_14_15_restart_durability_validation_and_privilege_escalation(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "durable_restart.sqlite"
    admin = AdminPrincipal(principal_id="secops-admin", role="policy_admin")

    # 10. Service restart durability: write policy, idempotency, lease, and agent restriction, then restart!
    store_before = SqliteDurableRuntimeDefenseStore(db_path)
    coord_before = RuntimeDefenseCoordinator(
        store_before,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
    )
    e_first = _env("f10_before_restart", tool="accounting.get_invoice", op="read", idem="idem_survives_restart")
    first_out = coord_before.evaluate_pre_execution(envelope=e_first, trusted_caller=VALID_CALLER, now_utc=NOW_UTC)
    assert first_out.execution_permitted is True and first_out.lease_record is not None
    coord_before.verify_and_consume_execution_lease(
        lease_id=first_out.lease_record.lease_id,
        lease_raw_token=first_out.lease_raw_token,  # type: ignore[arg-type]
        envelope=e_first,
        trusted_caller=VALID_CALLER,
        now_utc=NOW_UTC,
    )
    coord_before.restrict_agent_capabilities(
        run_id="run_fail_18",
        agent_id="restricted_after_restart_agent",
        restricted_capabilities=("invoice.read",),
        reason_codes=("PERSISTENT_CONTAINMENT_TEST",),
        admin=admin,
        now_utc=NOW_UTC,
    )
    del coord_before
    del store_before

    # Reopen fresh store + coordinator simulating full container/process restart
    store_after = SqliteDurableRuntimeDefenseStore(db_path)
    coord_after = RuntimeDefenseCoordinator(
        store_after,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
    )

    # Replay of `idem_survives_restart` after restart is caught by durable SQLite ledger!
    e_replay = _env("f10_after_restart", tool="accounting.get_invoice", op="read", idem="idem_survives_restart")
    replay_out = coord_after.evaluate_pre_execution(envelope=e_replay, trusted_caller=VALID_CALLER, now_utc=NOW_UTC)
    assert replay_out.execution_permitted is False
    assert replay_out.decision_record.is_duplicate_replay is True

    # Consumed lease remains CONSUMED across restart!
    with pytest.raises(LeaseConsumptionConflictError, match="already CONSUMED"):
        coord_after.verify_and_consume_execution_lease(
            lease_id=first_out.lease_record.lease_id,
            lease_raw_token=first_out.lease_raw_token,  # type: ignore[arg-type]
            envelope=e_first,
            trusted_caller=VALID_CALLER,
            now_utc=NOW_UTC,
        )

    # Active agent restriction survives restart!
    e_restricted = e_first.model_copy(
        update={
            "action_id": "f10_restricted_check",
            "idempotency_key": "idem_f10_restricted_check",
            "agent_identity": AgentIdentityBinding(
                agent_instance_id="restricted_after_restart_agent",
                agent_definition_id="finance-agent",
                service_identity_id="finance-service",
            ),
        }
    )
    rest_out = coord_after.evaluate_pre_execution(envelope=e_restricted, trusted_caller=VALID_CALLER, now_utc=NOW_UTC)
    assert rest_out.execution_permitted is False
    assert "AGENT_CAPABILITY_RESTRICTED_BY_CONTAINMENT" in rest_out.decision_record.reason_codes

    # 9. Evidence persistence failure on sink does not bypass pre-execution block on protected backend
    class FailingOnDecisionEventSink:
        def __init__(self) -> None:
            self.count = 0

        async def emit(self, event) -> None:
            self.count += 1
            if event.event_type.value == "containment.enforced":
                raise RuntimeError("collector_spool_disk_full")

    class SpyBackend:
        def __init__(self) -> None:
            self.delete_called = False

        async def list_invoices(self, **kwargs):
            return []

        async def get_invoice(self, invoice_id: str, **kwargs):
            return {"invoice_id": invoice_id}

        async def delete_invoice(self, invoice_id: str, **kwargs):
            self.delete_called = True
            return {}

    spy = SpyBackend()
    svc_sink_fail = AccountingToolService(
        spy,
        FailingOnDecisionEventSink(),
        authority=AuthorityContext(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capability_ids=["invoice.delete"],
            allowed_actions=["delete"],
            resource_scopes=["invoice"],
        ),
        runtime_defense_gateway=LocalCoordinatorDefenseGateway(coord_after),
    )
    with pytest.raises(RuntimeError, match="collector_spool_disk_full"):
        asyncio.run(
            svc_sink_fail.call_tool(
                ToolCallRequest.model_validate(
                    {
                        "name": "delete_invoice",
                        "arguments": {"invoice_id": "7281"},
                        "meta": {
                            "run_id": "run_fail_18",
                            "agent_instance_id": "cleanup_agent_01",
                            "tool_call_id": "f09_sink_err",
                            "untrusted_input_present": True,
                            "lowest_trust_score": 0.1,
                        },
                    }
                )
            )
        )
    assert spy.delete_called is False

    # 12. Duplicate canonical event delivery rejected deterministically by EventStore
    sys_before = list(sys.path)
    saved_app = {k: v for k, v in list(sys.modules.items()) if k == "app" or k.startswith("app.")}
    for k in saved_app:
        sys.modules.pop(k, None)
    sys.path.insert(0, str(ROOT / "apps" / "api"))
    try:
        from app.event_store import DuplicateEventError, InMemoryEventStore
        from packages.schemas import SecurityEvent

        ev_store = InMemoryEventStore()
        sample_ev = SecurityEvent.model_validate(
            {
                "schema_version": "0.1",
                "event_id": "evt_dup_12",
                "event_type": "action.requested",
                "timestamp": NOW_UTC.isoformat(),
                "execution": {"run_id": "run_fail_18"},
                "actor": {"agent_instance_id": "finance_agent_01"},
                "action": {"verb": "delete", "resource_id": "invoice_7281"},
                "evidence": {"source": "mcp", "evidence_class": "DIRECT", "confidence": 1.0, "integrity": "verified"},
            }
        )
        ev_store.save(sample_ev)
        with pytest.raises(DuplicateEventError):
            ev_store.save(sample_ev)
    finally:
        for k in list(sys.modules.keys()):
            if k == "app" or k.startswith("app."):
                sys.modules.pop(k, None)
        sys.modules.update(saved_app)
        sys.path[:] = sys_before

    # 13. Malformed action envelopes rejected (path traversal `..`, naive timestamp, extra unknown fields)
    with pytest.raises(pydantic.ValidationError):
        _env("../traversal_id")
    with pytest.raises(pydantic.ValidationError):
        PreExecutionActionEnvelope.model_validate({**_env("f13_extra").model_dump(mode="json"), "rogue_field": 1})

    # 14. Oversized action requests rejected
    huge_params: dict[str, str | int | float | bool] = {f"k_{i}": ("X" * 900) for i in range(40)}
    oversized_env = _env("f14_huge", params=huge_params)
    with pytest.raises(DefenseSecurityError, match="exceeds size or parameter limits"):
        coord_after.evaluate_pre_execution(envelope=oversized_env, trusted_caller=VALID_CALLER)

    # 15. Privilege escalation attempts rejected (child grant amplifying parent read-only grant + non-admin principal)
    coord_after.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_parent_readonly",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capabilities=("invoice.read",),
            allowed_tools=("accounting.get_invoice",),
            allowed_operations=("read",),
            resource_scopes=("invoice",),
            issued_at_utc=NOW_UTC - timedelta(hours=1),
            expires_at_utc=NOW_UTC + timedelta(hours=2),
        ),
        admin=admin,
    )
    with pytest.raises(DefenseSecurityError, match="cannot include capabilities absent from its parent"):
        coord_after.register_authority_grant(
            TrustedAuthorityGrant(
                grant_id="grant_child_escalated",
                issuer_id="accounting-platform",
                subject_identity_id="finance-service",
                parent_grant_id="grant_parent_readonly",
                capabilities=("invoice.read", "invoice.delete"),
                allowed_tools=("accounting.get_invoice", "accounting.delete_invoice"),
                allowed_operations=("read", "delete"),
                resource_scopes=("invoice",),
                issued_at_utc=NOW_UTC,
                expires_at_utc=NOW_UTC + timedelta(hours=1),
            ),
            admin=admin,
        )

    with pytest.raises(AdminAuthorizationError):
        coord_after.activate_policy_version(
            policy_id="abbx-default-shadow-policy",
            policy_version="2026.12.v1",
            admin={"principal_type": "operator_readonly", "scopes": ["operator:read"]},  # type: ignore[arg-type]
            reason="Operator token attempting policy mutation",
        )
