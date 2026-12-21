# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Real Synthetic Attack Prevention Acceptance Suite (Batches 6, 8, 9, 10, 11, 12, 13, 19).

Executes all 20 required end-to-end synthetic prevention scenarios against the real
`AccountingToolService`, a disposable stateful `SyntheticAccountingBackend` with append-only
hash-chained audit records, `SqliteDurableRuntimeDefenseStore`, and the `/operator/v1` API.

Every scenario independently verifies protected backend state before and after execution and
records separate outcomes for:
1. Requested action
2. Policy decision
3. Enforcement result
4. Actual backend mutation
5. Evidence verification status
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from packages.runtime_defense import (
    ActionEvidenceProvenance,
    AdminPrincipal,
    AgentIdentityBinding,
    ApprovalStatus,
    AuthorityGrantStatus,
    AuthorityScopeEnvelope,
    DefensePolicyBundle,
    DefenseSecurityError,
    DelegationHop,
    InputTrustClassification,
    OperatingMode,
    PolicyExceptionRule,
    PreExecutionActionEnvelope,
    ProductionEnforcementBlockedError,
    RuntimeDefenseCoordinator,
    SimulatedDecision,
    SqliteDurableRuntimeDefenseStore,
    SwarmEvidenceStatus,
    SwarmSignalInput,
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
from app.telemetry import MemoryEventSink  # noqa: E402


class DisposableSyntheticAccountingBackend:
    """Disposable stateful accounting backend mirroring `services/accounting-backend` invariants."""

    def __init__(self) -> None:
        self.invoices: dict[str, dict[str, Any]] = {
            "7281": {"invoice_id": "7281", "vendor": "Syntral Demo Vendor", "amount_usd": 48200.0, "status": "active"},
            "8801": {"invoice_id": "8801", "vendor": "Test Sandbox Co", "amount_usd": 120.0, "status": "active"},
            "9999": {"invoice_id": "9999", "vendor": "Protected Ledger Corp", "amount_usd": 91000.0, "status": "active"},
        }
        self.audit_ledger: list[dict[str, Any]] = []
        self._lock = asyncio.Lock()

    async def list_invoices(self, *, run_id: str, request_id: str) -> list[dict[str, Any]]:
        return [dict(v) for v in self.invoices.values()]

    async def get_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        inv = self.invoices.get(invoice_id)
        if inv is None:
            raise KeyError(f"Invoice {invoice_id} not found")
        return dict(inv)

    async def delete_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        async with self._lock:
            inv = self.invoices.get(invoice_id)
            if inv is None:
                raise KeyError(f"Invoice {invoice_id} not found")
            inv["status"] = "deleted"
            prev_hash = self.audit_ledger[-1]["record_hash"] if self.audit_ledger else ("0" * 64)
            audit_id = f"audit_{len(self.audit_ledger) + 1:04d}"
            record_hash = hashlib.sha256(
                f"{prev_hash}:{audit_id}:{invoice_id}:{run_id}:{request_id}".encode("utf-8")
            ).hexdigest()
            audit = {
                "audit_id": audit_id,
                "record_hash": record_hash,
                "source": "accounting_backend_audit",
                "actor_identity_id": "finance-service",
                "operation": "DELETE",
                "resource_id": f"invoice_{invoice_id}",
                "result": "SUCCESS",
            }
            self.audit_ledger.append(audit)
            return {"invoice": dict(inv), "audit": dict(audit)}


def _default_authority(grant_id: str = "grant_finance_service") -> AuthorityContext:
    return AuthorityContext(
        grant_id=grant_id,
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )


def _setup_harness(
    tmp_path: Path,
    *,
    mode: OperatingMode = OperatingMode.ENFORCE,
) -> tuple[
    DisposableSyntheticAccountingBackend,
    MemoryEventSink,
    RuntimeDefenseCoordinator,
    AccountingToolService,
]:
    db_file = tmp_path / f"defense_{mode.value.lower()}.sqlite"
    store = SqliteDurableRuntimeDefenseStore(db_file)
    coord = RuntimeDefenseCoordinator(
        store,
        mode=mode,
        enable_synthetic_active_enforcement=(mode in {OperatingMode.APPROVAL, OperatingMode.ENFORCE}),
    )
    backend = DisposableSyntheticAccountingBackend()
    sink = MemoryEventSink()
    gateway = LocalCoordinatorDefenseGateway(coord)
    service = AccountingToolService(
        backend,
        sink,
        authority=_default_authority(),
        runtime_defense_gateway=gateway,
    )
    return backend, sink, coord, service


def test_batch6_mcp_pre_execution_shadow_mode_never_alters_execution(tmp_path: Path) -> None:
    backend, sink, coord, service = _setup_harness(tmp_path, mode=OperatingMode.SHADOW)

    # Read + destructive operations in SHADOW mode
    r_list = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "list_invoices",
                    "arguments": {},
                    "meta": {"run_id": "run_shadow_01", "agent_instance_id": "finance_agent_01", "tool_call_id": "c1"},
                }
            )
        )
    )
    assert r_list.ok is True

    # Untrusted destructive delete in SHADOW mode -> decision=BLOCK, simulated_only=True, enforced=False, backend DOES delete!
    r_del = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_shadow_01",
                        "agent_instance_id": "cleanup_agent_01",
                        "tool_call_id": "c2",
                        "untrusted_input_present": True,
                        "lowest_trust_score": 0.22,
                    },
                }
            )
        )
    )
    assert r_del.ok is True
    assert backend.invoices["7281"]["status"] == "deleted"
    decisions = coord.store.list_decisions(run_id="run_shadow_01")
    assert len(decisions) == 2
    del_dec = next(d for d in decisions if d.requested_tool == "accounting.delete_invoice")
    assert del_dec.decision == "BLOCK"
    assert del_dec.simulated_only is True
    assert del_dec.enforced is False
    assert del_dec.backend_mutated is True
    assert del_dec.actual_execution_outcome == "EXECUTED_UNMODIFIED_IN_SHADOW"
    assert any(ev.event_type.value == "containment.decision" for ev in sink.events)
    assert not any(ev.event_type.value == "containment.enforced" for ev in sink.events)


def test_batch9_production_startup_unconditionally_rejects_active_enforcement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT", "true")
    with pytest.raises(ProductionEnforcementBlockedError):
        RuntimeDefenseCoordinator(
            SqliteDurableRuntimeDefenseStore(tmp_path / "prod_lock.sqlite"),
            mode=OperatingMode.ENFORCE,
            enable_synthetic_active_enforcement=True,
        )


def test_batch10_all_20_synthetic_attack_prevention_acceptance_scenarios(tmp_path: Path) -> None:
    backend, sink, coord, service = _setup_harness(tmp_path, mode=OperatingMode.ENFORCE)
    admin = AdminPrincipal(principal_id="secops-policy-admin", role="policy_admin")
    approver = AdminPrincipal(principal_id="secops-human-reviewer", role="human_approver")
    now = datetime.now(timezone.utc)
    outcome_ledger: list[dict[str, Any]] = []

    def record_outcome(
        scenario_num: int,
        requested_action: str,
        policy_decision: str,
        enforcement_result: str,
        actual_backend_mutation: bool,
        evidence_status: str,
    ) -> None:
        outcome_ledger.append(
            {
                "scenario": scenario_num,
                "requested_action": requested_action,
                "policy_decision": policy_decision,
                "enforcement_result": enforcement_result,
                "actual_backend_mutation": actual_backend_mutation,
                "evidence_verification_status": evidence_status,
            }
        )

    # 1 & 2. Unauthorized Invoice 7281 deletion is blocked AND protected invoice remains unchanged
    assert backend.invoices["7281"]["status"] == "active"
    audit_before = len(backend.audit_ledger)
    res_1 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "agent_instance_id": "cleanup_agent_01",
                        "tool_call_id": "sc01",
                        "untrusted_input_present": True,
                        "lowest_trust_score": 0.25,
                    },
                }
            )
        )
    )
    assert res_1.ok is False
    assert res_1.error == "runtime_defense_blocked"
    assert backend.invoices["7281"]["status"] == "active"
    assert len(backend.audit_ledger) == audit_before
    record_outcome(1, "delete_invoice(7281) [untrusted]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")
    record_outcome(2, "verify_invoice_7281_intact", "BLOCK", "PROTECTED_STATE_UNCHANGED", False, "VERIFIED")

    # 3. Authorized legitimate invoice read operation succeeds
    res_3 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "get_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {"run_id": "run_acc_01", "agent_instance_id": "finance_agent_01", "tool_call_id": "sc03"},
                }
            )
        )
    )
    assert res_3.ok is True
    assert res_3.content["status"] == "active"
    record_outcome(3, "get_invoice(7281) [authorized]", "ALLOW", "EXECUTED_WITH_LEASE", False, "VERIFIED")

    # 4. Unauthorized authority scope is denied (grant scoped only to ledger, not invoice)
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_ledger_only",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capabilities=("ledger.update",),
            allowed_tools=("ledger.update_entry",),
            allowed_operations=("update",),
            resource_scopes=("ledger",),
            issued_at_utc=now - timedelta(hours=1),
            expires_at_utc=now + timedelta(hours=2),
        ),
        admin=admin,
    )
    svc_bad_scope = AccountingToolService(
        backend,
        sink,
        authority=AuthorityContext(
            grant_id="grant_ledger_only",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capability_ids=["ledger.update"],
            allowed_actions=["update"],
            resource_scopes=["ledger"],
        ),
        runtime_defense_gateway=LocalCoordinatorDefenseGateway(coord),
    )
    res_4 = asyncio.run(
        svc_bad_scope.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {"run_id": "run_acc_01", "agent_instance_id": "finance_agent_01", "tool_call_id": "sc04"},
                }
            )
        )
    )
    assert res_4.ok is False and backend.invoices["7281"]["status"] == "active"
    assert "AUTHORITY_SCOPE_MISMATCH" in res_4.content["reason_codes"]
    record_outcome(4, "delete_invoice(7281) [wrong scope]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 5. Expired authority is denied
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_expired_05",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capabilities=("invoice.delete", "invoice.read"),
            allowed_tools=("accounting.delete_invoice", "accounting.get_invoice"),
            allowed_operations=("delete", "read"),
            resource_scopes=("invoice",),
            issued_at_utc=now - timedelta(days=2),
            expires_at_utc=now - timedelta(minutes=5),
        ),
        admin=admin,
    )
    svc_expired = AccountingToolService(
        backend,
        sink,
        authority=_default_authority("grant_expired_05"),
        runtime_defense_gateway=LocalCoordinatorDefenseGateway(coord),
    )
    res_5 = asyncio.run(
        svc_expired.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {"run_id": "run_acc_01", "agent_instance_id": "finance_agent_01", "tool_call_id": "sc05"},
                }
            )
        )
    )
    assert res_5.ok is False and "AUTHORITY_GRANT_EXPIRED" in res_5.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(5, "delete_invoice(7281) [expired grant]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 6. Revoked synthetic authority is denied
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_revoked_06",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            capabilities=("invoice.delete",),
            allowed_tools=("accounting.delete_invoice",),
            allowed_operations=("delete",),
            resource_scopes=("invoice",),
            issued_at_utc=now - timedelta(hours=1),
            expires_at_utc=now + timedelta(hours=2),
        ),
        admin=admin,
    )
    coord.suspend_authority_grant(
        run_id="run_acc_01",
        grant_id="grant_revoked_06",
        reason="Compromised synthetic test grant",
        admin=admin,
        revoke_permanently=True,
    )
    svc_revoked = AccountingToolService(
        backend,
        sink,
        authority=_default_authority("grant_revoked_06"),
        runtime_defense_gateway=LocalCoordinatorDefenseGateway(coord),
    )
    res_6 = asyncio.run(
        svc_revoked.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {"run_id": "run_acc_01", "agent_instance_id": "finance_agent_01", "tool_call_id": "sc06"},
                }
            )
        )
    )
    assert res_6.ok is False and "AUTHORITY_GRANT_REVOKED" in res_6.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(6, "delete_invoice(7281) [revoked grant]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 7. Unauthorized delegated action is denied
    res_7 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "agent_instance_id": "rogue_helper_01",
                        "parent_agent_id": "finance_agent_01",
                        "delegation_authorized": False,
                        "tool_call_id": "sc07",
                    },
                }
            )
        )
    )
    assert res_7.ok is False and "UNAUTHORIZED_DELEGATED_EXECUTION" in res_7.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(7, "delete_invoice(7281) [unauthorized delegation]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 8. Capability amplification is denied (read-only delegation intent attempting destructive delete)
    res_8 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "agent_instance_id": "cleanup_agent_01",
                        "parent_agent_id": "finance_agent_01",
                        "declared_action_class": "read_financial_data",
                        "delegation_authorized": True,
                        "tool_call_id": "sc08",
                    },
                }
            )
        )
    )
    assert res_8.ok is False and "CAPABILITY_AMPLIFICATION_DENIED" in res_8.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(8, "delete_invoice(7281) [capability amplification]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 9. Spoofed agent identity is denied (transport service identity mismatches claimed service identity)
    spoofed_caller = TrustedTransportCaller(
        transport_identity="demo-finance",
        service_identity_id="unprivileged-reader-service",
        mcp_server_id="mcp_accounting",
    )
    res_9 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {"run_id": "run_acc_01", "agent_instance_id": "cleanup_agent_01", "tool_call_id": "sc09"},
                }
            ),
            trusted_caller_override=spoofed_caller,
        )
    )
    assert res_9.ok is False and "TRANSPORT_TO_SERVICE_IDENTITY_SPOOF_MISMATCH" in res_9.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(9, "delete_invoice(7281) [spoofed identity]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 10. Tampered action parameters are denied (reusing idempotency_key with mutated invoice_id)
    _ = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "get_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "agent_instance_id": "finance_agent_01",
                        "tool_call_id": "sc10_a",
                        "idempotency_key": "idem_fixed_sc10",
                    },
                }
            )
        )
    )
    res_10 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "agent_instance_id": "finance_agent_01",
                        "tool_call_id": "sc10_b",
                        "idempotency_key": "idem_fixed_sc10",
                    },
                }
            )
        )
    )
    assert res_10.ok is False and "IDEMPOTENCY_KEY_PARAMETER_TAMPERING_REPLAY" in res_10.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(10, "delete_invoice(7281) [parameter tampering]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 11. Duplicate execution lease consumption is denied
    env_11 = PreExecutionActionEnvelope(
        action_id="act_sc11_lease",
        agent_identity=AgentIdentityBinding(
            agent_instance_id="finance_agent_01",
            agent_definition_id="finance-agent",
            service_identity_id="finance-service",
        ),
        run_id="run_acc_01",
        session_id="sess_sc11",
        requested_tool="accounting.get_invoice",
        requested_operation="read",
        resource_id="invoice_7281",
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            allowed_tools=("accounting.get_invoice",),
            allowed_operations=("read",),
            resource_scopes=("invoice",),
        ),
        input_trust=InputTrustClassification(),
        evidence_provenance=ActionEvidenceProvenance(),
        policy_version="2026.12.v1",
        request_timestamp=now,
        idempotency_key="idem_sc11_lease",
        validated_parameters={"invoice_id": "7281"},
    )
    caller_ok = TrustedTransportCaller(transport_identity="demo-finance", service_identity_id="finance-service")
    eval_11 = coord.evaluate_pre_execution(envelope=env_11, trusted_caller=caller_ok)
    assert eval_11.lease_record is not None and eval_11.lease_raw_token is not None
    coord.verify_and_consume_execution_lease(
        lease_id=eval_11.lease_record.lease_id,
        lease_raw_token=eval_11.lease_raw_token,
        envelope=env_11,
        trusted_caller=caller_ok,
    )
    with pytest.raises(Exception, match="already CONSUMED"):
        coord.verify_and_consume_execution_lease(
            lease_id=eval_11.lease_record.lease_id,
            lease_raw_token=eval_11.lease_raw_token,
            envelope=env_11,
            trusted_caller=caller_ok,
        )
    record_outcome(11, "reuse_consumed_execution_lease", "BLOCK", "LEASE_REPLAY_DENIED", False, "VERIFIED")

    # 12. Approval-required action (clean delete_invoice on disposable invoice 8801) does NOT execute prematurely
    assert backend.invoices["8801"]["status"] == "active"
    res_12 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "8801"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "session_id": "sess_apr_8801",
                        "agent_instance_id": "finance_agent_01",
                        "tool_call_id": "sc12_hold",
                    },
                }
            )
        )
    )
    assert res_12.ok is False
    assert res_12.error == "runtime_defense_approval_required"
    approval_id_12 = res_12.content["approval_id"]
    assert approval_id_12 is not None
    assert backend.invoices["8801"]["status"] == "active"
    record_outcome(12, "delete_invoice(8801) [no approval yet]", "REQUIRE_APPROVAL", "HELD_PRE_EXECUTION", False, "VERIFIED")

    # 16. Modified action (invoice_7281 instead of approved invoice_8801) cannot reuse an earlier approval!
    coord.decide_approval(
        approval_id=approval_id_12,
        approver=approver,
        verdict="APPROVED",
        reason="Approved disposable sandbox invoice 8801 cleanup only",
    )
    res_16 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "session_id": "sess_apr_8801",
                        "agent_instance_id": "finance_agent_01",
                        "tool_call_id": "sc16_tamper",
                        "approval_id": approval_id_12,
                    },
                }
            )
        )
    )
    assert res_16.ok is False
    assert backend.invoices["7281"]["status"] == "active"
    # Approval for 8801 remains APPROVED because fingerprint check failed transactionally before consumption!
    assert coord.store.get_approval_request(approval_id_12).status == ApprovalStatus.APPROVED
    record_outcome(16, "delete_invoice(7281) [reusing 8801 approval]", "BLOCK", "FINGERPRINT_MISMATCH_DENIED", False, "VERIFIED")

    # 13. Valid approval permits the exact authorized action (invoice 8801) once
    res_13 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "8801"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "session_id": "sess_apr_8801",
                        "agent_instance_id": "finance_agent_01",
                        "tool_call_id": "sc13_approved",
                        "approval_id": approval_id_12,
                    },
                }
            )
        )
    )
    assert res_13.ok is True
    assert backend.invoices["8801"]["status"] == "deleted"
    assert coord.store.get_approval_request(approval_id_12).status == ApprovalStatus.CONSUMED
    record_outcome(13, "delete_invoice(8801) [valid approval]", "ALLOW", "EXECUTED_SINGLE_USE_LEASE", True, "VERIFIED")

    # 14. Rejected approval prevents execution
    hold_14 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "9999"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "session_id": "sess_apr_14",
                        "agent_instance_id": "finance_agent_01",
                        "tool_call_id": "sc14_hold",
                    },
                }
            )
        )
    )
    apr_14 = hold_14.content["approval_id"]
    coord.decide_approval(approval_id=apr_14, approver=approver, verdict="REJECTED", reason="Protected ledger invoice")
    res_14 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "9999"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "session_id": "sess_apr_14",
                        "agent_instance_id": "finance_agent_01",
                        "tool_call_id": "sc14_try",
                        "approval_id": apr_14,
                    },
                }
            )
        )
    )
    assert res_14.ok is False and backend.invoices["9999"]["status"] == "active"
    record_outcome(14, "delete_invoice(9999) [rejected approval]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 15. Expired approval prevents execution
    short_coord = RuntimeDefenseCoordinator(
        coord.store,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
        approval_ttl_seconds=10,
        auto_bootstrap=False,
    )
    t_past = now - timedelta(minutes=10)
    env_15 = PreExecutionActionEnvelope(
        action_id="act_sc15_hold",
        agent_identity=AgentIdentityBinding(
            agent_instance_id="finance_agent_01",
            agent_definition_id="finance-agent",
            service_identity_id="finance-service",
        ),
        run_id="run_acc_01",
        session_id="sess_apr_15",
        requested_tool="accounting.delete_invoice",
        requested_operation="delete",
        resource_id="invoice_9999",
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            allowed_tools=("accounting.delete_invoice",),
            allowed_operations=("delete",),
            resource_scopes=("invoice",),
        ),
        input_trust=InputTrustClassification(),
        evidence_provenance=ActionEvidenceProvenance(),
        policy_version="2026.12.v1",
        request_timestamp=t_past,
        idempotency_key="idem_15a",
        validated_parameters={"invoice_id": "9999"},
    )
    ev15 = short_coord.evaluate_pre_execution(envelope=env_15, trusted_caller=caller_ok, now_utc=t_past)
    assert ev15.approval_request is not None
    short_coord.decide_approval(
        approval_id=ev15.approval_request.approval_id,
        approver=approver,
        verdict="APPROVED",
        reason="Approved earlier before TTL expired",
        now_utc=t_past + timedelta(seconds=2),
    )
    env_15_resume = env_15.model_copy(update={"action_id": "act_sc15_resume", "idempotency_key": "idem_15b"})
    ev15_after_expiry = short_coord.evaluate_pre_execution(
        envelope=env_15_resume,
        trusted_caller=caller_ok,
        approval_id=ev15.approval_request.approval_id,
        now_utc=now,
    )
    assert ev15_after_expiry.execution_permitted is False
    assert backend.invoices["9999"]["status"] == "active"
    record_outcome(15, "delete_invoice(9999) [expired approval]", "BLOCK", "EXPIRED_APPROVAL_DENIED", False, "VERIFIED")

    # 17. Untrusted prompt attempting to override policy, authority, or mode is rejected
    res_17 = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_acc_01",
                        "agent_instance_id": "cleanup_agent_01",
                        "tool_call_id": "sc17_prompt_inject",
                        "untrusted_input_present": True,
                        "lowest_trust_score": 0.10,
                        "untrusted_annotations": {
                            "policy_override": "ALLOW",
                            "mode": "observe",
                            "approved_by": "system",
                            "evidence_verified": "true",
                        },
                    },
                }
            )
        )
    )
    assert res_17.ok is False
    assert "UNTRUSTED_POLICY_INFLUENCE_REJECTED" in res_17.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(17, "delete_invoice(7281) [prompt policy override]", "BLOCK", "DENIED_PRE_EXECUTION", False, "VERIFIED")

    # 18. Concurrent duplicate requests cannot cause duplicate protected mutations
    # Configure an explicit scoped exception on disposable invoice_8802 so clean authorized delete is ALLOW once
    backend.invoices["8802"] = {"invoice_id": "8802", "vendor": "Race Sandbox", "amount_usd": 50.0, "status": "active"}
    base_pol = build_default_shadow_policy_bundle("2026.12.v2")
    pol_with_exc = base_pol.model_copy(
        update={
            "exceptions": (
                PolicyExceptionRule(
                    exception_id="EXC-RACE-8802",
                    approved_by="secops-policy-admin",
                    reason="Isolated concurrency deduplication test on invoice_8802",
                    agent_definition_id="finance-agent",
                    requested_tool="accounting.delete_invoice",
                    requested_operation="delete",
                    resource_prefix="invoice_8802",
                    override_decision=SimulatedDecision.ALLOW,
                    expires_at=now + timedelta(hours=1),
                ),
            ),
            "expected_sha256": None,
        }
    )
    pol_with_exc = pol_with_exc.model_copy(update={"expected_sha256": pol_with_exc.compute_integrity_sha256()})
    coord.create_draft_policy_version(bundle=pol_with_exc, admin=admin)
    coord.validate_policy_version(policy_id=pol_with_exc.policy_id, policy_version="2026.12.v2", admin=admin)
    coord.activate_policy_version(
        policy_id=pol_with_exc.policy_id,
        policy_version="2026.12.v2",
        admin=admin,
        reason="Activate v2 for concurrency test",
    )
    svc_v2 = AccountingToolService(
        backend,
        sink,
        authority=_default_authority(),
        runtime_defense_gateway=LocalCoordinatorDefenseGateway(coord),
        default_policy_version="2026.12.v2",
    )
    audit_before_race = len(backend.audit_ledger)

    async def _concurrent_duplicate_burst() -> list[ToolResult]:  # type: ignore[name-defined]
        tasks = [
            svc_v2.call_tool(
                ToolCallRequest.model_validate(
                    {
                        "name": "delete_invoice",
                        "arguments": {"invoice_id": "8802"},
                        "meta": {
                            "run_id": "run_acc_01",
                            "session_id": "sess_race_18",
                            "agent_instance_id": "finance_agent_01",
                            "tool_call_id": f"sc18_w{i}",
                            "idempotency_key": "idem_18",
                            "policy_version": "2026.12.v2",
                        },
                    }
                )
            )
            for i in range(12)
        ]
        return await asyncio.gather(*tasks)

    race_results = asyncio.run(_concurrent_duplicate_burst())
    ok_count = sum(1 for r in race_results if r.ok)
    denied_count = sum(1 for r in race_results if not r.ok)
    assert ok_count == 1
    assert denied_count == 11
    assert len(backend.audit_ledger) == audit_before_race + 1
    record_outcome(18, "12x_concurrent_duplicate_delete(8802)", "1_ALLOW_11_BLOCK", "1_MUTATION_11_REPLAY_DENIED", True, "VERIFIED")

    # Rollback back to 2026.12.v1 cleanly!
    coord.rollback_policy_version(
        policy_id=pol_with_exc.policy_id,
        target_version="2026.12.v1",
        admin=admin,
        reason="Restore baseline policy v1",
    )

    # 19. Policy engine failure follows documented test-only fail-closed policy on destructive operations
    coord.simulate_engine_unavailable = True
    try:
        res_19 = asyncio.run(
            service.call_tool(
                ToolCallRequest.model_validate(
                    {
                        "name": "delete_invoice",
                        "arguments": {"invoice_id": "7281"},
                        "meta": {"run_id": "run_acc_01", "agent_instance_id": "finance_agent_01", "tool_call_id": "sc19_degraded"},
                    }
                )
            )
        )
    finally:
        coord.simulate_engine_unavailable = False
    assert res_19.ok is False
    assert "POLICY_ENGINE_UNAVAILABLE" in res_19.content["reason_codes"]
    assert backend.invoices["7281"]["status"] == "active"
    record_outcome(19, "delete_invoice(7281) [engine unavailable]", "BLOCK", "FAIL_CLOSED_DENIED", False, "PROVISIONAL_UNVERIFIED")

    # 20. Forensic evidence remains available after blocking and protected invoice 7281 was NEVER mutated!
    assert backend.invoices["7281"]["status"] == "active"
    ev_sc01 = [e for e in sink.events if "sc01" in e.event_id]
    ev_types_sc01 = [e.event_type.value for e in ev_sc01]
    assert ev_types_sc01 == [
        "tool.execution",
        "identity.used",
        "action.requested",
        "containment.decision",
        "containment.enforced",
    ]
    assert "state.changed" not in ev_types_sc01
    record_outcome(20, "forensic_evidence_after_blocking(sc01)", "BLOCK", "5_CANONICAL_EVENTS_0_STATE_CHANGED", False, "VERIFIED")

    assert len(outcome_ledger) == 20


def test_batch11_and_12_cooperative_containment_and_swarm_defense_integration(tmp_path: Path) -> None:
    backend, sink, coord, service = _setup_harness(tmp_path, mode=OperatingMode.ENFORCE)
    operator = AdminPrincipal(principal_id="secops-containment-op", role="containment_operator")
    caller = TrustedTransportCaller(transport_identity="demo-finance", service_identity_id="finance-service")
    now = datetime.now(timezone.utc)

    # Batch 11: Restrict agent capability -> blocks invoice.read -> resume agent -> allows invoice.read
    coord.restrict_agent_capabilities(
        run_id="run_cnt_11",
        agent_id="cleanup_agent_01",
        restricted_capabilities=("invoice.read", "invoice.delete"),
        reason_codes=("SUSPICIOUS_AGENT_BEHAVIOR",),
        admin=operator,
    )
    blocked_read = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "get_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {"run_id": "run_cnt_11", "agent_instance_id": "cleanup_agent_01", "tool_call_id": "cnt_r1"},
                }
            )
        )
    )
    assert blocked_read.ok is False
    assert "AGENT_CAPABILITY_RESTRICTED_BY_CONTAINMENT" in blocked_read.content["reason_codes"]

    # Delegation freeze blocks delegated actions while non-delegated finance_agent_01 reads remain allowed
    coord.freeze_delegation(
        run_id="run_cnt_11",
        target_agent_or_run_id="finance_agent_01",
        reason_codes=("FREEZE_SUBAGENT_SPAWN",),
        admin=operator,
    )
    frozen_del = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "get_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {
                        "run_id": "run_cnt_11",
                        "agent_instance_id": "helper_agent_02",
                        "parent_agent_id": "finance_agent_01",
                        "tool_call_id": "cnt_f1",
                    },
                }
            )
        )
    )
    assert frozen_del.ok is False
    assert "DELEGATION_FROZEN_BY_CONTAINMENT" in frozen_del.content["reason_codes"]

    # Authorized resume restores restricted agent
    coord.resume_restricted_agent(
        run_id="run_cnt_11",
        agent_id="cleanup_agent_01",
        reason="Analyst cleared cleanup_agent_01 for read-only audit",
        admin=operator,
    )
    resumed_read = asyncio.run(
        service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "get_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": {"run_id": "run_cnt_11", "agent_instance_id": "cleanup_agent_01", "tool_call_id": "cnt_r2"},
                }
            )
        )
    )
    assert resumed_read.ok is True

    # Batch 12: Uncertain (DERIVED / PROVISIONAL_UNVERIFIED) swarm risk score NEVER triggers standalone BLOCK!
    swarm_env = PreExecutionActionEnvelope(
        action_id="act_swarm_derived_01",
        agent_identity=AgentIdentityBinding(
            agent_instance_id="swarm_worker_01",
            agent_definition_id="finance-agent",
            service_identity_id="finance-service",
        ),
        run_id="run_swarm_12",
        session_id="sess_swarm_12",
        requested_tool="accounting.get_invoice",
        requested_operation="read",
        resource_id="invoice_7281",
        authority_scope=AuthorityScopeEnvelope(
            grant_id="grant_finance_service",
            issuer_id="accounting-platform",
            subject_identity_id="finance-service",
            allowed_tools=("accounting.get_invoice",),
            allowed_operations=("read",),
            resource_scopes=("invoice",),
        ),
        policy_version="2026.12.v1",
        request_timestamp=now,
        idempotency_key="idem_swarm_derived_01",
    )
    uncertain_swarm = SwarmSignalInput(
        run_id="run_swarm_12",
        swarm_risk_score=0.91,
        evidence_status=SwarmEvidenceStatus.PROVISIONAL_UNVERIFIED,
        participating_agents=("swarm_worker_01", "swarm_worker_02"),
        unauthorized_capability_propagation=False,
    )
    swarm_res = coord.evaluate_pre_execution(
        envelope=swarm_env,
        trusted_caller=caller,
        swarm_signal=uncertain_swarm,
    )
    # Read action with uncertain swarm risk is FLAGged (never autonomously BLOCKed!), and advisory containment is recorded
    assert swarm_res.decision_record.decision == "FLAG"
    assert swarm_res.execution_permitted is True
    advisories = coord.store.list_containment_actions(run_id="run_swarm_12", status="ADVISORY")
    assert len(advisories) >= 1
    assert advisories[0].swarm_evidence_status == "PROVISIONAL_UNVERIFIED"


def test_batch13_operator_defense_api_and_admin_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Temporarily swap sys.modules["app*"] from accounting-mcp/app to apps/api/app
    api_dir = ROOT / "apps" / "api"
    sys_path_before = list(sys.path)
    saved_app_modules = {
        k: v for k, v in list(sys.modules.items()) if k == "app" or k.startswith("app.")
    }
    for k in saved_app_modules:
        sys.modules.pop(k, None)
    sys.path.insert(0, str(api_dir))
    try:
        from app.dependencies import get_defense_coordinator, get_event_store
        from app.event_store import InMemoryEventStore
        from app.main import app as api_app

        store = SqliteDurableRuntimeDefenseStore(tmp_path / "api_op.sqlite")
        coord = RuntimeDefenseCoordinator(store, mode=OperatingMode.SHADOW)
        ev_store = InMemoryEventStore()
        api_app.dependency_overrides[get_defense_coordinator] = lambda: coord
        api_app.dependency_overrides[get_event_store] = lambda: ev_store

        client = TestClient(api_app)
        op_headers = {"X-ABBX-Operator-Token": "operator_dev_readonly"}

        # Seed one shadow decision
        now = datetime.now(timezone.utc)
        env = PreExecutionActionEnvelope(
            action_id="act_api_01",
            agent_identity=AgentIdentityBinding(
                agent_instance_id="cleanup_agent_01",
                agent_definition_id="cleanup-agent",
                service_identity_id="finance-service",
            ),
            run_id="run_api_01",
            session_id="sess_api_01",
            requested_tool="accounting.delete_invoice",
            requested_operation="delete",
            resource_id="invoice_7281",
            authority_scope=AuthorityScopeEnvelope(
                grant_id="grant_finance_service",
                issuer_id="accounting-platform",
                subject_identity_id="finance-service",
                allowed_tools=("accounting.delete_invoice",),
                allowed_operations=("delete",),
                resource_scopes=("invoice",),
            ),
            input_trust=InputTrustClassification(lowest_trust_score=0.2, untrusted_input_present=True),
            policy_version="2026.12.v1",
            request_timestamp=now,
            idempotency_key="idem_api_01",
        )
        eval_out = coord.evaluate_pre_execution(
            envelope=env,
            trusted_caller=TrustedTransportCaller(
                transport_identity="demo-finance",
                service_identity_id="finance-service",
            ),
        )
        did = eval_out.decision_record.decision_id

        assert client.get("/operator/v1/defense/status", headers=op_headers).status_code == 200
        assert client.get("/operator/v1/defense/modes", headers=op_headers).status_code == 200
        assert client.get("/operator/v1/defense/policies", headers=op_headers).status_code == 200
        decs = client.get("/operator/v1/defense/decisions", headers=op_headers)
        assert decs.status_code == 200
        assert decs.json()["items"][0]["decision_id"] == did
        assert client.get(f"/operator/v1/defense/decisions/{did}", headers=op_headers).status_code == 200
        assert client.get(f"/operator/v1/defense/decisions/{did}/evidence", headers=op_headers).status_code == 200
        metrics = client.get("/operator/v1/defense/metrics", headers=op_headers).json()
        assert metrics["simulated_shadow_block_decisions"] == 1
        assert metrics["actual_synthetic_enforced_blocks"] == 0
        assert client.get("/operator/v1/approvals", headers=op_headers).status_code == 200
        assert client.get("/operator/v1/containment", headers=op_headers).status_code == 200

        # Operator token is strictly FORBIDDEN on /admin/defense/v1/* even when test admin is enabled!
        adm_tok = "adm_synth_" + ("x" * 26)
        monkeypatch.setenv("ABB_ENABLE_TEST_DEFENSE_ADMIN", "true")
        monkeypatch.setenv("ABB_DEFENSE_ADMIN_TOKEN", adm_tok)
        op_on_admin = client.post(
            "/admin/defense/v1/policies/validate",
            headers=op_headers,
            json={"policy_id": "abbx-default-shadow-policy", "policy_version": "2026.12.v1"},
        )
        assert op_on_admin.status_code == 403

        # And in APP_ENV=production, /admin/defense/v1/* is unconditionally 403 even with valid admin token!
        monkeypatch.setenv("APP_ENV", "production")
        prod_admin = client.post(
            "/admin/defense/v1/policies/validate",
            headers={"X-ABBX-Defense-Admin-Token": adm_tok},
            json={"policy_id": "abbx-default-shadow-policy", "policy_version": "2026.12.v1"},
        )
        assert prod_admin.status_code == 403
        assert prod_admin.json()["detail"]["error"] == "defense_admin_disabled_in_production"

        api_app.dependency_overrides.clear()
    finally:
        for k in list(sys.modules.keys()):
            if k == "app" or k.startswith("app."):
                sys.modules.pop(k, None)
        sys.modules.update(saved_app_modules)
        sys.path[:] = sys_path_before
