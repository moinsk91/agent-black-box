# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Real PostgreSQL 16 (`004_runtime_defense.sql`) ACID Persistence, Restart, and Concurrency Test.

Executed automatically in GitHub Actions CI when `ABB_TEST_POSTGRES_DSN` points to the disposable
PostgreSQL 16 service container; skipped cleanly in offline local runs without local PostgreSQL.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from packages.runtime_defense import (
    ActionEvidenceProvenance,
    AdminPrincipal,
    AgentIdentityBinding,
    ApprovalStatus,
    AuthorityScopeEnvelope,
    InputTrustClassification,
    LeaseConsumptionConflictError,
    OperatingMode,
    PostgresRuntimeDefenseStore,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    TrustedTransportCaller,
    build_default_shadow_policy_bundle,
)

PG_DSN = os.getenv("ABB_TEST_POSTGRES_DSN", "").strip()
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(not PG_DSN, reason="ABB_TEST_POSTGRES_DSN not configured (runs in GitHub Actions Postgres 16 CI)")
def test_postgres_16_migration_persistence_concurrency_and_restart() -> None:
    import importlib.util

    mig_script = ROOT / "scripts" / "postgres_migrate.py"
    spec = importlib.util.spec_from_file_location("pg_mig_v120", mig_script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Apply 001..004 migrations idempotently
    mod.apply_migrations(dsn=PG_DSN, directory=ROOT / "infrastructure" / "postgres" / "migrations")
    again = mod.apply_migrations(dsn=PG_DSN, directory=ROOT / "infrastructure" / "postgres" / "migrations")
    assert again == []

    now = datetime.now(timezone.utc)
    caller = TrustedTransportCaller(transport_identity="demo-finance", service_identity_id="finance-service")
    admin = AdminPrincipal(principal_id="pg-policy-admin", role="policy_admin")
    approver = AdminPrincipal(principal_id="pg-human-approver", role="human_approver")

    store1 = PostgresRuntimeDefenseStore(PG_DSN)
    coord1 = RuntimeDefenseCoordinator(
        store1,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
    )

    # Policy lifecycle: draft -> validate -> activate -> rollback
    v2_bundle = build_default_shadow_policy_bundle("2026.12.pg_v2")
    coord1.create_draft_policy_version(bundle=v2_bundle, admin=admin, now_utc=now)
    coord1.validate_policy_version(policy_id=v2_bundle.policy_id, policy_version="2026.12.pg_v2", admin=admin, now_utc=now)
    coord1.activate_policy_version(
        policy_id=v2_bundle.policy_id,
        policy_version="2026.12.pg_v2",
        admin=admin,
        reason="Postgres CI activation test",
        now_utc=now,
    )
    coord1.rollback_policy_version(
        policy_id=v2_bundle.policy_id,
        target_version="2026.12.v1",
        admin=admin,
        reason="Postgres CI rollback test",
        now_utc=now,
    )
    assert len(store1.list_policy_rollbacks(v2_bundle.policy_id)) >= 1

    # Approval + SELECT ... FOR UPDATE concurrent consumption race across 12 PostgreSQL connections!
    hold_env = PreExecutionActionEnvelope(
        action_id=f"act_pg_hold_{int(now.timestamp())}",
        agent_identity=AgentIdentityBinding(
            agent_instance_id="pg_finance_agent",
            agent_definition_id="finance-agent",
            service_identity_id="finance-service",
        ),
        run_id="run_pg_ci_01",
        session_id="sess_pg_ci_01",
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
            expires_at=now + timedelta(hours=2),
        ),
        input_trust=InputTrustClassification(),
        evidence_provenance=ActionEvidenceProvenance(source_event_ids=("evt_pg_01",)),
        policy_version="2026.12.v1",
        request_timestamp=now,
        idempotency_key=f"idem_pg_hold_{int(now.timestamp())}",
        validated_parameters={"invoice_id": "7281"},
    )
    hold_out = coord1.evaluate_pre_execution(envelope=hold_env, trusted_caller=caller, now_utc=now)
    assert hold_out.approval_request is not None
    apr_id = hold_out.approval_request.approval_id

    coord1.decide_approval(
        approval_id=apr_id,
        approver=approver,
        verdict="APPROVED",
        reason="Postgres row-locked single-use approval",
        now_utc=now,
    )

    # Simulate service restart with a brand-new coordinator & store instance
    store2 = PostgresRuntimeDefenseStore(PG_DSN)
    coord2 = RuntimeDefenseCoordinator(
        store2,
        mode=OperatingMode.ENFORCE,
        enable_synthetic_active_enforcement=True,
    )

    def _pg_worker(i: int) -> tuple[bool, str | None, str | None, PreExecutionActionEnvelope]:
        e = hold_env.model_copy(
            update={
                "action_id": f"act_pg_race_{int(now.timestamp())}_{i:02d}",
                "idempotency_key": f"idem_pg_race_{int(now.timestamp())}_{i:02d}",
            }
        )
        res = coord2.evaluate_pre_execution(
            envelope=e,
            trusted_caller=caller,
            approval_id=apr_id,
            now_utc=now + timedelta(seconds=1),
        )
        return (
            res.execution_permitted,
            res.lease_record.lease_id if res.lease_record else None,
            res.lease_raw_token,
            e,
        )

    with ThreadPoolExecutor(max_workers=12) as pool:
        outcomes = list(pool.map(_pg_worker, range(12)))

    winners = [o for o in outcomes if o[0]]
    assert len(winners) == 1
    assert store2.get_approval_request(apr_id).status == ApprovalStatus.CONSUMED

    _, won_lease_id, won_tok, won_env = winners[0]
    assert won_lease_id and won_tok
    coord2.verify_and_consume_execution_lease(
        lease_id=won_lease_id,
        lease_raw_token=won_tok,
        envelope=won_env,
        trusted_caller=caller,
        now_utc=now + timedelta(seconds=2),
    )
    with pytest.raises(LeaseConsumptionConflictError):
        coord2.verify_and_consume_execution_lease(
            lease_id=won_lease_id,
            lease_raw_token=won_tok,
            envelope=won_env,
            trusted_caller=caller,
            now_utc=now + timedelta(seconds=2),
        )
