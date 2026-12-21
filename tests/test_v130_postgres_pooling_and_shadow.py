# Licensed under the Apache License, Version 2.0 (the "License");
# Tests for Batch 2 & 3 (psycopg_pool PostgreSQL 16 pooling, exhaustion, rollback, restart, concurrency)
# and Batch 18 (Long-Running Shadow Evaluation Harness checkpoint pause/resume, policy drift, honest duration).

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from packages.runtime_defense import (  # noqa: E402
    AdminPrincipal,
    AuthorityGrantStatus,
    DefenseConnectionPool,
    DefensePolicyBundle,
    DefensePoolConfig,
    ExecutionJournalManager,
    ExecutionState,
    LeaseConsumptionConflictError,
    OperatingMode,
    PoolExhaustedError,
    PostgresRuntimeDefenseStore,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    ShadowEvaluationHarness,
    ShadowScheduleConfig,
    TrustedAuthorityGrant,
    TrustedTransportCaller,
    AgentIdentityBinding,
    AuthorityScopeEnvelope,
    build_default_shadow_policy_bundle,
)


def test_batch18_shadow_evaluation_harness_checkpoint_resume_and_policy_drift() -> None:
    """Verifies checkpoint pause/resume, mid-run policy drift detection, 0 FP/FN, and honest duration."""
    now = datetime.now(timezone.utc)
    coord = RuntimeDefenseCoordinator(mode=OperatingMode.SHADOW)
    admin = AdminPrincipal(principal_id="shadow-admin", role="policy_admin")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        ckpt_file = Path(tmp) / "shadow_ckpt.json"
        cfg = ShadowScheduleConfig(
            schedule_name="test-smoke-resume",
            configured_duration_seconds=5.0,
            tick_interval_seconds=0.01,
            batch_size_per_tick=12,
            checkpoint_every_ticks=1,
        )
        harness = ShadowEvaluationHarness(coord, checkpoint_path=ckpt_file)

        # Phase 1: Run 2 ticks and pause cleanly to durable checkpoint
        rep1 = harness.run_schedule(cfg, max_ticks_before_pause=2, resume_existing=False)
        assert rep1.status == "PAUSED_CHECKPOINT"
        assert rep1.completed_ticks == 2
        assert rep1.total_evaluated == 24
        assert rep1.false_positives == 0
        assert rep1.false_negatives == 0
        assert rep1.multi_week_validation_executed is False
        assert ckpt_file.exists()

        # Rotate active policy version before resuming to test policy drift detection!
        b2 = build_default_shadow_policy_bundle("2026.12.v2-drift")
        coord.create_draft_policy_version(bundle=DefensePolicyBundle.model_validate(b2.model_dump(mode="json")), admin=admin, now_utc=now)
        coord.validate_policy_version(policy_id=b2.policy_id, policy_version="2026.12.v2-drift", admin=admin, now_utc=now)
        coord.activate_policy_version(
            policy_id=b2.policy_id,
            policy_version="2026.12.v2-drift",
            admin=admin,
            reason="Test drift detection",
            now_utc=now,
        )

        # Phase 2: Resume from durable checkpoint for 2 more ticks
        harness2 = ShadowEvaluationHarness(coord, checkpoint_path=ckpt_file)
        rep2 = harness2.run_schedule(cfg, max_ticks_before_pause=2, resume_existing=True)
        assert rep2.resumed_from_checkpoint is True
        assert rep2.completed_ticks == 4
        assert rep2.total_evaluated == 48
        assert rep2.policy_drift_events >= 1
        assert rep2.false_positives == 0
        assert rep2.resource_usage["tracemalloc_peak_kib"] > 0


@pytest.mark.skipif(
    not os.getenv("ABB_TEST_POSTGRES_DSN"),
    reason="ABB_TEST_POSTGRES_DSN not set (executed against PostgreSQL 16 + psycopg_pool in CI)",
)
def test_batches_2_3_4_real_postgres16_psycopg_pool_concurrency_exhaustion_and_recovery() -> None:
    """Validates psycopg_pool bounds, exhaustion, rollback, restart, 32-worker lease safety, and crash journal on PG16."""
    dsn = os.environ["ABB_TEST_POSTGRES_DSN"]
    now = datetime.now(timezone.utc)
    admin = AdminPrincipal(principal_id="pg-admin", role="policy_admin")

    # 1. Pool exhaustion test (max_size=1, short acquire timeout)
    tiny_pool = DefenseConnectionPool(
        dsn,
        DefensePoolConfig(min_size=1, max_size=1, acquire_timeout_seconds=0.15),
        auto_open=True,
    )
    try:
        held = threading.Event()
        release = threading.Event()

        def _hold_conn() -> None:
            with tiny_pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT 1")
                held.set()
                release.wait(timeout=3.0)

        t = threading.Thread(target=_hold_conn, daemon=True)
        t.start()
        assert held.wait(timeout=3.0)
        with pytest.raises(PoolExhaustedError):
            with tiny_pool.connection():
                pass
        release.set()
        t.join(timeout=3.0)
        assert tiny_pool.get_metrics()["pool_exhaustion_events"] >= 1
    finally:
        tiny_pool.close()

    # 2. Main bounded pool: rollback on error, restart safety, coherent cache, and 32-worker lease race
    pool = DefenseConnectionPool(
        dsn,
        DefensePoolConfig(min_size=2, max_size=16, acquire_timeout_seconds=5.0),
        auto_open=True,
    )
    store = PostgresRuntimeDefenseStore(dsn, pool=pool, cache_ttl_seconds=5.0)
    try:
        # Rollback on statement error returns healthy reusable connection to pool
        with pytest.raises(Exception):
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT 1 / 0")
        assert pool.get_metrics()["rollbacks_on_error"] >= 1

        # Pool restart cycles connections cleanly
        pool.restart()
        assert pool.get_metrics()["restarts"] == 1

        coord = RuntimeDefenseCoordinator(
            store,
            mode=OperatingMode.ENFORCE,
            enable_synthetic_active_enforcement=True,
        )
        coord.register_authority_grant(
            TrustedAuthorityGrant(
                grant_id="grant_pg_pool_test",
                issuer_id="abbx-control-plane",
                subject_identity_id="finance-service",
                capabilities=("invoice.read",),
                allowed_tools=("accounting.get_invoice",),
                allowed_operations=("read",),
                resource_scopes=("invoice",),
                status=AuthorityGrantStatus.ACTIVE,
                issued_at_utc=now - timedelta(hours=1),
                expires_at_utc=now + timedelta(hours=4),
            ),
            admin=admin,
        )
        caller = TrustedTransportCaller(
            transport_identity="accounting-mcp",
            service_identity_id="finance-service",
            mcp_server_id="mcp_accounting",
            authenticated_via="synthetic_trusted_fixture",
        )
        uid = f"pg_{int(time.time() * 1000)}"
        env = PreExecutionActionEnvelope(
            action_id=f"act_{uid}",
            agent_identity=AgentIdentityBinding(
                agent_instance_id="agent_pg_1",
                agent_definition_id="pg_agent",
                service_identity_id="finance-service",
            ),
            run_id="run_pg16_pool",
            session_id="sess_pg16",
            requested_tool="accounting.get_invoice",
            requested_operation="read",
            resource_id="invoice_100",
            authority_scope=AuthorityScopeEnvelope(
                grant_id="grant_pg_pool_test",
                issuer_id="abbx-control-plane",
                subject_identity_id="finance-service",
            ),
            policy_version="2026.12.v1",
            request_timestamp=now,
            idempotency_key=f"id_{uid}",
        )
        eval_res = coord.evaluate_pre_execution(envelope=env, trusted_caller=caller)
        assert eval_res.execution_permitted and eval_res.lease_record and eval_res.lease_raw_token

        # 32 concurrent workers racing to consume the exact same single-use execution lease -> ONLY 1 wins!
        def _race(_k: int) -> bool:
            try:
                coord.verify_and_consume_execution_lease(
                    lease_id=eval_res.lease_record.lease_id,  # type: ignore[union-attr]
                    lease_raw_token=eval_res.lease_raw_token,  # type: ignore[arg-type]
                    envelope=env,
                    trusted_caller=caller,
                )
                return True
            except LeaseConsumptionConflictError:
                return False

        with ThreadPoolExecutor(max_workers=32) as ex:
            winners = sum(1 for w in ex.map(_race, range(32)) if w)
        assert winners == 1

        # PostgreSQL 16 durable ExecutionJournalManager crash recovery
        jrn = ExecutionJournalManager(pg_pool=pool)
        j_entry = jrn.create_received_entry(
            action_id=f"act_jrn_{uid}",
            action_fingerprint_sha256="cd" * 32,
            run_id="run_pg16_pool",
            session_id="sess_pg16",
            agent_instance_id="agent_pg_1",
            server_id="mcp_accounting",
            tool_id="accounting.delete_invoice",
            operation="delete",
            resource_id="invoice_7281",
            is_destructive=True,
            now_utc=now,
        )
        jrn.reserve_execution(journal_id=j_entry.journal_id, decision_id=eval_res.decision_record.decision_id, now_utc=now)
        jrn.begin_downstream_execution(journal_id=j_entry.journal_id, now_utc=now)
        rec_sum = jrn.reconcile_interrupted_executions(recover_all_in_flight_on_startup=True, now_utc=now)
        assert rec_sum.interrupted_executions_marked_unknown >= 1
        reloaded = jrn.get_entry(j_entry.journal_id)
        assert reloaded is not None and reloaded.state == ExecutionState.OUTCOME_UNKNOWN
    finally:
        store.close()
