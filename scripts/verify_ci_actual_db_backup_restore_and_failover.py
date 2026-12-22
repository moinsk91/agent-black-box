#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Actual Database Backup, Restore, Historical Migration & Failover Validation (Batches 14, 15, 16).

Executes on disposable GitHub Actions Linux runners using real `postgres:16-alpine` (`pg_dump -Fc` /
`pg_restore`) and `neo4j:5` (`neo4j-admin database dump` / `neo4j-admin database load`) containers.
Does NOT reuse sub-5-ms local JSON bundle measurements as database DR evidence.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GW_SRC = ROOT / "services" / "mcp-security-gateway" / "src"
for _p in (ROOT, GW_SRC):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))


def _load_neo4j_store_cls():
    spec = importlib.util.spec_from_file_location(
        "abbx_graph_builder_store",
        ROOT / "services" / "graph-builder" / "app" / "store.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.Neo4jGraphStore


def _run(cmd: list[str], *, check: bool = True, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout)


def _wait_pg(container: str, user: str, db: str, timeout_s: float = 45.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = _run(["docker", "exec", container, "pg_isready", "-U", user, "-d", db], check=False)
        if res.returncode == 0:
            return
        time.sleep(0.4)
    raise RuntimeError(f"PostgreSQL container {container} failed readiness within {timeout_s}s")


def _wait_neo4j(uri: str, user: str, password: str, timeout_s: float = 110.0) -> None:
    from neo4j import GraphDatabase

    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        driver = None
        try:
            driver = GraphDatabase.driver(uri, auth=(user, password))
            driver.verify_connectivity()
            with driver.session() as sess:
                if sess.run("RETURN 1 AS ok").single()["ok"] == 1:
                    return
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        finally:
            if driver is not None:
                driver.close()
        time.sleep(1.0)
    raise RuntimeError(f"Neo4j {uri} failed readiness within {timeout_s}s ({last_err})")


def main() -> int:
    import psycopg
    from fastapi.testclient import TestClient

    from apps.api.app import dependencies as api_deps
    from apps.api.app import settings as api_settings
    from apps.api.app.event_store import PostgresEventStore
    from apps.api.app.main import app as fastapi_app
    from packages.causal_graph import EdgeType, GraphEdge, GraphNode, GraphProjection, NodeType
    from packages.runtime_defense import (
        ActionEvidenceProvenance,
        AdminPrincipal,
        AgentIdentityBinding,
        AuthorityGrantStatus,
        AuthorityScopeEnvelope,
        DefenseConnectionPool,
        DefensePoolConfig,
        DurableSwarmContainmentStore,
        ExecutionJournalConflictError,
        ExecutionJournalManager,
        ExecutionState,
        HardenedTransactionalOutboxWorker,
        InputTrustClassification,
        OperatingMode,
        PostgresRuntimeDefenseStore,
        PreExecutionActionEnvelope,
        RuntimeDefenseCoordinator,
        SecretKeyRotationManager,
        SignedEvidenceCheckpointLedger,
        TrustedAuthorityGrant,
        TrustedTransportCaller,
    )
    from packages.schemas import SecurityEvent
    from scripts.postgres_migrate import apply_migrations

    Neo4jGraphStore = _load_neo4j_store_cls()

    run_id = f"dr_{secrets.token_hex(5)}"
    pg_src = f"abbx-pg-src-{run_id}"
    pg_dst = f"abbx-pg-dst-{run_id}"
    neo_src = f"abbx-neo-src-{run_id}"
    neo_dst = f"abbx-neo-dst-{run_id}"
    vol_neo_src = f"abbx-vol-neosrc-{run_id}"
    vol_neo_dst = f"abbx-vol-neodst-{run_id}"

    pg_src_port = 15432
    pg_dst_port = 15433
    neo_src_port = 17687
    neo_dst_port = 17688
    pg_pass = "disposable_ci_pg_pw_v170"
    neo_pass = "disposable_ci_neo_pw_v170"

    dump_dir = Path(tempfile.mkdtemp(prefix=f"abbx_{run_id}_"))
    os.chmod(dump_dir, 0o777)
    pg_image_tag = f"agent-black-box-postgres:v171-dr-{run_id}"

    try:
        # 1. Build the remediated ABBX PostgreSQL 16 image from infrastructure/postgres/Dockerfile.p8-osfix
        #    so migrations, pg_dump/pg_restore, and rapid failover validate the exact hardened release image.
        _run(["docker", "build", "-f", str(ROOT / "infrastructure" / "postgres" / "Dockerfile.p8-osfix"), "-t", pg_image_tag, str(ROOT)])

        # Start disposable source PostgreSQL 16 (hardened image) and Neo4j 5 containers
        _run([
            "docker", "run", "-d", "--name", pg_src,
            "--label", f"abbx.ci_run_id={run_id}",
            "-e", "POSTGRES_DB=agent_black_box",
            "-e", "POSTGRES_USER=agentbb",
            "-e", f"POSTGRES_PASSWORD={pg_pass}",
            "-p", f"127.0.0.1:{pg_src_port}:5432",
            pg_image_tag,
        ])
        _run(["docker", "volume", "create", "--label", f"abbx.ci_run_id={run_id}", vol_neo_src])
        _run([
            "docker", "run", "-d", "--name", neo_src,
            "--label", f"abbx.ci_run_id={run_id}",
            "-e", f"NEO4J_AUTH=neo4j/{neo_pass}",
            "-v", f"{vol_neo_src}:/data",
            "-p", f"127.0.0.1:{neo_src_port}:7687",
            "neo4j:5",
        ])

        _wait_pg(pg_src, "agentbb", "agent_black_box")
        src_dsn = f"dbname=agent_black_box user=agentbb password={pg_pass} host=127.0.0.1 port={pg_src_port}"

        # -------------------------------------------------------------------
        # BATCH 16: Historical v1.0.0 Upgrade, Idempotency & Tamper Rejection
        # -------------------------------------------------------------------
        mig_dir = ROOT / "infrastructure" / "postgres" / "migrations"
        v100_only_dir = dump_dir / "mig_v100"
        v100_only_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(mig_dir / "001_security_events.sql", v100_only_dir / "001_security_events.sql")

        first_v100 = apply_migrations(dsn=src_dsn, directory=v100_only_dir)
        assert first_v100 == ["001"]

        # Insert historical v1.0.0 canonical event BEFORE applying v1.2..v1.6 migrations
        now_utc = datetime.now(timezone.utc)
        ev_store_src = PostgresEventStore(src_dsn)
        ev_legacy = SecurityEvent.model_validate({
            "schema_version": "0.1",
            "event_id": "evt_dr_legacy_v100_01",
            "event_type": "agent.started",
            "timestamp": (now_utc - timedelta(minutes=5)).isoformat(),
            "execution": {"run_id": "run_dr_v170_001", "task_id": "task_dr_1"},
            "actor": {"agent_instance_id": "agent_fin_01", "agent_definition_id": "finance_assistant"},
            "evidence": {"source": "otel_collector", "evidence_class": "DIRECT", "integrity": "verified", "confidence": 1.0},
        })
        ev_store_src.save(ev_legacy)

        # Upgrade historical schema through 002..008
        upgraded = apply_migrations(dsn=src_dsn, directory=mig_dir)
        assert len(upgraded) >= 7
        # Repeated migration execution must be a safe no-op
        repeated = apply_migrations(dsn=src_dsn, directory=mig_dir)
        assert repeated == []

        # Incompatible / tampered migration checksum must fail closed
        bad_mig_dir = dump_dir / "mig_tampered"
        shutil.copytree(mig_dir, bad_mig_dir)
        (bad_mig_dir / "004_runtime_defense.sql").write_text("-- tampered schema\nSELECT 1;\n", encoding="utf-8")
        incompatible_rejected = False
        try:
            apply_migrations(dsn=src_dsn, directory=bad_mig_dir)
        except RuntimeError as exc:
            if "checksum mismatch" in str(exc):
                incompatible_rejected = True
        assert incompatible_rejected is True, "Tampered migration checksum was not rejected"

        # -------------------------------------------------------------------
        # Seed all 8 required Batch 14 Platform Entity Categories
        # -------------------------------------------------------------------
        ev_second = SecurityEvent.model_validate({
            "schema_version": "0.1",
            "event_id": "evt_dr_tool_v170_02",
            "event_type": "action.requested",
            "timestamp": (now_utc - timedelta(minutes=2)).isoformat(),
            "execution": {"run_id": "run_dr_v170_001", "task_id": "task_dr_1"},
            "actor": {"agent_instance_id": "agent_fin_01", "agent_definition_id": "finance_assistant"},
            "action": {"verb": "delete", "resource_type": "invoice", "resource_id": "invoice_7281"},
            "evidence": {"source": "mcp_gateway", "evidence_class": "CORROBORATED", "integrity": "verified", "confidence": 1.0},
        })
        ev_store_src.save(ev_second)

        src_pool = DefenseConnectionPool(src_dsn, DefensePoolConfig(min_size=2, max_size=8))
        src_def_store = PostgresRuntimeDefenseStore(src_dsn, pool=src_pool)
        coord_src = RuntimeDefenseCoordinator(
            src_def_store,
            mode=OperatingMode.SHADOW,
            enable_synthetic_active_enforcement=False,
            auto_bootstrap=True,
        )
        admin = AdminPrincipal(principal_id="dr-admin", role="policy_admin")
        coord_src.register_authority_grant(
            TrustedAuthorityGrant(
                grant_id="grant_dr_01",
                issuer_id="abbx-control-plane",
                subject_identity_id="svc_fin_01",
                agent_definition_id="finance_assistant",
                capabilities=("invoice.read", "invoice.delete"),
                allowed_tools=("accounting.get_invoice", "accounting.delete_invoice"),
                allowed_operations=("read", "delete"),
                resource_scopes=("invoice",),
                status=AuthorityGrantStatus.ACTIVE,
                issued_at_utc=now_utc - timedelta(hours=1),
                expires_at_utc=now_utc + timedelta(hours=4),
            ),
            admin=admin,
        )

        # Shadow decision carrying incident reference
        env_dr = PreExecutionActionEnvelope(
            action_id="act_dr_shadow_01",
            agent_identity=AgentIdentityBinding(
                agent_instance_id="agent_fin_01",
                agent_definition_id="finance_assistant",
                service_identity_id="svc_fin_01",
            ),
            run_id="run_dr_v170_001",
            session_id="sess_dr_01",
            requested_tool="accounting.delete_invoice",
            requested_operation="delete",
            resource_id="invoice_7281",
            authority_scope=AuthorityScopeEnvelope(
                grant_id="grant_dr_01",
                issuer_id="abbx-control-plane",
                subject_identity_id="svc_fin_01",
                allowed_tools=("accounting.delete_invoice",),
                allowed_operations=("delete",),
                resource_scopes=("invoice",),
            ),
            input_trust=InputTrustClassification(lowest_trust_score=0.2, untrusted_input_present=True),
            evidence_provenance=ActionEvidenceProvenance(),
            policy_version="2026.12.v1",
            request_timestamp=now_utc,
            idempotency_key="idem_dr_01",
            destination_classification="internal",
            data_classification="confidential",
        )
        eval_dr = coord_src.evaluate_pre_execution(
            envelope=env_dr,
            trusted_caller=TrustedTransportCaller(transport_identity="accounting-mcp", service_identity_id="svc_fin_01"),
            mode_override=OperatingMode.SHADOW,
            now_utc=now_utc,
        )
        coord_src.record_execution_outcome(
            decision_id=eval_dr.decision_record.decision_id,
            actual_execution_outcome="SHADOW_TOOL_EXECUTED",
            backend_mutated=True,
            incident_id="inc_dr_v170_001",
            event_id="evt_dr_tool_v170_02",
        )

        # Execution journal & outbox
        jrn_src = ExecutionJournalManager(pg_pool=src_pool)
        started_j = jrn_src.create_started_with_optional_lease_tx(
            action_id="act_dr_journal_01",
            action_fingerprint_sha256=env_dr.canonical_payload_fingerprint(),
            run_id="run_dr_v170_001",
            session_id="sess_dr_01",
            agent_instance_id="agent_fin_01",
            server_id="mcp_accounting",
            tool_id="accounting.get_invoice",
            operation="read",
            resource_id="invoice_7281",
            is_destructive=False,
            decision_id=eval_dr.decision_record.decision_id,
            now_utc=now_utc,
        )
        jrn_src.confirm_execution(journal_id=started_j.journal_id, outcome_summary="DR_SEED_CONFIRMED")

        # Durable swarm containment record
        swarm_src = DurableSwarmContainmentStore(pg_pool=src_pool)
        swarm_src.put_restriction(
            tenant_id="tenant_alpha",
            restriction_kind="TOOL_CIRCUIT_BREAKER",
            created_by="human:secops",
            caller_role="CONTAINMENT_OPERATOR",
            target_tool_id="accounting.delete_invoice",
            ttl_seconds=3600,
        )

        # Signed evidence checkpoint persisted in PostgreSQL checkpoint table
        km = SecretKeyRotationManager(active_key_id="dr-ck-1", active_secret="local-dr-checkpoint-material-v170")
        ckpt_ledger = SignedEvidenceCheckpointLedger(key_manager=km)
        ckpt_ledger.append_event(tenant_id="tenant_alpha", category="forensic.event", payload={"event_id": "evt_dr_legacy_v100_01"})
        ckpt_ledger.append_event(tenant_id="tenant_alpha", category="forensic.event", payload={"event_id": "evt_dr_tool_v170_02"})
        signed_cp = ckpt_ledger.create_signed_checkpoint(tenant_id="tenant_alpha")
        with src_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO abb_signed_evidence_checkpoints (
                    checkpoint_id, tenant_id, up_to_seq, head_hash_sha256,
                    key_id, signature_alg, signature_hex
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    signed_cp["checkpoint_id"],
                    signed_cp["tenant_id"],
                    signed_cp["up_to_seq"],
                    signed_cp["head_hash_sha256"],
                    signed_cp["key_id"],
                    "HMAC-SHA256",
                    signed_cp["signature_hex"],
                ),
            )

        # Project causal & authority graph into disposable Neo4j 5
        _wait_neo4j(f"bolt://127.0.0.1:{neo_src_port}", "neo4j", neo_pass)
        neo_store_src = Neo4jGraphStore(f"bolt://127.0.0.1:{neo_src_port}", "neo4j", neo_pass)
        proj = GraphProjection(
            nodes=(
                GraphNode(key="agent:agent_fin_01", node_type=NodeType.AGENT, display_name="Finance Agent 01", properties={"tenant_id": "tenant_alpha"}),
                GraphNode(key="tool:exec_dr_01", node_type=NodeType.TOOL, display_name="delete_invoice", properties={"tool_name": "accounting.delete_invoice", "tenant_id": "tenant_alpha"}),
                GraphNode(key="resource:invoice_7281", node_type=NodeType.RESOURCE, display_name="Invoice 7281", properties={"resource_id": "invoice_7281", "tenant_id": "tenant_alpha"}),
                GraphNode(key="state:invoice_7281:deleted", node_type=NodeType.STATE_CHANGE, display_name="Invoice 7281 Deleted", properties={"resource_id": "invoice_7281", "tenant_id": "tenant_alpha"}),
            ),
            edges=(
                GraphEdge(source="agent:agent_fin_01", target="tool:exec_dr_01", edge_type=EdgeType.INVOKED, run_id="run_dr_v170_001", event_id="evt_dr_tool_v170_02", evidence_class="CORROBORATED", confidence=1.0, integrity="verified"),
                GraphEdge(source="tool:exec_dr_01", target="resource:invoice_7281", edge_type=EdgeType.TARGETED, run_id="run_dr_v170_001", event_id="evt_dr_tool_v170_02", evidence_class="CORROBORATED", confidence=1.0, integrity="verified"),
                GraphEdge(source="resource:invoice_7281", target="state:invoice_7281:deleted", edge_type=EdgeType.STATE_CHANGED_TO, run_id="run_dr_v170_001", event_id="evt_dr_tool_v170_02", evidence_class="CORROBORATED", confidence=1.0, integrity="verified"),
            ),
        )
        neo_store_src.project(proj)
        src_nodes, src_edges = neo_store_src.run_graph("run_dr_v170_001")
        assert len(src_nodes) == 4 and len(src_edges) == 3
        neo_store_src.close()
        src_pool.close()

        checked_tables = (
            "security_events",
            "abb_defense_policies",
            "abb_defense_policy_versions",
            "abb_authority_grants",
            "abb_defense_decisions",
            "abb_execution_journal",
            "abb_execution_outbox",
            "abb_durable_swarm_restrictions",
            "abb_signed_evidence_checkpoints",
        )
        source_counts: dict[str, int] = {}
        with psycopg.connect(src_dsn) as conn, conn.cursor() as cur:
            for tbl in checked_tables:
                cur.execute(f"SELECT COUNT(*) FROM {tbl}")  # noqa: S608
                source_counts[tbl] = int(cur.fetchone()[0])

        # -------------------------------------------------------------------
        # BATCH 14: Actual pg_dump + pg_restore AND neo4j-admin dump + load
        # -------------------------------------------------------------------
        t_pg_dump_0 = time.perf_counter()
        _run(["docker", "exec", pg_src, "pg_dump", "-Fc", "-U", "agentbb", "-d", "agent_black_box", "-f", "/tmp/abbx_pg16.dump"])
        pg_dump_host = dump_dir / "abbx_pg16.dump"
        _run(["docker", "cp", f"{pg_src}:/tmp/abbx_pg16.dump", str(pg_dump_host)])
        pg_dump_ms = round((time.perf_counter() - t_pg_dump_0) * 1000.0, 2)
        pg_dump_bytes = pg_dump_host.stat().st_size
        assert pg_dump_bytes > 4096

        # Restore into brand-new disposable PostgreSQL 16 container (hardened image)
        _run([
            "docker", "run", "-d", "--name", pg_dst,
            "--label", f"abbx.ci_run_id={run_id}",
            "-e", "POSTGRES_DB=agent_black_box_restored",
            "-e", "POSTGRES_USER=agentbb",
            "-e", f"POSTGRES_PASSWORD={pg_pass}",
            "-p", f"127.0.0.1:{pg_dst_port}:5432",
            pg_image_tag,
        ])
        _wait_pg(pg_dst, "agentbb", "agent_black_box_restored")

        t_pg_restore_0 = time.perf_counter()
        _run(["docker", "cp", str(pg_dump_host), f"{pg_dst}:/tmp/abbx_pg16.dump"])
        _run([
            "docker", "exec", pg_dst,
            "pg_restore", "-U", "agentbb", "-d", "agent_black_box_restored",
            "--no-owner", "--no-privileges", "/tmp/abbx_pg16.dump",
        ])
        pg_restore_rto_ms = round((time.perf_counter() - t_pg_restore_0) * 1000.0, 2)

        # Actual Neo4j offline dump via neo4j-admin and load into fresh volume/container
        t_neo_dump_0 = time.perf_counter()
        _run(["docker", "stop", neo_src])
        _run([
            "docker", "run", "--rm",
            "--label", f"abbx.ci_run_id={run_id}",
            "-v", f"{vol_neo_src}:/data",
            "-v", f"{dump_dir}:/backups",
            "neo4j:5",
            "neo4j-admin", "database", "dump", "neo4j", "--to-path=/backups",
        ])
        neo_dump_ms = round((time.perf_counter() - t_neo_dump_0) * 1000.0, 2)
        neo_dump_file = dump_dir / "neo4j.dump"
        assert neo_dump_file.exists() and neo_dump_file.stat().st_size > 1024

        _run(["docker", "volume", "create", "--label", f"abbx.ci_run_id={run_id}", vol_neo_dst])
        t_neo_restore_0 = time.perf_counter()
        _run([
            "docker", "run", "--rm",
            "--label", f"abbx.ci_run_id={run_id}",
            "-v", f"{vol_neo_dst}:/data",
            "-v", f"{dump_dir}:/backups",
            "neo4j:5",
            "neo4j-admin", "database", "load", "neo4j", "--from-path=/backups", "--overwrite-destination=true",
        ])
        _run([
            "docker", "run", "-d", "--name", neo_dst,
            "--label", f"abbx.ci_run_id={run_id}",
            "-e", f"NEO4J_AUTH=neo4j/{neo_pass}",
            "-v", f"{vol_neo_dst}:/data",
            "-p", f"127.0.0.1:{neo_dst_port}:7687",
            "neo4j:5",
        ])
        _wait_neo4j(f"bolt://127.0.0.1:{neo_dst_port}", "neo4j", neo_pass)
        neo_restore_and_ready_rto_ms = round((time.perf_counter() - t_neo_restore_0) * 1000.0, 2)

        # Verify restored PostgreSQL record counts, tenant ownership & checkpoint signature
        dst_dsn = f"dbname=agent_black_box_restored user=agentbb password={pg_pass} host=127.0.0.1 port={pg_dst_port}"
        restored_counts: dict[str, int] = {}
        with psycopg.connect(dst_dsn) as conn, conn.cursor() as cur:
            for tbl in checked_tables:
                cur.execute(f"SELECT COUNT(*) FROM {tbl}")  # noqa: S608
                restored_counts[tbl] = int(cur.fetchone()[0])
            cur.execute("SELECT tenant_id, head_hash_sha256, signature_hex FROM abb_signed_evidence_checkpoints LIMIT 1")
            cp_row = cur.fetchone()
            assert cp_row is not None
            assert cp_row[0] == "tenant_alpha"
            assert cp_row[1] == signed_cp["head_hash_sha256"]
            assert cp_row[2] == signed_cp["signature_hex"]

        assert restored_counts == source_counts, f"Restored counts {restored_counts} != source {source_counts}"
        assert restored_counts["security_events"] == 2
        assert restored_counts["abb_defense_policies"] >= 1
        assert restored_counts["abb_authority_grants"] >= 1
        assert restored_counts["abb_defense_decisions"] >= 1
        assert restored_counts["abb_execution_journal"] == 1
        assert restored_counts["abb_durable_swarm_restrictions"] == 1
        assert restored_counts["abb_signed_evidence_checkpoints"] == 1

        # Verify restored Neo4j nodes, edges & causal path
        neo_store_dst = Neo4jGraphStore(f"bolt://127.0.0.1:{neo_dst_port}", "neo4j", neo_pass)
        dst_nodes, dst_edges = neo_store_dst.run_graph("run_dr_v170_001")
        assert len(dst_nodes) == 4 and len(dst_edges) == 3
        c_path = neo_store_dst.causal_path(
            "run_dr_v170_001",
            start_key="agent:agent_fin_01",
            end_key="state:invoice_7281:deleted",
        )
        assert c_path is not None and len(c_path.edges) == 3
        neo_store_dst.close()

        # Verify FastAPI application startup & Operator API against restored PG16 + Neo4j 5
        os.environ["APP_ENV"] = "development"
        os.environ["ABB_TENANT_ID"] = "tenant_alpha"
        os.environ["POSTGRES_DB"] = "agent_black_box_restored"
        os.environ["POSTGRES_USER"] = "agentbb"
        os.environ["POSTGRES_PASSWORD"] = pg_pass
        os.environ["POSTGRES_HOST"] = "127.0.0.1"
        os.environ["POSTGRES_PORT"] = str(pg_dst_port)
        os.environ["NEO4J_URI"] = f"bolt://127.0.0.1:{neo_dst_port}"
        os.environ["NEO4J_USER"] = "neo4j"
        os.environ["NEO4J_PASSWORD"] = neo_pass
        api_settings.get_settings.cache_clear()
        api_deps._postgres_event_store.cache_clear()
        api_deps._shared_defense_pg_pool.cache_clear()
        api_deps._default_defense_coordinator.cache_clear()
        api_deps.get_execution_journal.cache_clear()

        t_api_0 = time.perf_counter()
        client = TestClient(fastapi_app)
        h_resp = client.get("/health")
        assert h_resp.status_code == 200, h_resp.text
        assert h_resp.json()["dependencies"] == {"postgres": True, "neo4j": True}
        hdrs = {"X-ABBX-Operator-Token": "operator_dev_readonly"}
        ev_resp = client.get("/operator/v1/events?run_id=run_dr_v170_001", headers=hdrs)
        assert ev_resp.status_code == 200 and len(ev_resp.json()["items"]) == 2
        pol_resp = client.get("/operator/v1/defense/policies", headers=hdrs)
        assert pol_resp.status_code == 200 and len(pol_resp.json()["policies"]) >= 1
        jrn_resp = client.get("/operator/v1/defense/journal?run_id=run_dr_v170_001", headers=hdrs)
        assert jrn_resp.status_code == 200 and len(jrn_resp.json()["items"]) == 1
        api_ready_ms = round((time.perf_counter() - t_api_0) * 1000.0, 2)

        # -------------------------------------------------------------------
        # BATCH 15: Multi-Replica Concurrency & Controlled PostgreSQL Restart Failover
        # -------------------------------------------------------------------
        pool_rep_a = DefenseConnectionPool(dst_dsn, DefensePoolConfig(min_size=1, max_size=4))
        pool_rep_b = DefenseConnectionPool(dst_dsn, DefensePoolConfig(min_size=1, max_size=4))
        jrn_rep_a = ExecutionJournalManager(pg_pool=pool_rep_a)
        jrn_rep_b = ExecutionJournalManager(pg_pool=pool_rep_b)

        # Concurrent duplicate execution attempt across 2 independent replicas -> exactly 1 succeeds
        def _try_start(j_mgr: ExecutionJournalManager) -> str:
            try:
                j_mgr.create_started_with_optional_lease_tx(
                    action_id="act_multi_replica_race_01",
                    action_fingerprint_sha256="f" * 64,
                    run_id="run_dr_v170_001",
                    session_id="sess_dr_01",
                    agent_instance_id="agent_fin_01",
                    server_id="mcp_accounting",
                    tool_id="accounting.delete_invoice",
                    operation="delete",
                    resource_id="invoice_7281",
                    is_destructive=True,
                    decision_id=eval_dr.decision_record.decision_id,
                )
                return "STARTED"
            except ExecutionJournalConflictError:
                return "CONFLICT_BLOCKED"

        with ThreadPoolExecutor(max_workers=2) as ex:
            race_outcomes = sorted([f.result() for f in [ex.submit(_try_start, jrn_rep_a), ex.submit(_try_start, jrn_rep_b)]])
        assert race_outcomes == ["CONFLICT_BLOCKED", "STARTED"], f"Unexpected multi-replica outcomes: {race_outcomes}"

        # Controlled PostgreSQL primary outage -> readiness 503 -> restart -> pool reconnect -> readiness 200 -> reconcile
        _run(["docker", "stop", pg_dst])
        degraded_health = client.get("/health")
        assert degraded_health.status_code == 503

        t_failover_0 = time.perf_counter()
        _run(["docker", "start", pg_dst])
        _wait_pg(pg_dst, "agentbb", "agent_black_box_restored")
        recovered_health = client.get("/health")
        assert recovered_health.status_code == 200
        pg_restart_recovery_ms = round((time.perf_counter() - t_failover_0) * 1000.0, 2)

        # Replica B reconciles the interrupted in-flight action left in EXECUTION_STARTED across DB restart
        reconciled = jrn_rep_b.reconcile_interrupted_executions(recover_all_in_flight_on_startup=True)
        assert reconciled.interrupted_executions_marked_unknown >= 1
        unknown_rows = jrn_rep_a.list_unknown_outcomes(run_id="run_dr_v170_001")
        assert any(u.action_id == "act_multi_replica_race_01" and u.state == ExecutionState.OUTCOME_UNKNOWN for u in unknown_rows)
        assert reconciled.auto_retried_destructive_actions == 0

        # ---------------------------------------------------------------
        # v1.7.1 Batch 6: failover & crash-consistency regression against adaptive pool liveness
        # ---------------------------------------------------------------
        def _pg_restart() -> None:
            _run(["docker", "restart", "-t", "1", pg_dst])
            _wait_pg(pg_dst, "agentbb", "agent_black_box_restored")

        def _count(sql: str, params: tuple[Any, ...] = ()) -> int:
            with psycopg.connect(dst_dsn) as c2, c2.cursor() as cu2:
                cu2.execute(sql, params)
                return int(cu2.fetchone()[0])

        def _start(j_mgr: ExecutionJournalManager, action_id: str) -> str:
            try:
                j_mgr.create_started_with_optional_lease_tx(
                    action_id=action_id,
                    action_fingerprint_sha256="e" * 64,
                    run_id="run_dr_v170_001",
                    session_id="sess_dr_01",
                    agent_instance_id="agent_fin_01",
                    server_id="mcp_accounting",
                    tool_id="accounting.delete_invoice",
                    operation="delete",
                    resource_id="invoice_7281",
                    is_destructive=True,
                    decision_id=eval_dr.decision_record.decision_id,
                )
                return "STARTED"
            except ExecutionJournalConflictError:
                return "CONFLICT_BLOCKED"
            except Exception as exc:  # fail-closed: pre-dispatch storage error => nothing may have executed
                return f"FAILED_CLOSED:{type(exc).__name__}"

        def _recover(j_mgr: ExecutionJournalManager, max_attempts: int = 4) -> int:
            for n in range(1, max_attempts + 1):
                try:
                    j_mgr.list_entries(limit=1)
                    return n
                except Exception:
                    time.sleep(0.2)
            raise AssertionError("pool did not recover within bounded attempts")

        # S1: hot (recently used) connections + rapid restart => fail closed or succeed, never partial/duplicate
        for _ in range(6):
            jrn_rep_a.list_entries(limit=1)
        _pg_restart()
        s1_first = _start(jrn_rep_a, "act_v171_hot_restart_01")
        assert s1_first == "STARTED" or s1_first.startswith("FAILED_CLOSED:"), s1_first
        s1_attempts = _recover(jrn_rep_a)
        s1_rows = _count("SELECT COUNT(*) FROM abb_execution_journal WHERE action_id = %s", ("act_v171_hot_restart_01",))
        assert s1_rows == (1 if s1_first == "STARTED" else 0), (s1_first, s1_rows)
        # no automatic retry occurred inside the pool/journal: an explicit new call is required
        s1_second = _start(jrn_rep_a, "act_v171_hot_restart_02")
        assert s1_second == "STARTED", s1_second

        # S2: active transaction interrupted by restart => uncommitted work is never persisted
        with psycopg.connect(dst_dsn, autocommit=True) as c3, c3.cursor() as cu3:
            cu3.execute("CREATE TABLE IF NOT EXISTS abb_ci_tx_probe (id INT PRIMARY KEY, note TEXT)")
            cu3.execute("INSERT INTO abb_ci_tx_probe VALUES (1, 'committed_before_restart') ON CONFLICT DO NOTHING")
        s2_outcome = "NOT_INTERRUPTED"
        try:
            with pool_rep_a.connection() as conn_tx:
                with conn_tx.cursor() as cur_tx:
                    cur_tx.execute("INSERT INTO abb_ci_tx_probe VALUES (2, 'uncommitted')")
                _pg_restart()
                conn_tx.commit()
        except Exception as exc:
            s2_outcome = type(exc).__name__
        assert s2_outcome != "NOT_INTERRUPTED", "active transaction unexpectedly survived restart"
        s2_attempts = _recover(jrn_rep_a)
        assert _count("SELECT COUNT(*) FROM abb_ci_tx_probe WHERE id = 2") == 0
        assert _count("SELECT COUNT(*) FROM abb_ci_tx_probe WHERE id = 1") == 1

        # S3: transactional outbox recovery after restart: exactly-once delivery across worker restart
        pending_before = [e.outbox_id for e in jrn_rep_b.list_outbox_events(undispatched_only=True, limit=500)]
        assert pending_before, "expected undispatched outbox events"
        delivered_1: list[str] = []
        HardenedTransactionalOutboxWorker(journal_manager=jrn_rep_b).process_pending(lambda ev: delivered_1.append(ev.outbox_id))
        delivered_2: list[str] = []
        HardenedTransactionalOutboxWorker(journal_manager=jrn_rep_b).process_pending(lambda ev: delivered_2.append(ev.outbox_id))  # fresh worker
        assert len(delivered_1) == len(set(delivered_1)) and set(delivered_1) == set(pending_before)
        assert delivered_2 == [], f"outbox events re-delivered after restart: {delivered_2}"

        # S4: duplicate action id race across replicas after all restarts
        with ThreadPoolExecutor(max_workers=2) as ex:
            s4 = sorted(f.result() for f in [ex.submit(_start, jrn_rep_a, "act_v171_post_restart_race"), ex.submit(_start, jrn_rep_b, "act_v171_post_restart_race")])
        assert s4 == ["CONFLICT_BLOCKED", "STARTED"], s4
        assert _count("SELECT COUNT(*) FROM abb_execution_journal WHERE action_id = %s", ("act_v171_post_restart_race",)) == 1

        # S5: interrupted in-flight (S1/S4 STARTED rows) reconcile to OUTCOME_UNKNOWN with zero auto-retries
        recon2 = jrn_rep_b.reconcile_interrupted_executions(recover_all_in_flight_on_startup=True)
        assert recon2.interrupted_executions_marked_unknown >= 1 and recon2.auto_retried_destructive_actions == 0
        v171_failover = {
            "status": "PASS",
            "liveness_mode": "adaptive",
            "s1_hot_connection_rapid_restart_first_call": s1_first,
            "s1_recovery_attempts": s1_attempts,
            "s1_rows_for_failed_action": s1_rows,
            "s2_active_transaction_interrupted_by": s2_outcome,
            "s2_recovery_attempts": s2_attempts,
            "s2_uncommitted_rows_persisted": 0,
            "s3_outbox_delivered_once": len(delivered_1),
            "s3_redelivered_after_worker_restart": len(delivered_2),
            "s4_post_restart_duplicate_race": s4,
            "s5_reconciled_to_outcome_unknown": recon2.interrupted_executions_marked_unknown,
            "s5_auto_retried_destructive_actions": recon2.auto_retried_destructive_actions,
            "pool_a_metrics": {k: v for k, v in pool_rep_a.get_metrics().items() if k.startswith("liveness") or k.startswith("connection_loss") or k == "health_check_failures"},
            "multi_node_database_ha_claimed": False,
        }

        pool_rep_a.close()
        pool_rep_b.close()
        shared_pool = api_deps._shared_defense_pg_pool()
        if shared_pool is not None:
            shared_pool.close()

        report: dict[str, Any] = {
            "validation_version": "1.7.1",
            "ci_run_id": run_id,
            "batch14_actual_database_backup_restore": {
                "status": "PASS",
                "postgresql_tool": "pg_dump -Fc / pg_restore (PostgreSQL 16)",
                "postgresql_dump_bytes": pg_dump_bytes,
                "postgresql_dump_duration_ms": pg_dump_ms,
                "postgresql_restore_rto_ms": pg_restore_rto_ms,
                "neo4j_tool": "neo4j-admin database dump / neo4j-admin database load (Neo4j 5)",
                "neo4j_dump_bytes": neo_dump_file.stat().st_size,
                "neo4j_dump_duration_ms": neo_dump_ms,
                "neo4j_restore_and_bolt_ready_rto_ms": neo_restore_and_ready_rto_ms,
                "operator_api_startup_and_query_verification_ms": api_ready_ms,
                "total_end_to_end_platform_restore_rto_ms": round(pg_restore_rto_ms + neo_restore_and_ready_rto_ms + api_ready_ms, 2),
                "observed_rpo_committed_transactions_lost": 0,
                "restored_postgresql_counts": restored_counts,
                "restored_neo4j_graph": {"nodes": len(dst_nodes), "edges": len(dst_edges), "causal_path_edges": len(c_path.edges)},
                "signed_evidence_checkpoint_intact": True,
            },
            "batch15_multi_replica_and_db_failover": {
                "status": "PASS",
                "multi_replica_duplicate_execution_race": race_outcomes,
                "readiness_during_pg_outage_http_status": degraded_health.status_code,
                "readiness_after_pg_recovery_http_status": recovered_health.status_code,
                "pg_controlled_restart_reconnection_ms": pg_restart_recovery_ms,
                "interrupted_inflight_reconciled_to_outcome_unknown": reconciled.interrupted_executions_marked_unknown,
                "limitations_retained": [
                    "Validated stateless multi-replica reconnection and controlled single-primary PostgreSQL restart recovery; multi-node streaming standby promotion and Neo4j Enterprise causal clustering are NOT claimed."
                ],
            },
            "v171_failover_and_crash_consistency_regression": v171_failover,
            "batch16_historical_migration_and_upgrade": {
                "status": "PASS",
                "historical_v100_seed_preserved": True,
                "ordered_migrations_applied": first_v100 + upgraded,
                "repeated_idempotent_run_noop": True,
                "incompatible_tampered_checksum_rejected": True,
            },
        }
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    finally:
        for cname in (pg_src, pg_dst, neo_src, neo_dst):
            _run(["docker", "rm", "-f", cname], check=False)
        for vname in (vol_neo_src, vol_neo_dst):
            _run(["docker", "volume", "rm", "-f", vname], check=False)
        _run(["docker", "rmi", "-f", pg_image_tag], check=False)
        shutil.rmtree(dump_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
