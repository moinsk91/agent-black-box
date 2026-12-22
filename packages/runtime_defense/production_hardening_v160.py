# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.6.0 Production Hardening, Durable Replay, Durable Swarm State, Outbox DLQ,
HA Gateway Failover, Backup/DR, Signed Evidence Checkpoints & Quotas (Batches 6, 9–25).

Safety boundaries:
- OBSERVE remains the default operating mode.
- Production autonomous enforcement is permanently locked via multi-signal defense-in-depth
  (APP_ENV, ABB_DEPLOYMENT_PROFILE, synthetic-issuer rejection, test-route lockout) with NO unlock flag.
- SHADOW mode is strictly non-interfering even under database, cache, policy, or telemetry failure.
- Never claims database HA from stateless app replicas alone, never claims legal chain-of-custody
  certification, and never claims external enterprise readiness solely from passing CI.
"""

from __future__ import annotations

from collections import defaultdict, deque
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
from threading import RLock
import time
from typing import Any, Callable

from .swarm_contracts import canonical_json_str, canonical_sha256


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


class ProductionHardeningError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Batch 14: Multi-Signal Production Enforcement Lock Guard (No Unlock Mechanism)
# ---------------------------------------------------------------------------

IMMUTABLE_PRODUCTION_PROFILES: frozenset[str] = frozenset({"production", "prod", "hosted-prod", "live"})
PRODUCTION_PROFILE_PREFIXES: tuple[str, ...] = ("prod-", "prod_", "production-", "production_", "hosted-prod-", "hosted-prod_", "live-", "live_")
SYNTHETIC_ISSUER_MARKERS: tuple[str, ...] = (".synthetic.", "synthetic.abbx.local", "mock-idp", "test-harness")


def _matches_production_token(token: str) -> bool:
    return token in IMMUTABLE_PRODUCTION_PROFILES or token.startswith(PRODUCTION_PROFILE_PREFIXES)


class ProductionEnforcementLockGuard:
    """Defense-in-depth production lock (Batch 14; v1.7.1 Batch 10 recheck).

    Does NOT rely solely on APP_ENV: checks APP_ENV, ABB_DEPLOYMENT_PROFILE, ABB_PRODUCTION_LOCK_SEAL,
    rejects synthetic credential issuers in production profiles, disables test-admin routes, and
    rejects startup if incompatible enforcement flags are configured in production.

    Honest boundary disclosure: synthetic active enforcement code paths and test-admin FastAPI routes
    are packaged in the shared Python module/container tree (`artifact_level_code_exclusion=False`)
    and enforced via fail-closed runtime/startup configuration guards (`configuration_guarded=True`)
    with no unlock flag.
    """

    @staticmethod
    def is_production_profile(env: dict[str, str] | None = None) -> bool:
        src = env if env is not None else os.environ
        app_env = src.get("APP_ENV", "development").strip().lower()
        dep_prof = src.get("ABB_DEPLOYMENT_PROFILE", "").strip().lower()
        lock_seal = src.get("ABB_PRODUCTION_LOCK_SEAL", "").strip().lower()
        return (
            _matches_production_token(app_env)
            or _matches_production_token(dep_prof)
            or lock_seal in {"1", "true", "enforced", "locked"}
        )

    @classmethod
    def validate_startup_posture(cls, env: dict[str, str] | None = None) -> dict[str, Any]:
        src = env if env is not None else os.environ
        is_prod = cls.is_production_profile(src)
        containment_mode = src.get("ABB_CONTAINMENT_DEFAULT_MODE", "observe").strip().lower()
        runtime_mode = src.get("ABB_RUNTIME_DEFENSE_DEFAULT_MODE", "observe").strip().lower()
        synth_active = src.get("ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT", "false").strip().lower() in {"1", "true", "yes", "on"}
        test_admin = (
            src.get("ABB_ENABLE_ISOLATED_TEST_ADMIN", "false").strip().lower() in {"1", "true", "yes", "on"}
            or src.get("ABB_ENABLE_TEST_DEFENSE_ADMIN", "false").strip().lower() in {"1", "true", "yes", "on"}
        )

        if is_prod:
            if containment_mode != "observe":
                raise ProductionHardeningError(
                    "production_startup_non_observe_rejected",
                    f"Production startup rejected: ABB_CONTAINMENT_DEFAULT_MODE='{containment_mode}' (must be 'observe').",
                )
            if runtime_mode not in {"observe", "shadow"}:
                raise ProductionHardeningError(
                    "production_startup_non_observe_rejected",
                    f"Production startup rejected: ABB_RUNTIME_DEFENSE_DEFAULT_MODE='{runtime_mode}' (only 'observe' or 'shadow' permitted; default 'observe').",
                )
            if synth_active:
                raise ProductionHardeningError(
                    "production_startup_synthetic_enforcement_rejected",
                    "Production startup rejected: synthetic active enforcement cannot be enabled in production.",
                )
            if test_admin:
                raise ProductionHardeningError(
                    "production_startup_test_admin_routes_rejected",
                    "Production startup rejected: test-only admin routes must be disabled in production.",
                )
        return {
            "is_production_profile": is_prod,
            "default_mode": "OBSERVE",
            "configured_runtime_mode": runtime_mode.upper(),
            "autonomous_enforcement_locked": True,
            "test_admin_routes_accessible": (not is_prod) and test_admin,
            "separation_mechanism": "configuration_guarded_runtime_and_startup_lock",
            "configuration_guarded": True,
            "artifact_level_code_exclusion": False,
            "production_unlock_mechanism_exists": False,
        }

    @classmethod
    def assert_issuer_permitted(cls, issuer: str, env: dict[str, str] | None = None) -> None:
        if cls.is_production_profile(env):
            low = issuer.strip().lower()
            if any(m in low for m in SYNTHETIC_ISSUER_MARKERS):
                raise ProductionHardeningError(
                    "synthetic_credential_rejected_in_production",
                    f"Synthetic credential issuer '{issuer}' cannot authorize actions in production profile.",
                )


# ---------------------------------------------------------------------------
# Batch 10 & Batch 21: Multi-Instance Durable Replay Protector & Key Rotation
# ---------------------------------------------------------------------------

class SecretKeyRotationManager:
    """Supports active + grace-period verification keys with explicit key_ids and secret redaction (Batch 21)."""

    def __init__(self, *, active_key_id: str, active_secret: str, previous_keys: dict[str, str] | None = None) -> None:
        if len(active_secret.strip()) < 16:
            raise ValueError("Active cryptographic key must be at least 16 characters.")
        self._lock = RLock()
        self._active_kid = active_key_id
        self._keys: dict[str, bytes] = {active_key_id: active_secret.encode("utf-8")}
        for kid, sec in (previous_keys or {}).items():
            if len(sec.strip()) >= 16:
                self._keys[kid] = sec.encode("utf-8")

    @property
    def active_key_id(self) -> str:
        with self._lock:
            return self._active_kid

    def rotate_key(self, *, new_key_id: str, new_secret: str, retain_previous: bool = True) -> None:
        if len(new_secret.strip()) < 16:
            raise ValueError("Rotated key must be at least 16 characters.")
        with self._lock:
            if not retain_previous:
                self._keys.clear()
            self._keys[new_key_id] = new_secret.encode("utf-8")
            self._active_kid = new_key_id

    def revoke_key(self, key_id: str) -> None:
        with self._lock:
            if key_id == self._active_kid:
                raise ProductionHardeningError("cannot_revoke_active_key", "Rotate to a new active key before revoking.")
            self._keys.pop(key_id, None)

    def sign(self, payload: bytes) -> tuple[str, str]:
        with self._lock:
            kid = self._active_kid
            secret = self._keys[kid]
        return kid, hmac.new(secret, payload, hashlib.sha256).hexdigest()

    def verify(self, *, key_id: str, payload: bytes, signature_hex: str) -> bool:
        with self._lock:
            secret = self._keys.get(key_id)
        if secret is None:
            return False
        expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_hex)

    def redacted_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_key_id": self._active_kid,
                "valid_key_ids": sorted(self._keys.keys()),
                "secret_material_redacted": True,
            }


class DurableReplayProtector:
    """Multi-instance durable replay protection surviving gateway restarts & load-balancing (Batch 10).

    Binds authenticated requests to `(method, destination, body_sha256, principal, tenant_id,
    session_id, key_id, timestamp, nonce)` and stores nonces durably in PostgreSQL or SQLite WAL.
    """

    def __init__(
        self,
        *,
        key_manager: SecretKeyRotationManager,
        pg_pool: Any | None = None,
        sqlite_path: str | Path | None = None,
        max_skew_seconds: int = 30,
        nonce_ttl_seconds: int = 120,
    ) -> None:
        self._keys = key_manager
        self._pg_pool = pg_pool
        self._sqlite_path = Path(sqlite_path) if sqlite_path else None
        self._max_skew = max(5, int(max_skew_seconds))
        self._ttl = max(30, int(nonce_ttl_seconds))
        self._lock = RLock()
        self._mem_nonces: dict[tuple[str, str, str], float] = {}
        if self._sqlite_path is not None:
            self._sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(self._sqlite_path)) as conn:
                conn.executescript(
                    """
                    PRAGMA journal_mode=WAL;
                    CREATE TABLE IF NOT EXISTS abb_gateway_replay_nonces (
                        tenant_id TEXT NOT NULL,
                        gateway_id TEXT NOT NULL,
                        nonce TEXT NOT NULL,
                        expires_epoch REAL NOT NULL,
                        PRIMARY KEY (tenant_id, gateway_id, nonce)
                    );
                    """
                )

    def sign_request(
        self,
        *,
        gateway_id: str,
        tenant_id: str,
        principal: str,
        session_id: str,
        http_method: str,
        destination: str,
        body_bytes: bytes,
        nonce: str | None = None,
        timestamp_epoch: int | None = None,
    ) -> dict[str, str]:
        ts = str(int(time.time()) if timestamp_epoch is None else int(timestamp_epoch))
        used_nonce = (nonce or secrets.token_hex(12)).strip()
        body_sha = _sha256_hex(body_bytes)
        canonical = f"{gateway_id}|{tenant_id}|{principal}|{session_id}|{http_method.upper()}|{destination}|{body_sha}|{ts}|{used_nonce}".encode("utf-8")
        kid, sig = self._keys.sign(canonical)
        return {
            "X-ABBX-Gateway-Id": gateway_id,
            "X-ABBX-Tenant-Id": tenant_id,
            "X-ABBX-Verified-Principal": principal,
            "X-ABBX-Session-Binding": session_id,
            "X-ABBX-Http-Method": http_method.upper(),
            "X-ABBX-Destination": destination,
            "X-ABBX-Request-Sha256": body_sha,
            "X-ABBX-Gateway-Ts": ts,
            "X-ABBX-Gateway-Nonce": used_nonce,
            "X-ABBX-Key-Id": kid,
            "X-ABBX-Gateway-Auth": sig,
        }

    def verify_and_consume(
        self,
        headers: dict[str, str],
        *,
        expected_method: str,
        expected_destination: str,
        actual_body_bytes: bytes,
        expected_tenant_id: str | None = None,
        expected_session_id: str | None = None,
    ) -> tuple[bool, str]:
        low = {k.lower(): v.strip() for k, v in headers.items()}
        gw_id = low.get("x-abbx-gateway-id", "")
        tenant_id = low.get("x-abbx-tenant-id", "")
        principal = low.get("x-abbx-verified-principal", "")
        session_id = low.get("x-abbx-session-binding", "")
        method = low.get("x-abbx-http-method", "")
        dest = low.get("x-abbx-destination", "")
        body_sha = low.get("x-abbx-request-sha256", "")
        ts_raw = low.get("x-abbx-gateway-ts", "")
        nonce = low.get("x-abbx-gateway-nonce", "")
        kid = low.get("x-abbx-key-id", "")
        sig = low.get("x-abbx-gateway-auth", "")

        if not all((gw_id, tenant_id, principal, session_id, method, dest, body_sha, ts_raw, nonce, kid, sig)):
            return False, "MISSING_BOUND_GATEWAY_HEADERS"
        if expected_tenant_id and tenant_id != expected_tenant_id:
            return False, "CROSS_TENANT_REPLAY_OR_MISMATCH"
        if expected_session_id and session_id != expected_session_id:
            return False, "SESSION_CHANGE_REPLAY_REJECTED"
        if method != expected_method.upper() or dest != expected_destination:
            return False, "METHOD_OR_DESTINATION_TAMPERING"
        if not hmac.compare_digest(body_sha, _sha256_hex(actual_body_bytes)):
            return False, "REQUEST_BODY_HASH_MISMATCH"
        try:
            ts_int = int(ts_raw)
        except ValueError:
            return False, "INVALID_TIMESTAMP"
        now_int = int(time.time())
        if abs(now_int - ts_int) > self._max_skew:
            return False, "TIMESTAMP_OUTSIDE_SKEW_WINDOW"

        canonical = f"{gw_id}|{tenant_id}|{principal}|{session_id}|{method}|{dest}|{body_sha}|{ts_raw}|{nonce}".encode("utf-8")
        if not self._keys.verify(key_id=kid, payload=canonical, signature_hex=sig):
            return False, "INVALID_OR_REVOKED_KEY_SIGNATURE"

        # Durable atomic nonce insertion across gateway instances & restarts
        now_utc = _utc_now()
        exp_utc = now_utc + timedelta(seconds=self._ttl)
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute("DELETE FROM abb_gateway_replay_nonces WHERE expires_at_utc <= %s", (now_utc,))
                cur.execute(
                    """
                    INSERT INTO abb_gateway_replay_nonces (
                        tenant_id, gateway_id, nonce, key_id, http_method, destination,
                        request_body_sha256, verified_principal, issued_at_epoch, expires_at_utc
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tenant_id, gateway_id, nonce) DO NOTHING
                    RETURNING nonce
                    """,
                    (tenant_id, gw_id, nonce, kid, method, dest, body_sha, principal, ts_int, exp_utc),
                )
                inserted = cur.fetchone()
                if not inserted:
                    return False, "DURABLE_NONCE_REPLAY_DETECTED"
            return True, "VERIFIED_DURABLE_NONCE_CONSUMED"

        if self._sqlite_path is not None:
            now_ep = time.time()
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                conn.execute("DELETE FROM abb_gateway_replay_nonces WHERE expires_epoch <= ?", (now_ep,))
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO abb_gateway_replay_nonces (tenant_id, gateway_id, nonce, expires_epoch)
                    VALUES (?, ?, ?, ?)
                    """,
                    (tenant_id, gw_id, nonce, now_ep + self._ttl),
                )
                conn.commit()
                if cur.rowcount == 0:
                    return False, "DURABLE_NONCE_REPLAY_DETECTED"
            return True, "VERIFIED_DURABLE_NONCE_CONSUMED"

        now_m = time.monotonic()
        k = (tenant_id, gw_id, nonce)
        with self._lock:
            for old_k in [ok for ok, exp in self._mem_nonces.items() if exp <= now_m]:
                self._mem_nonces.pop(old_k, None)
            if k in self._mem_nonces:
                return False, "DURABLE_NONCE_REPLAY_DETECTED"
            self._mem_nonces[k] = now_m + self._ttl
        return True, "VERIFIED_DURABLE_NONCE_CONSUMED"


# ---------------------------------------------------------------------------
# Batch 11: Durable Shared Swarm Containment Store Connected to Gateway Admission
# ---------------------------------------------------------------------------

class DurableSwarmContainmentStore:
    """Durable shared backing for delegation freezes, agent restrictions & tool circuit breakers (Batch 11).

    Explicitly separates a DB restriction record from actual gateway admission enforcement:
    `enforced_by_gateways` only populates when a gateway replica actively evaluates and enforces it.
    """

    def __init__(self, *, pg_pool: Any | None = None, sqlite_path: str | Path | None = None) -> None:
        self._pg_pool = pg_pool
        self._sqlite_path = Path(sqlite_path) if sqlite_path else None
        self._lock = RLock()
        self._mem: dict[str, dict[str, Any]] = {}
        if self._sqlite_path is not None:
            self._sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(self._sqlite_path)) as conn:
                conn.executescript(
                    """
                    PRAGMA journal_mode=WAL;
                    CREATE TABLE IF NOT EXISTS abb_durable_swarm_restrictions (
                        restriction_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        restriction_kind TEXT NOT NULL,
                        target_agent_id TEXT,
                        target_tool_id TEXT,
                        active INTEGER NOT NULL DEFAULT 1,
                        enforced_gateways_json TEXT NOT NULL,
                        expires_at_utc TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    );
                    """
                )

    def put_restriction(
        self,
        *,
        tenant_id: str,
        restriction_kind: str,
        created_by: str,
        caller_role: str,
        target_agent_id: str | None = None,
        target_tool_id: str | None = None,
        ttl_seconds: int = 300,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if created_by.startswith("agent:") or caller_role.upper() not in {"CONTAINMENT_OPERATOR", "TENANT_ADMIN"}:
            raise ProductionHardeningError("unauthorized_durable_restriction", "Caller cannot persist swarm restrictions.")
        now = _utc_now()
        exp = now + timedelta(seconds=max(5, int(ttl_seconds)))
        rid = _new_id("drest")
        rec = {
            "restriction_id": rid,
            "tenant_id": tenant_id,
            "restriction_kind": restriction_kind.upper(),
            "target_agent_id": target_agent_id,
            "target_tool_id": target_tool_id,
            "active": True,
            "enforced_by_gateways": [],
            "posture": "DB_RECORDED_PENDING_GATEWAY_ENFORCEMENT",
            "expires_at_utc": exp.isoformat(),
            "created_by": created_by,
            "payload": dict(payload or {}),
        }
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_durable_swarm_restrictions (
                        restriction_id, tenant_id, restriction_kind, target_agent_id, target_tool_id,
                        payload_json, active, enforced_by_gateways_json, expires_at_utc, created_by
                    ) VALUES (%s, %s, %s, %s, %s, %s::jsonb, TRUE, '[]'::jsonb, %s, %s)
                    """,
                    (rid, tenant_id, rec["restriction_kind"], target_agent_id, target_tool_id, json.dumps(rec["payload"]), exp, created_by),
                )
        elif self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                conn.execute(
                    """
                    INSERT INTO abb_durable_swarm_restrictions
                        (restriction_id, tenant_id, restriction_kind, target_agent_id, target_tool_id, active, enforced_gateways_json, expires_at_utc, payload_json)
                    VALUES (?, ?, ?, ?, ?, 1, '[]', ?, ?)
                    """,
                    (rid, tenant_id, rec["restriction_kind"], target_agent_id, target_tool_id, exp.isoformat(), json.dumps(rec)),
                )
                conn.commit()
        else:
            with self._lock:
                self._mem[rid] = rec
        return rec

    def check_gateway_admission(
        self,
        *,
        gateway_id: str,
        tenant_id: str,
        agent_id: str,
        tool_id: str,
        has_delegation_lineage: bool = False,
    ) -> tuple[bool, str, str | None]:
        """Evaluated directly inside GenericMcpSecurityGateway admission path across restarts."""
        now = _utc_now()
        active_rows = self._load_active_for_tenant(tenant_id, now)
        for row in active_rows:
            kind = row["restriction_kind"]
            r_agent = row.get("target_agent_id")
            r_tool = row.get("target_tool_id")
            matched = False
            reason = ""
            if kind == "AGENT_RESTRICTION" and r_agent == agent_id and (r_tool is None or r_tool == tool_id):
                matched, reason = True, "DURABLE_SWARM_AGENT_RESTRICTION_DENIED"
            elif kind == "TOOL_CIRCUIT_BREAKER" and r_tool == tool_id and (r_agent is None or r_agent == agent_id):
                matched, reason = True, "DURABLE_SWARM_TOOL_CIRCUIT_BREAKER_DENIED"
            elif kind == "DELEGATION_FREEZE" and has_delegation_lineage and r_agent == agent_id:
                matched, reason = True, "DURABLE_SWARM_DELEGATION_FREEZE_DENIED"
            if matched:
                self._record_gateway_enforcement_ack(row["restriction_id"], gateway_id)
                return False, reason, row["restriction_id"]
        return True, "ADMISSION_PERMITTED", None

    def recover_restriction(self, *, tenant_id: str, restriction_id: str, caller_id: str, caller_role: str) -> bool:
        if caller_id.startswith("agent:") or caller_role.upper() not in {"CONTAINMENT_OPERATOR", "TENANT_ADMIN"}:
            raise ProductionHardeningError("unauthorized_durable_recovery", "Caller cannot recover durable restrictions.")
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    "UPDATE abb_durable_swarm_restrictions SET active = FALSE, updated_at_utc = NOW() WHERE restriction_id = %s AND tenant_id = %s RETURNING restriction_id",
                    (restriction_id, tenant_id),
                )
                return cur.fetchone() is not None
        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                cur = conn.execute(
                    "UPDATE abb_durable_swarm_restrictions SET active = 0 WHERE restriction_id = ? AND tenant_id = ?",
                    (restriction_id, tenant_id),
                )
                conn.commit()
                return cur.rowcount > 0
        with self._lock:
            rec = self._mem.get(restriction_id)
            if not rec or rec["tenant_id"] != tenant_id:
                return False
            rec["active"] = False
            return True

    def _record_gateway_enforcement_ack(self, restriction_id: str, gateway_id: str) -> None:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE abb_durable_swarm_restrictions
                    SET enforced_by_gateways_json = (
                        SELECT jsonb_agg(DISTINCT elem)
                        FROM jsonb_array_elements_text(enforced_by_gateways_json || jsonb_build_array(%s::text)) AS elem
                    ),
                    updated_at_utc = NOW()
                    WHERE restriction_id = %s
                    """,
                    (gateway_id, restriction_id),
                )
        elif self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                row = conn.execute(
                    "SELECT enforced_gateways_json FROM abb_durable_swarm_restrictions WHERE restriction_id = ?",
                    (restriction_id,),
                ).fetchone()
                if row:
                    gws = sorted(set(json.loads(row[0]) + [gateway_id]))
                    conn.execute(
                        "UPDATE abb_durable_swarm_restrictions SET enforced_gateways_json = ? WHERE restriction_id = ?",
                        (json.dumps(gws), restriction_id),
                    )
                    conn.commit()
        else:
            with self._lock:
                rec = self._mem.get(restriction_id)
                if rec and gateway_id not in rec["enforced_by_gateways"]:
                    rec["enforced_by_gateways"].append(gateway_id)
                    rec["posture"] = "GATEWAY_ADMISSION_ENFORCED"

    def _load_active_for_tenant(self, tenant_id: str, now: datetime) -> list[dict[str, Any]]:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT restriction_id, restriction_kind, target_agent_id, target_tool_id, enforced_by_gateways_json
                    FROM abb_durable_swarm_restrictions
                    WHERE tenant_id = %s AND active = TRUE AND expires_at_utc > %s
                    """,
                    (tenant_id, now),
                )
                return [dict(r) for r in cur.fetchall()]
        if self._sqlite_path is not None:
            with self._lock, closing(sqlite3.connect(self._sqlite_path)) as conn:
                rows = conn.execute(
                    """
                    SELECT restriction_id, restriction_kind, target_agent_id, target_tool_id, expires_at_utc
                    FROM abb_durable_swarm_restrictions
                    WHERE tenant_id = ? AND active = 1
                    """,
                    (tenant_id,),
                ).fetchall()
                out = []
                for r in rows:
                    exp = datetime.fromisoformat(r[4].replace("Z", "+00:00"))
                    if exp > now:
                        out.append({"restriction_id": r[0], "restriction_kind": r[1], "target_agent_id": r[2], "target_tool_id": r[3]})
                return out
        with self._lock:
            return [
                dict(r)
                for r in self._mem.values()
                if r["tenant_id"] == tenant_id
                and r["active"]
                and datetime.fromisoformat(r["expires_at_utc"].replace("Z", "+00:00")) > now
            ]


# ---------------------------------------------------------------------------
# Batch 6: Hardened Transactional Outbox Worker (Retries, Dedup, DLQ, Backpressure)
# ---------------------------------------------------------------------------

class HardenedTransactionalOutboxWorker:
    """Reliable transactional outbox consumer with idempotent dedup, bounded retries & DLQ (Batch 6)."""

    def __init__(self, *, journal_manager: Any, max_attempts: int = 3, max_inflight_batch: int = 100) -> None:
        self._journal = journal_manager
        self._max_attempts = max(1, int(max_attempts))
        self._max_batch = max(1, int(max_inflight_batch))
        self._lock = RLock()
        self._consumed_ids: set[str] = set()
        self._attempts: dict[str, int] = defaultdict(int)
        self._dlq: list[dict[str, Any]] = []
        self._delivered_events: list[dict[str, Any]] = []

    def process_pending(self, consumer_fn: Callable[[ Any], None]) -> dict[str, int]:
        pending = self._journal.list_outbox_events(undispatched_only=True, limit=self._max_batch)
        delivered = 0
        duplicates_skipped = 0
        retried = 0
        dead_lettered = 0

        for ev in pending:
            with self._lock:
                if ev.outbox_id in self._consumed_ids:
                    duplicates_skipped += 1
                    self._mark_dispatched(ev.outbox_id)
                    continue
            try:
                consumer_fn(ev)
                with self._lock:
                    self._consumed_ids.add(ev.outbox_id)
                    self._delivered_events.append(
                        {"outbox_id": ev.outbox_id, "journal_id": ev.journal_id, "event_type": ev.event_type}
                    )
                self._mark_dispatched(ev.outbox_id)
                delivered += 1
            except Exception as exc:
                with self._lock:
                    self._attempts[ev.outbox_id] += 1
                    att = self._attempts[ev.outbox_id]
                if att >= self._max_attempts:
                    self._move_to_dlq(ev, att, str(exc))
                    self._mark_dispatched(ev.outbox_id)
                    dead_lettered += 1
                else:
                    retried += 1

        return {
            "delivered": delivered,
            "duplicates_skipped": duplicates_skipped,
            "retried": retried,
            "dead_lettered": dead_lettered,
            "dlq_depth": len(self._dlq),
        }

    def _mark_dispatched(self, outbox_id: str) -> None:
        pool = getattr(self._journal, "_pg_pool", None)
        sq = getattr(self._journal, "_sqlite_path", None)
        if pool is not None:
            with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    "UPDATE abb_execution_outbox SET dispatched = TRUE, dispatched_at_utc = NOW() WHERE outbox_id = %s",
                    (outbox_id,),
                )
        elif sq is not None:
            with closing(sqlite3.connect(sq)) as conn:
                row = conn.execute("SELECT payload_json FROM abb_execution_outbox WHERE outbox_id = ?", (outbox_id,)).fetchone()
                if row:
                    obj = json.loads(row[0])
                    obj["dispatched"] = True
                    obj["dispatched_at_utc"] = _utc_now().isoformat()
                    conn.execute(
                        "UPDATE abb_execution_outbox SET dispatched = 1, payload_json = ? WHERE outbox_id = ?",
                        (json.dumps(obj, sort_keys=True), outbox_id),
                    )
                else:
                    conn.execute("UPDATE abb_execution_outbox SET dispatched = 1 WHERE outbox_id = ?", (outbox_id,))
                conn.commit()
        else:
            mem = getattr(self._journal, "_mem_outbox", {})
            if outbox_id in mem:
                mem[outbox_id] = mem[outbox_id].model_copy(update={"dispatched": True, "dispatched_at_utc": _utc_now()})

    def _move_to_dlq(self, ev: Any, attempts: int, err: str) -> None:
        dlq_rec = {
            "dlq_id": _new_id("dlq"),
            "outbox_id": ev.outbox_id,
            "journal_id": ev.journal_id,
            "action_id": ev.action_id,
            "event_type": ev.event_type,
            "attempt_count": attempts,
            "last_error": err[:512],
            "dead_lettered_at_utc": _utc_now().isoformat(),
        }
        with self._lock:
            self._dlq.append(dlq_rec)
        pool = getattr(self._journal, "_pg_pool", None)
        if pool is not None:
            with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_execution_outbox_dlq
                        (dlq_id, outbox_id, journal_id, action_id, event_type, payload_json, attempt_count, last_error)
                    VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                    ON CONFLICT (outbox_id) DO NOTHING
                    """,
                    (dlq_rec["dlq_id"], ev.outbox_id, ev.journal_id, ev.action_id, ev.event_type, json.dumps(ev.payload), attempts, dlq_rec["last_error"]),
                )

    def list_dlq(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._dlq)


# ---------------------------------------------------------------------------
# Batch 15: Shadow-Mode Noninterference Guard
# ---------------------------------------------------------------------------

class ShadowModeNoninterferenceGuard:
    """Ensures SHADOW mode never blocks or alters downstream tool execution on defense subsystem faults (Batch 15)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._degraded_events: list[dict[str, Any]] = []

    def execute_shadow_safely(
        self,
        *,
        shadow_eval_fn: Callable[[], Any],
        downstream_fn: Callable[[], dict[str, Any]],
        tool_name: str,
        run_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        telemetry_meta: dict[str, Any] = {"mode": "SHADOW", "simulated_only": True, "enforced": False, "telemetry_degraded": False}
        try:
            shadow_eval_fn()
        except Exception as exc:
            telemetry_meta["telemetry_degraded"] = True
            telemetry_meta["degraded_reason"] = f"{exc.__class__.__name__}:{exc}"
            with self._lock:
                self._degraded_events.append(
                    {"run_id": run_id, "tool_name": tool_name, "error": telemetry_meta["degraded_reason"], "at_utc": _utc_now().isoformat()}
                )
        # Downstream tool ALWAYS runs unaltered in SHADOW mode!
        result = downstream_fn()
        return result, telemetry_meta

    @property
    def degraded_count(self) -> int:
        with self._lock:
            return len(self._degraded_events)


# ---------------------------------------------------------------------------
# Batches 16 & 17: Stateless Multi-Gateway Load Balancer & Failover Cluster
# ---------------------------------------------------------------------------

class MultiGatewayFailoverCluster:
    """Disposable multi-gateway load-balancing and failover harness over shared durable state (Batches 16–17).

    Disclosure: Application gateway failover does NOT provide database HA; PostgreSQL/Neo4j HA requires
    dedicated database replication outside stateless gateway replicas.
    """

    def __init__(self, gateways: list[Any]) -> None:
        if not gateways:
            raise ValueError("MultiGatewayFailoverCluster requires at least one gateway replica.")
        self._gateways = list(gateways)
        self._healthy: dict[str, bool] = {g.gateway_id: True for g in gateways}
        self._rr_idx = 0
        self._lock = RLock()

    def set_replica_health(self, gateway_id: str, healthy: bool) -> None:
        with self._lock:
            self._healthy[gateway_id] = bool(healthy)

    def dispatch_jsonrpc(
        self,
        msg: dict[str, Any],
        *,
        caller_context: Any,
        is_non_idempotent_mutation: bool = False,
    ) -> tuple[dict[str, Any] | None, str, float]:
        t0 = time.perf_counter_ns()
        with self._lock:
            n = len(self._gateways)
            start = self._rr_idx % n
            self._rr_idx += 1
            ordered = [self._gateways[(start + offset) % n] for offset in range(n)]

        for gw in ordered:
            with self._lock:
                is_up = self._healthy.get(gw.gateway_id, True)
            if not is_up:
                continue
            try:
                resp, _sess = gw.handle_jsonrpc_object(msg, caller_context=caller_context)
                failover_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
                return resp, gw.gateway_id, failover_ms
            except Exception as exc:
                # NEVER auto-retry a non-idempotent destructive call after ambiguous replica failure!
                if is_non_idempotent_mutation:
                    raise ProductionHardeningError(
                        "ambiguous_replica_failure_no_auto_retry",
                        f"Gateway '{gw.gateway_id}' failed during non-idempotent mutation; refusing unsafe automatic retry: {exc}",
                    ) from exc
                with self._lock:
                    self._healthy[gw.gateway_id] = False
                continue
        raise ProductionHardeningError("all_gateway_replicas_unavailable", "No healthy gateway replicas available.")


# ---------------------------------------------------------------------------
# Batches 18 & 19: Backup & Disaster Recovery + Migration Upgrade Validator
# ---------------------------------------------------------------------------

class BackupAndDisasterRecoveryManager:
    """Integrity-manifested disposable backup & restore verifier with measured RTO and RPO (Batch 18)."""

    def __init__(self, *, signing_key: str = "disposable-ci-backup-integrity-key") -> None:
        self._secret = signing_key.encode("utf-8")

    def create_backup_bundle(self, *, target_dir: Path, state_snapshot: dict[str, Any]) -> dict[str, Any]:
        target_dir.mkdir(parents=True, exist_ok=True)
        snapshot_ts = _utc_now()
        canonical_bytes = canonical_json_str(state_snapshot).encode("utf-8")
        data_file = target_dir / "abbx_state_backup.json"
        data_file.write_bytes(canonical_bytes)
        digest = _sha256_hex(canonical_bytes)
        sig = hmac.new(self._secret, canonical_bytes, hashlib.sha256).hexdigest()
        manifest = {
            "backup_version": "1.6.0",
            "snapshot_at_utc": snapshot_ts.isoformat(),
            "payload_file": data_file.name,
            "payload_bytes": len(canonical_bytes),
            "payload_sha256": digest,
            "hmac_sha256": sig,
            "section_counts": {k: len(v) if isinstance(v, (list, dict)) else 1 for k, v in state_snapshot.items()},
            "encryption_guidance": "Encrypt off-host archives with age or AES-256-GCM using KMS-managed keys outside the database host.",
        }
        (target_dir / "backup_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        return manifest

    def verify_and_restore_bundle(self, *, target_dir: Path, latest_write_utc: datetime | None = None) -> dict[str, Any]:
        t0 = time.perf_counter_ns()
        manifest = json.loads((target_dir / "backup_manifest.json").read_text(encoding="utf-8"))
        raw = (target_dir / manifest["payload_file"]).read_bytes()
        actual_sha = _sha256_hex(raw)
        expected_sig = hmac.new(self._secret, raw, hashlib.sha256).hexdigest()
        if actual_sha != manifest["payload_sha256"] or not hmac.compare_digest(expected_sig, manifest["hmac_sha256"]):
            raise ProductionHardeningError("backup_integrity_verification_failed", "Backup SHA-256 or HMAC verification failed.")
        restored = json.loads(raw.decode("utf-8"))
        restored_counts = {k: len(v) if isinstance(v, (list, dict)) else 1 for k, v in restored.items()}
        if restored_counts != manifest["section_counts"]:
            raise ProductionHardeningError("backup_record_count_mismatch", "Restored record counts do not match manifest.")
        rto_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        snap_dt = datetime.fromisoformat(manifest["snapshot_at_utc"].replace("Z", "+00:00"))
        ref_dt = latest_write_utc or snap_dt
        rpo_seconds = round(max(0.0, (ref_dt - snap_dt).total_seconds()), 4)
        return {
            "verified": True,
            "restored_state": restored,
            "restored_counts": restored_counts,
            "measured_rto_ms": rto_ms,
            "observed_rpo_seconds": rpo_seconds,
        }


# ---------------------------------------------------------------------------
# Batch 20: Signed Evidence Checkpoint Ledger (Truncation & Chain-Replacement Detection)
# ---------------------------------------------------------------------------

class SignedEvidenceCheckpointLedger:
    """Tenant-separated hash-chained evidence ledger with signed checkpoints (Batch 20).

    Detects in-ledger tampering, missing records, tail truncation, and full-chain replacement
    when checkpoints are verified against an independently held verification key.
    Disclosure: Does NOT prevent a root host/DB superuser holding the signing key from rewriting
    both ledger and checkpoints, and does NOT constitute legal chain-of-custody certification.
    """

    def __init__(self, *, key_manager: SecretKeyRotationManager) -> None:
        self._keys = key_manager
        self._lock = RLock()
        self._chains: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._checkpoints: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def append_event(self, *, tenant_id: str, category: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            chain = self._chains[tenant_id]
            seq = len(chain) + 1
            prev_hash = chain[-1]["entry_hash_sha256"] if chain else "0" * 64
            ts = _utc_now().isoformat()
            body = {"seq": seq, "tenant_id": tenant_id, "category": category, "payload": payload, "prev_hash_sha256": prev_hash, "at_utc": ts}
            ehash = canonical_sha256(body)
            rec = {**body, "entry_hash_sha256": ehash}
            chain.append(rec)
            return rec

    def create_signed_checkpoint(self, *, tenant_id: str) -> dict[str, Any]:
        with self._lock:
            chain = self._chains[tenant_id]
            seq = len(chain)
            head = chain[-1]["entry_hash_sha256"] if chain else "0" * 64
            msg = f"{tenant_id}|{seq}|{head}".encode("utf-8")
            kid, sig = self._keys.sign(msg)
            ckpt = {
                "checkpoint_id": _new_id("evckpt"),
                "tenant_id": tenant_id,
                "up_to_seq": seq,
                "head_hash_sha256": head,
                "key_id": kid,
                "signature_hex": sig,
                "created_at_utc": _utc_now().isoformat(),
            }
            self._checkpoints[tenant_id].append(ckpt)
            return ckpt

    def verify_tenant_ledger(self, *, tenant_id: str, external_checkpoint: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            chain = list(self._chains.get(tenant_id, []))
            ckpts = list(self._checkpoints.get(tenant_id, []))
        prev = "0" * 64
        for idx, rec in enumerate(chain):
            expected_seq = idx + 1
            if rec["seq"] != expected_seq:
                return {"valid": False, "reason": "MISSING_OR_REORDERED_RECORD", "at_seq": expected_seq}
            if rec["prev_hash_sha256"] != prev:
                return {"valid": False, "reason": "PREV_HASH_BROKEN", "at_seq": expected_seq}
            expected_hash = canonical_sha256(
                {
                    "seq": rec["seq"],
                    "tenant_id": rec["tenant_id"],
                    "category": rec["category"],
                    "payload": rec["payload"],
                    "prev_hash_sha256": rec["prev_hash_sha256"],
                    "at_utc": rec["at_utc"],
                }
            )
            if rec["entry_hash_sha256"] != expected_hash:
                return {"valid": False, "reason": "ENTRY_PAYLOAD_TAMPERED", "at_seq": expected_seq}
            prev = rec["entry_hash_sha256"]

        to_verify = list(ckpts)
        if external_checkpoint is not None:
            to_verify.append(external_checkpoint)
        for ck in to_verify:
            msg = f"{tenant_id}|{ck['up_to_seq']}|{ck['head_hash_sha256']}".encode("utf-8")
            if not self._keys.verify(key_id=ck["key_id"], payload=msg, signature_hex=ck["signature_hex"]):
                return {"valid": False, "reason": "CHECKPOINT_SIGNATURE_INVALID"}
            if len(chain) < ck["up_to_seq"]:
                return {"valid": False, "reason": "LEDGER_TRUNCATION_DETECTED", "expected_min_seq": ck["up_to_seq"], "actual_seq": len(chain)}
            if ck["up_to_seq"] > 0 and chain[ck["up_to_seq"] - 1]["entry_hash_sha256"] != ck["head_hash_sha256"]:
                return {"valid": False, "reason": "CHAIN_REPLACEMENT_DETECTED", "at_seq": ck["up_to_seq"]}

        return {
            "valid": True,
            "tenant_id": tenant_id,
            "verified_entries": len(chain),
            "verified_checkpoints": len(to_verify),
            "legal_chain_of_custody_claimed": False,
        }


# ---------------------------------------------------------------------------
# Batches 24 & 25: Resource Exhaustion Backpressure & Bounded Operational Metrics
# ---------------------------------------------------------------------------

class TenantResourceQuotaBackpressure:
    """Prevents any single tenant from monopolizing shared queues, memory, or plan sizes (Batch 24)."""

    def __init__(
        self,
        *,
        max_inflight_per_tenant: int = 64,
        max_global_inflight: int = 256,
        max_payload_bytes: int = 65536,
        max_graph_depth: int = 16,
    ) -> None:
        self._max_tenant = max(1, int(max_inflight_per_tenant))
        self._max_global = max(1, int(max_global_inflight))
        self._max_bytes = max(1024, int(max_payload_bytes))
        self._max_depth = max(1, int(max_graph_depth))
        self._lock = RLock()
        self._tenant_inflight: dict[str, int] = defaultdict(int)
        self._global_inflight = 0
        self._rejections = 0

    def try_admit(self, *, tenant_id: str, payload_bytes: int = 0, graph_depth: int = 0) -> tuple[bool, str]:
        if payload_bytes > self._max_bytes:
            return False, "PAYLOAD_SIZE_LIMIT_EXCEEDED"
        if graph_depth > self._max_depth:
            return False, "GRAPH_TRAVERSAL_DEPTH_EXCEEDED"
        with self._lock:
            if self._global_inflight >= self._max_global:
                self._rejections += 1
                return False, "GLOBAL_BACKPRESSURE_SATURATED"
            if self._tenant_inflight[tenant_id] >= self._max_tenant:
                self._rejections += 1
                return False, "TENANT_QUOTA_BACKPRESSURE_EXCEEDED"
            self._tenant_inflight[tenant_id] += 1
            self._global_inflight += 1
            return True, "ADMITTED"

    def release(self, *, tenant_id: str) -> None:
        with self._lock:
            if self._tenant_inflight[tenant_id] > 0:
                self._tenant_inflight[tenant_id] -= 1
                self._global_inflight = max(0, self._global_inflight - 1)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "global_inflight": self._global_inflight,
                "max_global_inflight": self._max_global,
                "max_inflight_per_tenant": self._max_tenant,
                "backpressure_rejections": self._rejections,
            }


class BoundedOperationalMetricsCollector:
    """Bounded-cardinality operational metrics with secret redaction & disabled-by-default export (Batch 25)."""

    ALLOWED_COUNTERS: frozenset[str] = frozenset(
        {
            "requests_total",
            "errors_total",
            "auth_failures_total",
            "evidence_persistence_failures_total",
            "unknown_execution_outcomes_total",
            "replay_rejections_total",
            "backpressure_rejections_total",
        }
    )

    def __init__(self, *, max_latency_samples: int = 1024, external_export_enabled: bool = False) -> None:
        self._lock = RLock()
        self._external_export = bool(external_export_enabled)
        self._counters: dict[str, int] = {k: 0 for k in self.ALLOWED_COUNTERS}
        self._latencies: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=max_latency_samples))

    def inc(self, counter_name: str, amount: int = 1) -> None:
        key = counter_name if counter_name in self.ALLOWED_COUNTERS else "errors_total"
        with self._lock:
            self._counters[key] += int(amount)

    def observe_latency_ms(self, stage: str, ms: float) -> None:
        safe_stage = stage[:48]
        with self._lock:
            if len(self._latencies) < 32 or safe_stage in self._latencies:
                self._latencies[safe_stage].append(float(ms))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            lat_summary = {}
            for stg, vals in self._latencies.items():
                if vals:
                    s = sorted(vals)
                    lat_summary[stg] = {
                        "count": len(s),
                        "p50_ms": round(s[int(0.50 * (len(s) - 1))], 4),
                        "p95_ms": round(s[int(0.95 * (len(s) - 1))], 4),
                    }
            return {
                "external_telemetry_export_enabled": self._external_export,
                "counters": dict(self._counters),
                "latencies": lat_summary,
            }
