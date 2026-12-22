# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Multi-Tenant RBAC, Distributed Cache Invalidation & Shared Rate Limiting (Batches 13, 14, 16, 17).

Implements:
- Batch 13 & 14: 7 least-privilege tenant-scoped roles (`OBSERVER`, `INVESTIGATOR`,
  `POLICY_ADMIN`, `HUMAN_APPROVER`, `CONTAINMENT_OPERATOR`, `TENANT_ADMIN`,
  `RESTRICTED_PLATFORM_ADMIN`), strict cross-tenant isolation, self-approval prevention,
  and HMAC tenant-bound pagination cursors.
- Batch 16: Multi-instance `DistributedAuthorityCache` backed by PostgreSQL
  `abb_distributed_cache_generations` + `NOTIFY` push + authoritative generation verification
  on reconnect/missed notification + revocation-sensitive revalidation.
- Batch 17: Shared `SharedDistributedRateLimiter` backed by PostgreSQL
  `abb_distributed_rate_limits` atomic upserts keyed by `(tenant_id, identity_key, endpoint_group)`.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
from threading import RLock
import time
from typing import Any


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class TenantRole(str, Enum):
    OBSERVER = "OBSERVER"
    INVESTIGATOR = "INVESTIGATOR"
    POLICY_ADMIN = "POLICY_ADMIN"
    HUMAN_APPROVER = "HUMAN_APPROVER"
    CONTAINMENT_OPERATOR = "CONTAINMENT_OPERATOR"
    TENANT_ADMIN = "TENANT_ADMIN"
    RESTRICTED_PLATFORM_ADMIN = "RESTRICTED_PLATFORM_ADMIN"


ROLE_SCOPES: dict[TenantRole, frozenset[str]] = {
    TenantRole.OBSERVER: frozenset({"tenant:read", "health:read", "metrics:read"}),
    TenantRole.INVESTIGATOR: frozenset(
        {
            "tenant:read",
            "health:read",
            "metrics:read",
            "runs:read",
            "agents:read",
            "events:read",
            "detections:read",
            "incidents:read",
            "graphs:read",
            "swarm:read",
            "provenance:read",
            "exports:read",
            "defense:read",
            "approvals:read",
            "containment:read",
        }
    ),
    TenantRole.POLICY_ADMIN: frozenset(
        {"tenant:read", "defense:read", "policy:write", "tool_registry:write", "egress_policy:write"}
    ),
    TenantRole.HUMAN_APPROVER: frozenset({"tenant:read", "approvals:read", "approvals:decide"}),
    TenantRole.CONTAINMENT_OPERATOR: frozenset(
        {
            "tenant:read",
            "defense:read",
            "containment:read",
            "containment:execute",
            "isolation:execute",
            "identity:execute",
            "emergency:disable",
        }
    ),
    TenantRole.TENANT_ADMIN: frozenset(
        {
            "tenant:read",
            "health:read",
            "metrics:read",
            "runs:read",
            "agents:read",
            "events:read",
            "detections:read",
            "incidents:read",
            "graphs:read",
            "swarm:read",
            "provenance:read",
            "exports:read",
            "defense:read",
            "policy:write",
            "tool_registry:write",
            "egress_policy:write",
            "approvals:read",
            "containment:read",
            "containment:execute",
            "isolation:execute",
            "identity:execute",
            "emergency:disable",
            "tenant:manage",
        }
    ),
    TenantRole.RESTRICTED_PLATFORM_ADMIN: frozenset(
        {"platform:diagnostics", "platform:emergency_disable", "tenant:list_metadata"}
    ),
}


class TenantSecurityError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class TenantScopedPrincipal:
    subject_id: str
    tenant_id: str
    role: TenantRole
    authenticated_via: str = "trusted_idp"

    def has_scope(self, scope: str) -> bool:
        return scope in ROLE_SCOPES[self.role]


class TenantRbacAuthorizer:
    """Server-side least-privilege tenant-scoped RBAC authorizer (Batch 14)."""

    def __init__(self, *, cursor_hmac_secret: str = "abbx_v140_tenant_cursor_signing_key") -> None:
        self._cursor_secret = cursor_hmac_secret.encode("utf-8")

    def authorize(
        self,
        principal: TenantScopedPrincipal,
        *,
        required_scope: str,
        target_tenant_id: str,
        requesting_agent_id: str | None = None,
        requested_role_override: str | None = None,
    ) -> None:
        if requested_role_override and requested_role_override.upper() != principal.role.value:
            raise TenantSecurityError(
                "role_escalation_denied",
                f"Caller '{principal.subject_id}' cannot escalate or override role to '{requested_role_override}'.",
            )
        if principal.subject_id.startswith("agent:") and required_scope.endswith((":write", ":execute", ":decide", ":disable")):
            raise TenantSecurityError(
                "agent_privileged_action_denied",
                "AI agent principals cannot perform administrative, approval, or containment operations.",
            )
        if principal.role != TenantRole.RESTRICTED_PLATFORM_ADMIN:
            if principal.tenant_id != target_tenant_id:
                raise TenantSecurityError(
                    "cross_tenant_access_denied",
                    f"Principal in tenant '{principal.tenant_id}' cannot access tenant '{target_tenant_id}'.",
                )
        elif required_scope not in ROLE_SCOPES[TenantRole.RESTRICTED_PLATFORM_ADMIN]:
            raise TenantSecurityError(
                "platform_admin_scope_restricted",
                "RESTRICTED_PLATFORM_ADMIN cannot access tenant business/forensic data directly.",
            )
        if not principal.has_scope(required_scope):
            raise TenantSecurityError(
                "insufficient_rbac_scope",
                f"Role '{principal.role.value}' lacks required scope '{required_scope}'.",
            )
        if required_scope == "approvals:decide" and requesting_agent_id and principal.subject_id == requesting_agent_id:
            raise TenantSecurityError(
                "self_approval_denied",
                "Approver subject_id cannot match requesting_agent_id.",
            )

    def encode_tenant_cursor(self, *, tenant_id: str, offset: int) -> str:
        payload = json.dumps({"t": tenant_id, "o": int(offset)}, separators=(",", ":"), sort_keys=True)
        sig = hmac.new(self._cursor_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        raw = f"{payload}|{sig}".encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii")

    def decode_tenant_cursor(self, cursor: str, *, expected_tenant_id: str) -> int:
        try:
            decoded = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
            payload, sig = decoded.rsplit("|", 1)
            expected_sig = hmac.new(self._cursor_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
            if not hmac.compare_digest(sig, expected_sig):
                raise ValueError("bad_sig")
            obj = json.loads(payload)
        except Exception as exc:
            raise TenantSecurityError("invalid_pagination_cursor", "Malformed or tampered pagination cursor.") from exc
        if obj.get("t") != expected_tenant_id:
            raise TenantSecurityError(
                "cross_tenant_cursor_replay_denied",
                "Pagination cursor belongs to a different tenant.",
            )
        return max(0, int(obj.get("o", 0)))


class SharedGenerationBackend:
    """Shared in-memory generation ledger simulating multi-process PostgreSQL generation state."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._generations: dict[tuple[str, str], int] = {}
        self._notify_dropped: bool = False
        self._subscribers: list[Any] = []

    def subscribe(self, cache: DistributedAuthorityCache) -> None:
        with self._lock:
            self._subscribers.append(cache)

    def set_drop_notifications(self, drop: bool) -> None:
        with self._lock:
            self._notify_dropped = bool(drop)

    def get_generation(self, tenant_id: str, scope_name: str) -> int:
        with self._lock:
            return self._generations.get((tenant_id, scope_name), 1)

    def bump_generation(self, tenant_id: str, scope_name: str, instance_id: str) -> int:
        with self._lock:
            nxt = self._generations.get((tenant_id, scope_name), 1) + 1
            self._generations[(tenant_id, scope_name)] = nxt
            dropped = self._notify_dropped
            subs = list(self._subscribers)
        if not dropped:
            for sub in subs:
                sub._on_invalidation_notification(tenant_id, scope_name, nxt)
        return nxt


class PostgresGenerationBackend:
    """PostgreSQL durable generation ledger (`abb_distributed_cache_generations`) + NOTIFY."""

    def __init__(self, pool: Any) -> None:
        self._pool = pool

    def get_generation(self, tenant_id: str, scope_name: str) -> int:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT generation FROM abb_distributed_cache_generations WHERE tenant_id = %s AND scope_name = %s",
                    (tenant_id, scope_name),
                )
                row = cur.fetchone()
                if not row:
                    return 1
                return int(row["generation"] if isinstance(row, dict) else row[0])

    def bump_generation(self, tenant_id: str, scope_name: str, instance_id: str) -> int:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_distributed_cache_generations (tenant_id, scope_name, generation, updated_by_instance, updated_at_utc)
                    VALUES (%s, %s, 2, %s, NOW())
                    ON CONFLICT (tenant_id, scope_name)
                    DO UPDATE SET
                        generation = abb_distributed_cache_generations.generation + 1,
                        updated_by_instance = EXCLUDED.updated_by_instance,
                        updated_at_utc = NOW()
                    RETURNING generation
                    """,
                    (tenant_id, scope_name, instance_id),
                )
                row = cur.fetchone()
                gen = int(row["generation"] if isinstance(row, dict) else row[0])
                payload = json.dumps({"tenant_id": tenant_id, "scope_name": scope_name, "generation": gen})
                cur.execute("SELECT pg_notify('abbx_cache_invalidation', %s)", (payload,))
            conn.commit()
        return gen


class DistributedAuthorityCache:
    """Multi-instance tenant-scoped cache with durable generation verification (Batch 16).

    Does NOT rely on best-effort notifications alone: on `require_authoritative_check=True`
    (used for revocation-sensitive authorization) or after reconnect/missed notification, it
    reconciles against the durable PostgreSQL generation epoch before serving cached state.
    """

    def __init__(
        self,
        *,
        instance_id: str,
        backend: SharedGenerationBackend | PostgresGenerationBackend,
        ttl_seconds: float = 5.0,
    ) -> None:
        self._instance_id = instance_id
        self._backend = backend
        self._ttl = max(0.05, float(ttl_seconds))
        self._lock = RLock()
        self._entries: dict[tuple[str, str, str], tuple[int, float, Any]] = {}
        self._known_generations: dict[tuple[str, str], int] = {}
        self._hits = 0
        self._misses = 0
        self._reconciliations = 0
        self._stale_evictions = 0
        if isinstance(backend, SharedGenerationBackend):
            backend.subscribe(self)

    def _on_invalidation_notification(self, tenant_id: str, scope_name: str, new_gen: int) -> None:
        with self._lock:
            self._known_generations[(tenant_id, scope_name)] = max(
                self._known_generations.get((tenant_id, scope_name), 1), new_gen
            )
            for k in [k for k in self._entries if k[0] == tenant_id and k[1] == scope_name]:
                self._entries.pop(k, None)
                self._stale_evictions += 1

    def reconcile_epoch(self, tenant_id: str, scope_name: str) -> int:
        authoritative = self._backend.get_generation(tenant_id, scope_name)
        with self._lock:
            self._reconciliations += 1
            prev = self._known_generations.get((tenant_id, scope_name), 1)
            if authoritative > prev:
                self._known_generations[(tenant_id, scope_name)] = authoritative
                for k in [k for k in self._entries if k[0] == tenant_id and k[1] == scope_name]:
                    self._entries.pop(k, None)
                    self._stale_evictions += 1
        return authoritative

    def get(
        self,
        *,
        tenant_id: str,
        scope_name: str,
        key: str,
        revocation_sensitive: bool = True,
    ) -> tuple[bool, Any]:
        authoritative_gen = (
            self.reconcile_epoch(tenant_id, scope_name)
            if revocation_sensitive
            else self._known_generations.get((tenant_id, scope_name), 1)
        )
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get((tenant_id, scope_name, key))
            if entry is None:
                self._misses += 1
                return False, None
            gen, exp, val = entry
            if gen != authoritative_gen or now >= exp:
                self._entries.pop((tenant_id, scope_name, key), None)
                self._stale_evictions += 1
                self._misses += 1
                return False, None
            self._hits += 1
            return True, val

    def put(self, *, tenant_id: str, scope_name: str, key: str, value: Any) -> None:
        gen = self._backend.get_generation(tenant_id, scope_name)
        with self._lock:
            self._known_generations[(tenant_id, scope_name)] = gen
            self._entries[(tenant_id, scope_name, key)] = (gen, time.monotonic() + self._ttl, value)

    def invalidate(self, *, tenant_id: str, scope_name: str) -> int:
        new_gen = self._backend.bump_generation(tenant_id, scope_name, self._instance_id)
        self._on_invalidation_notification(tenant_id, scope_name, new_gen)
        return new_gen

    def health_metrics(self) -> dict[str, Any]:
        with self._lock:
            total = self._hits + self._misses
            return {
                "instance_id": self._instance_id,
                "cached_entries": len(self._entries),
                "hits": self._hits,
                "misses": self._misses,
                "hit_ratio": round(self._hits / total, 4) if total else 0.0,
                "reconciliations": self._reconciliations,
                "stale_evictions": self._stale_evictions,
                "ttl_seconds": self._ttl,
            }


@dataclass(frozen=True)
class DistributedRateLimitDecision:
    allowed: bool
    tenant_id: str
    identity_key: str
    endpoint_group: str
    limit: int
    current_count: int
    remaining: int
    retry_after_seconds: int
    degraded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "tenant_id": self.tenant_id,
            "identity_key": self.identity_key,
            "endpoint_group": self.endpoint_group,
            "limit": self.limit,
            "current_count": self.current_count,
            "remaining": self.remaining,
            "retry_after_seconds": self.retry_after_seconds,
            "degraded": self.degraded,
        }


class SharedDistributedRateLimiter:
    """Shared multi-instance rate limiter using PostgreSQL atomic upserts or shared memory (Batch 17)."""

    def __init__(
        self,
        *,
        pg_pool: Any | None = None,
        window_seconds: int = 60,
        default_limit: int = 60,
        endpoint_limits: dict[str, int] | None = None,
        fail_closed_on_db_error: bool = True,
    ) -> None:
        self._pg_pool = pg_pool
        self._window = max(1, int(window_seconds))
        self._default_limit = max(1, int(default_limit))
        self._endpoint_limits = dict(endpoint_limits or {})
        self._fail_closed = bool(fail_closed_on_db_error)
        self._lock = RLock()
        self._mem_buckets: dict[tuple[str, str, str, int], int] = {}
        self._total_allowed = 0
        self._total_rejected = 0
        self._db_errors = 0

    def check_and_consume(
        self,
        *,
        tenant_id: str,
        identity_key: str,
        endpoint_group: str,
        now_epoch: int | None = None,
    ) -> DistributedRateLimitDecision:
        now = int(time.time()) if now_epoch is None else int(now_epoch)
        window_start = (now // self._window) * self._window
        retry_after = max(1, (window_start + self._window) - now)
        limit = self._endpoint_limits.get(endpoint_group, self._default_limit)

        if self._pg_pool is not None:
            try:
                with self._pg_pool.connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO abb_distributed_rate_limits (
                                tenant_id, identity_key, endpoint_group, window_start_epoch, request_count, updated_at_utc
                            )
                            VALUES (%s, %s, %s, %s, 1, NOW())
                            ON CONFLICT (tenant_id, identity_key, endpoint_group, window_start_epoch)
                            DO UPDATE SET
                                request_count = abb_distributed_rate_limits.request_count + 1,
                                updated_at_utc = NOW()
                            RETURNING request_count
                            """,
                            (tenant_id, identity_key, endpoint_group, window_start),
                        )
                        row = cur.fetchone()
                        count = int(row["request_count"] if isinstance(row, dict) else row[0])
                    conn.commit()
            except Exception:
                with self._lock:
                    self._db_errors += 1
                allowed = not self._fail_closed
                return DistributedRateLimitDecision(
                    allowed=allowed,
                    tenant_id=tenant_id,
                    identity_key=identity_key,
                    endpoint_group=endpoint_group,
                    limit=limit,
                    current_count=limit if not allowed else 0,
                    remaining=0 if not allowed else 1,
                    retry_after_seconds=retry_after,
                    degraded=True,
                )
        else:
            key = (tenant_id, identity_key, endpoint_group, window_start)
            with self._lock:
                count = self._mem_buckets.get(key, 0) + 1
                self._mem_buckets[key] = count

        allowed = count <= limit
        with self._lock:
            if allowed:
                self._total_allowed += 1
            else:
                self._total_rejected += 1
        return DistributedRateLimitDecision(
            allowed=allowed,
            tenant_id=tenant_id,
            identity_key=identity_key,
            endpoint_group=endpoint_group,
            limit=limit,
            current_count=count,
            remaining=max(0, limit - count),
            retry_after_seconds=0 if allowed else retry_after,
            degraded=False,
        )

    def metrics_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "backend": "postgresql_shared" if self._pg_pool is not None else "in_memory_shared",
                "window_seconds": self._window,
                "default_limit": self._default_limit,
                "total_allowed": self._total_allowed,
                "total_rejected": self._total_rejected,
                "db_errors": self._db_errors,
            }
