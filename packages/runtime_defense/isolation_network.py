# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Disposable Container Isolation, Default-Deny Network Egress & Gateway Boundary Auth (Batches 8, 10, 12).

Safety boundaries:
- Only explicitly registered, ownership-labeled (`abbx.managed=true`) disposable synthetic
  workloads are permitted. Arbitrary container names/IDs and agent-supplied targets are rejected.
- Real Docker CLI driver executes ONLY when `allow_docker_cli=True` (CI disposable Linux runners);
  never touches host firewall rules, host networking, or unrelated user containers.
- Gateway boundary authentication uses HMAC-SHA256 signed headers binding `(gateway_id, tenant_id,
  verified_principal, session_id, timestamp)` so protected backends reject direct bypasses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import hmac
import json
import secrets
import subprocess
from threading import RLock
import time
from typing import Any, Protocol


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class WorkloadIsolationState(str, Enum):
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    QUARANTINED = "QUARANTINED"
    ADMISSION_DENIED = "ADMISSION_DENIED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


class IsolationSecurityError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


ALLOWED_ISOLATION_ROLES: frozenset[str] = frozenset(
    {"CONTAINMENT_OPERATOR", "TENANT_ADMIN", "PLATFORM_ADMIN"}
)


@dataclass
class ManagedWorkloadRecord:
    workload_id: str
    tenant_id: str
    container_id: str
    image_ref: str
    ownership_label: str
    ci_run_id: str
    non_root_uid: int
    read_only_rootfs: bool
    privileged: bool
    docker_socket_mounted: bool
    isolation_state: WorkloadIsolationState = WorkloadIsolationState.ACTIVE
    admission_allowed: bool = True
    registered_at_utc: datetime = field(default_factory=_utc_now)
    updated_at_utc: datetime = field(default_factory=_utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "workload_id": self.workload_id,
            "tenant_id": self.tenant_id,
            "container_id": self.container_id,
            "image_ref": self.image_ref,
            "ownership_label": self.ownership_label,
            "ci_run_id": self.ci_run_id,
            "non_root_uid": self.non_root_uid,
            "read_only_rootfs": self.read_only_rootfs,
            "privileged": self.privileged,
            "docker_socket_mounted": self.docker_socket_mounted,
            "isolation_state": self.isolation_state.value,
            "admission_allowed": self.admission_allowed,
            "registered_at_utc": self.registered_at_utc.isoformat(),
            "updated_at_utc": self.updated_at_utc.isoformat(),
        }


@dataclass(frozen=True)
class ContainerIsolationAck:
    ack_id: str
    workload_id: str
    tenant_id: str
    container_id: str
    action: str
    status: str
    confirmed_state: str
    isolation_scope: str
    evidence_hash_sha256: str
    recorded_at_utc: datetime
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ack_id": self.ack_id,
            "workload_id": self.workload_id,
            "tenant_id": self.tenant_id,
            "container_id": self.container_id,
            "action": self.action,
            "status": self.status,
            "confirmed_state": self.confirmed_state,
            "isolation_scope": self.isolation_scope,
            "evidence_hash_sha256": self.evidence_hash_sha256,
            "recorded_at_utc": self.recorded_at_utc.isoformat(),
            "detail": self.detail,
        }


class ContainerRuntimeDriver(Protocol):
    def inspect_ownership_and_state(self, container_id: str) -> dict[str, Any]: ...
    def pause_container(self, container_id: str) -> bool: ...
    def unpause_container(self, container_id: str) -> bool: ...
    def disconnect_network(self, container_id: str, network_name: str) -> bool: ...
    def connect_network(self, container_id: str, network_name: str) -> bool: ...


class InMemoryMockContainerDriver:
    """Deterministic in-memory driver for unit tests (zero host Docker interaction)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._containers: dict[str, dict[str, Any]] = {}
        self.fail_next_action: bool = False

    def seed_container(
        self,
        container_id: str,
        *,
        managed_label: bool = True,
        ci_run_id: str = "unit-test",
        networks: list[str] | None = None,
    ) -> None:
        with self._lock:
            self._containers[container_id] = {
                "managed": managed_label,
                "ci_run_id": ci_run_id,
                "paused": False,
                "running": True,
                "networks": set(networks or ["abbx-ci-egress"]),
            }

    def inspect_ownership_and_state(self, container_id: str) -> dict[str, Any]:
        with self._lock:
            c = self._containers.get(container_id)
            if c is None:
                return {"exists": False, "managed": False, "paused": False, "running": False, "networks": []}
            return {
                "exists": True,
                "managed": c["managed"],
                "ci_run_id": c["ci_run_id"],
                "paused": c["paused"],
                "running": c["running"],
                "networks": sorted(c["networks"]),
            }

    def pause_container(self, container_id: str) -> bool:
        with self._lock:
            if self.fail_next_action:
                self.fail_next_action = False
                return False
            c = self._containers.get(container_id)
            if not c or not c["managed"]:
                return False
            c["paused"] = True
            return True

    def unpause_container(self, container_id: str) -> bool:
        with self._lock:
            if self.fail_next_action:
                self.fail_next_action = False
                return False
            c = self._containers.get(container_id)
            if not c or not c["managed"]:
                return False
            c["paused"] = False
            return True

    def disconnect_network(self, container_id: str, network_name: str) -> bool:
        with self._lock:
            if self.fail_next_action:
                self.fail_next_action = False
                return False
            c = self._containers.get(container_id)
            if not c or not c["managed"]:
                return False
            c["networks"].discard(network_name)
            return True

    def connect_network(self, container_id: str, network_name: str) -> bool:
        with self._lock:
            if self.fail_next_action:
                self.fail_next_action = False
                return False
            c = self._containers.get(container_id)
            if not c or not c["managed"]:
                return False
            c["networks"].add(network_name)
            return True


class DockerCliDisposableDriver:
    """Constrained Docker CLI driver for CI disposable Linux runners ONLY.

    Verifies `abbx.managed=true` and `abbx.ci_run_id==expected_ci_run_id` before any mutation.
    """

    def __init__(self, *, expected_ci_run_id: str) -> None:
        if not expected_ci_run_id.strip():
            raise ValueError("expected_ci_run_id must be non-empty for DockerCliDisposableDriver")
        self._expected_ci_run_id = expected_ci_run_id.strip()

    def inspect_ownership_and_state(self, container_id: str) -> dict[str, Any]:
        proc = subprocess.run(
            ["docker", "inspect", container_id],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            return {"exists": False, "managed": False, "paused": False, "running": False, "networks": []}
        data = json.loads(proc.stdout)[0]
        labels = dict((data.get("Config") or {}).get("Labels") or {})
        state = dict(data.get("State") or {})
        nets = sorted((data.get("NetworkSettings") or {}).get("Networks", {}).keys())
        managed = (
            labels.get("abbx.managed") == "true"
            and labels.get("abbx.ci_run_id") == self._expected_ci_run_id
        )
        return {
            "exists": True,
            "managed": managed,
            "ci_run_id": labels.get("abbx.ci_run_id", ""),
            "paused": bool(state.get("Paused", False)),
            "running": bool(state.get("Running", False)),
            "networks": nets,
        }

    def pause_container(self, container_id: str) -> bool:
        info = self.inspect_ownership_and_state(container_id)
        if not info["managed"]:
            return False
        return subprocess.run(["docker", "pause", container_id], capture_output=True, timeout=15).returncode == 0

    def unpause_container(self, container_id: str) -> bool:
        info = self.inspect_ownership_and_state(container_id)
        if not info["managed"]:
            return False
        return subprocess.run(["docker", "unpause", container_id], capture_output=True, timeout=15).returncode == 0

    def disconnect_network(self, container_id: str, network_name: str) -> bool:
        info = self.inspect_ownership_and_state(container_id)
        if not info["managed"]:
            return False
        return (
            subprocess.run(
                ["docker", "network", "disconnect", network_name, container_id],
                capture_output=True,
                timeout=15,
            ).returncode
            == 0
        )

    def connect_network(self, container_id: str, network_name: str) -> bool:
        info = self.inspect_ownership_and_state(container_id)
        if not info["managed"]:
            return False
        return (
            subprocess.run(
                ["docker", "network", "connect", network_name, container_id],
                capture_output=True,
                timeout=15,
            ).returncode
            == 0
        )


class DisposableContainerIsolationAdapter:
    """Allowlisted container isolation adapter for ABBX-managed synthetic workloads (Batch 8)."""

    def __init__(self, driver: ContainerRuntimeDriver | None = None) -> None:
        self._driver = driver or InMemoryMockContainerDriver()
        self._lock = RLock()
        self._workloads: dict[str, ManagedWorkloadRecord] = {}
        self._acks: list[ContainerIsolationAck] = []

    def register_workload(
        self,
        *,
        workload_id: str,
        tenant_id: str,
        container_id: str,
        image_ref: str,
        ci_run_id: str,
        non_root_uid: int = 65532,
        read_only_rootfs: bool = True,
        privileged: bool = False,
        docker_socket_mounted: bool = False,
        registered_by: str = "admin:platform",
        registered_role: str = "CONTAINMENT_OPERATOR",
    ) -> ManagedWorkloadRecord:
        if registered_by.startswith("agent:") or registered_role.upper() not in ALLOWED_ISOLATION_ROLES:
            raise IsolationSecurityError("unauthorized_workload_registration", "Agent or unprivileged caller cannot register workloads.")
        if privileged or docker_socket_mounted or non_root_uid == 0:
            raise IsolationSecurityError(
                "unsafe_workload_posture_rejected",
                "Managed disposable workloads must be non-root, non-privileged, and have no Docker socket mount.",
            )
        inspected = self._driver.inspect_ownership_and_state(container_id)
        if not inspected.get("exists") or not inspected.get("managed"):
            raise IsolationSecurityError(
                "unverified_container_ownership",
                f"Container '{container_id}' lacks verified abbx.managed=true ownership label.",
            )
        rec = ManagedWorkloadRecord(
            workload_id=workload_id,
            tenant_id=tenant_id,
            container_id=container_id,
            image_ref=image_ref,
            ownership_label=f"abbx.managed=true,abbx.ci_run_id={ci_run_id}",
            ci_run_id=ci_run_id,
            non_root_uid=non_root_uid,
            read_only_rootfs=read_only_rootfs,
            privileged=False,
            docker_socket_mounted=False,
        )
        with self._lock:
            self._workloads[workload_id] = rec
        return rec

    def _require_owned_workload(
        self, *, workload_id: str, tenant_id: str, caller_id: str, caller_role: str
    ) -> ManagedWorkloadRecord:
        if caller_id.startswith("agent:") or caller_role.upper() not in ALLOWED_ISOLATION_ROLES:
            raise IsolationSecurityError("unauthorized_isolation_action", "Caller lacks containment operator authorization.")
        with self._lock:
            rec = self._workloads.get(workload_id)
        if rec is None:
            raise IsolationSecurityError(
                "workload_not_allowlisted",
                f"Workload '{workload_id}' is not in the explicit ABBX-managed allowlist.",
            )
        if rec.tenant_id != tenant_id:
            raise IsolationSecurityError(
                "cross_tenant_workload_isolation_denied",
                "Cross-tenant workload isolation is strictly prohibited.",
            )
        return rec

    def pause_workload(
        self, *, workload_id: str, tenant_id: str, caller_id: str, caller_role: str
    ) -> ContainerIsolationAck:
        rec = self._require_owned_workload(
            workload_id=workload_id, tenant_id=tenant_id, caller_id=caller_id, caller_role=caller_role
        )
        ok = self._driver.pause_container(rec.container_id)
        inspected = self._driver.inspect_ownership_and_state(rec.container_id)
        confirmed = bool(ok and inspected.get("paused") is True)
        now = _utc_now()
        with self._lock:
            rec.isolation_state = WorkloadIsolationState.PAUSED if confirmed else WorkloadIsolationState.FAILED
            rec.admission_allowed = False if confirmed else rec.admission_allowed
            rec.updated_at_utc = now
            ack = ContainerIsolationAck(
                ack_id=_new_id("isoack"),
                workload_id=rec.workload_id,
                tenant_id=rec.tenant_id,
                container_id=rec.container_id,
                action="PAUSE",
                status="CONFIRMED_DISPOSABLE_CONTAINER_ISOLATION" if confirmed else "FAILED",
                confirmed_state=rec.isolation_state.value,
                isolation_scope="DISPOSABLE_MANAGED_CONTAINER_ONLY",
                evidence_hash_sha256=_sha256_hex(f"{rec.workload_id}:PAUSE:{confirmed}:{now.isoformat()}"),
                recorded_at_utc=now,
                detail="Container paused and independently verified via runtime inspect." if confirmed else "Pause failed.",
            )
            self._acks.append(ack)
        return ack

    def resume_workload(
        self, *, workload_id: str, tenant_id: str, caller_id: str, caller_role: str
    ) -> ContainerIsolationAck:
        rec = self._require_owned_workload(
            workload_id=workload_id, tenant_id=tenant_id, caller_id=caller_id, caller_role=caller_role
        )
        ok = self._driver.unpause_container(rec.container_id)
        inspected = self._driver.inspect_ownership_and_state(rec.container_id)
        confirmed = bool(ok and inspected.get("paused") is False)
        now = _utc_now()
        with self._lock:
            rec.isolation_state = WorkloadIsolationState.ACTIVE if confirmed else WorkloadIsolationState.FAILED
            rec.admission_allowed = True if confirmed else rec.admission_allowed
            rec.updated_at_utc = now
            ack = ContainerIsolationAck(
                ack_id=_new_id("isoack"),
                workload_id=rec.workload_id,
                tenant_id=rec.tenant_id,
                container_id=rec.container_id,
                action="RESUME",
                status="CONFIRMED_RECOVERY" if confirmed else "FAILED",
                confirmed_state=rec.isolation_state.value,
                isolation_scope="DISPOSABLE_MANAGED_CONTAINER_ONLY",
                evidence_hash_sha256=_sha256_hex(f"{rec.workload_id}:RESUME:{confirmed}:{now.isoformat()}"),
                recorded_at_utc=now,
                detail="Container resumed and independently verified via runtime inspect." if confirmed else "Resume failed.",
            )
            self._acks.append(ack)
        return ack

    def is_task_admitted(self, *, workload_id: str, tenant_id: str) -> bool:
        with self._lock:
            rec = self._workloads.get(workload_id)
            if rec is None or rec.tenant_id != tenant_id:
                return False
            return rec.admission_allowed and rec.isolation_state == WorkloadIsolationState.ACTIVE

    def list_workloads(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            return [
                w.to_dict()
                for w in self._workloads.values()
                if tenant_id is None or w.tenant_id == tenant_id
            ]

    def list_acknowledgments(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            return [
                a.to_dict()
                for a in self._acks
                if tenant_id is None or a.tenant_id == tenant_id
            ]


@dataclass
class NetworkEgressPolicyRecord:
    policy_id: str
    tenant_id: str
    workload_id: str
    policy_version: int
    default_action: str
    allowed_destinations: tuple[str, ...]
    allowed_protocols: tuple[str, ...]
    egress_network_name: str
    quarantined: bool
    expires_at_utc: datetime | None
    created_at_utc: datetime
    evidence_hash_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "tenant_id": self.tenant_id,
            "workload_id": self.workload_id,
            "policy_version": self.policy_version,
            "default_action": self.default_action,
            "allowed_destinations": list(self.allowed_destinations),
            "allowed_protocols": list(self.allowed_protocols),
            "egress_network_name": self.egress_network_name,
            "quarantined": self.quarantined,
            "expires_at_utc": self.expires_at_utc.isoformat() if self.expires_at_utc else None,
            "created_at_utc": self.created_at_utc.isoformat(),
            "evidence_hash_sha256": self.evidence_hash_sha256,
            "coverage_limitations": (
                "Enforces isolated test-network attachment and explicit destination allowlists for "
                "registered disposable workloads only. Does NOT claim universal host firewall, IPv6 "
                "tunneling, DNS covert-channel, or arbitrary external proxy bypass prevention."
            ),
        }


class DefaultDenyNetworkEgressManager:
    """Default-deny egress policy & isolated test-network quarantine manager (Batch 10)."""

    def __init__(
        self,
        *,
        container_adapter: DisposableContainerIsolationAdapter,
        driver: ContainerRuntimeDriver,
    ) -> None:
        self._containers = container_adapter
        self._driver = driver
        self._lock = RLock()
        self._policies: dict[str, NetworkEgressPolicyRecord] = {}
        self._history: list[dict[str, Any]] = []

    def set_egress_policy(
        self,
        *,
        tenant_id: str,
        workload_id: str,
        allowed_destinations: list[str],
        allowed_protocols: list[str] | None = None,
        egress_network_name: str = "abbx-ci-egress",
        ttl_seconds: int | None = None,
        caller_id: str,
        caller_role: str,
    ) -> NetworkEgressPolicyRecord:
        self._containers._require_owned_workload(
            workload_id=workload_id, tenant_id=tenant_id, caller_id=caller_id, caller_role=caller_role
        )
        now = _utc_now()
        with self._lock:
            prev = self._policies.get(workload_id)
            ver = (prev.policy_version + 1) if prev else 1
            rec = NetworkEgressPolicyRecord(
                policy_id=_new_id("netpol"),
                tenant_id=tenant_id,
                workload_id=workload_id,
                policy_version=ver,
                default_action="DENY",
                allowed_destinations=tuple(sorted(set(allowed_destinations))),
                allowed_protocols=tuple(sorted(set(p.lower() for p in (allowed_protocols or ["tcp"])))),
                egress_network_name=egress_network_name,
                quarantined=False,
                expires_at_utc=(now + timedelta(seconds=ttl_seconds)) if ttl_seconds else None,
                created_at_utc=now,
                evidence_hash_sha256=_sha256_hex(f"{tenant_id}:{workload_id}:{ver}:{sorted(allowed_destinations)}"),
            )
            self._policies[workload_id] = rec
            self._history.append({"event": "POLICY_SET", "policy": rec.to_dict()})
        return rec

    def evaluate_egress_destination(
        self, *, tenant_id: str, workload_id: str, destination: str, protocol: str = "tcp"
    ) -> dict[str, Any]:
        with self._lock:
            pol = self._policies.get(workload_id)
        if pol is None or pol.tenant_id != tenant_id:
            return {"allowed": False, "reason": "DEFAULT_DENY_NO_POLICY"}
        if pol.quarantined:
            return {"allowed": False, "reason": "WORKLOAD_NETWORK_QUARANTINED"}
        if pol.expires_at_utc and _utc_now() >= pol.expires_at_utc:
            return {"allowed": False, "reason": "EGRESS_POLICY_EXPIRED_FAIL_CLOSED"}
        if protocol.lower() not in pol.allowed_protocols:
            return {"allowed": False, "reason": "PROTOCOL_NOT_ALLOWLISTED"}
        if destination not in pol.allowed_destinations:
            return {"allowed": False, "reason": "DESTINATION_NOT_ALLOWLISTED"}
        return {"allowed": True, "reason": "ALLOWLISTED_SYNTHETIC_DESTINATION", "policy_version": pol.policy_version}

    def quarantine_workload_egress(
        self, *, tenant_id: str, workload_id: str, caller_id: str, caller_role: str
    ) -> dict[str, Any]:
        rec = self._containers._require_owned_workload(
            workload_id=workload_id, tenant_id=tenant_id, caller_id=caller_id, caller_role=caller_role
        )
        with self._lock:
            pol = self._policies.get(workload_id)
            net_name = pol.egress_network_name if pol else "abbx-ci-egress"
        ok = self._driver.disconnect_network(rec.container_id, net_name)
        inspected = self._driver.inspect_ownership_and_state(rec.container_id)
        confirmed = bool(ok and net_name not in inspected.get("networks", []))
        now = _utc_now()
        with self._lock:
            if pol and confirmed:
                pol.quarantined = True
            event = {
                "event": "NETWORK_QUARANTINE",
                "workload_id": workload_id,
                "tenant_id": tenant_id,
                "network": net_name,
                "status": "CONFIRMED_DISPOSABLE_NETWORK_ISOLATION" if confirmed else "FAILED",
                "confirmed": confirmed,
                "recorded_at_utc": now.isoformat(),
            }
            self._history.append(event)
        return event

    def restore_workload_egress(
        self, *, tenant_id: str, workload_id: str, caller_id: str, caller_role: str
    ) -> dict[str, Any]:
        rec = self._containers._require_owned_workload(
            workload_id=workload_id, tenant_id=tenant_id, caller_id=caller_id, caller_role=caller_role
        )
        with self._lock:
            pol = self._policies.get(workload_id)
            net_name = pol.egress_network_name if pol else "abbx-ci-egress"
        ok = self._driver.connect_network(rec.container_id, net_name)
        inspected = self._driver.inspect_ownership_and_state(rec.container_id)
        confirmed = bool(ok and net_name in inspected.get("networks", []))
        now = _utc_now()
        with self._lock:
            if pol and confirmed:
                pol.quarantined = False
            event = {
                "event": "NETWORK_RESTORE",
                "workload_id": workload_id,
                "tenant_id": tenant_id,
                "network": net_name,
                "status": "CONFIRMED_RECOVERY" if confirmed else "FAILED",
                "confirmed": confirmed,
                "recorded_at_utc": now.isoformat(),
            }
            self._history.append(event)
        return event

    def list_policies(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            return [
                p.to_dict()
                for p in self._policies.values()
                if tenant_id is None or p.tenant_id == tenant_id
            ]


class GatewayBoundaryAuthenticator:
    """HMAC-SHA256 gateway-to-backend authenticator preventing direct bypass, replay & session theft (Batch 12 / v1.5.0 Batch 3)."""

    def __init__(self, *, shared_secret: str, gateway_id: str = "gw_primary", max_skew_seconds: int = 30) -> None:
        if len(shared_secret.strip()) < 16:
            raise ValueError("Gateway boundary shared_secret must be at least 16 characters.")
        self._secret = shared_secret.encode("utf-8")
        self._gateway_id = gateway_id
        self._max_skew = max(5, int(max_skew_seconds))
        self._replay_lock = RLock()
        self._seen_nonces: dict[str, int] = {}

    def _evict_expired_nonces(self, now_epoch: int) -> None:
        cutoff = now_epoch - (self._max_skew * 2)
        stale = [k for k, ts in self._seen_nonces.items() if ts < cutoff]
        for k in stale:
            self._seen_nonces.pop(k, None)

    def sign_backend_headers(
        self,
        *,
        tenant_id: str,
        verified_principal: str,
        session_id: str,
        tool_name: str,
        timestamp_epoch: int | None = None,
        nonce: str | None = None,
        request_body_sha256: str | None = None,
    ) -> dict[str, str]:
        ts = str(int(time.time()) if timestamp_epoch is None else int(timestamp_epoch))
        if nonce is not None or request_body_sha256 is not None:
            used_nonce = (nonce or secrets.token_hex(12)).strip()
            body_hash = (request_body_sha256 or "").strip().lower()
            msg = f"{self._gateway_id}|{tenant_id}|{verified_principal}|{session_id}|{tool_name}|{ts}|{used_nonce}|{body_hash}".encode("utf-8")
            sig = hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
            return {
                "X-ABBX-Gateway-Id": self._gateway_id,
                "X-ABBX-Tenant-Id": tenant_id,
                "X-ABBX-Verified-Principal": verified_principal,
                "X-ABBX-Session-Binding": session_id,
                "X-ABBX-Tool-Name": tool_name,
                "X-ABBX-Gateway-Ts": ts,
                "X-ABBX-Gateway-Nonce": used_nonce,
                "X-ABBX-Request-Sha256": body_hash,
                "X-ABBX-Gateway-Auth": sig,
            }
        msg = f"{self._gateway_id}|{tenant_id}|{verified_principal}|{session_id}|{tool_name}|{ts}".encode("utf-8")
        sig = hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
        return {
            "X-ABBX-Gateway-Id": self._gateway_id,
            "X-ABBX-Tenant-Id": tenant_id,
            "X-ABBX-Verified-Principal": verified_principal,
            "X-ABBX-Session-Binding": session_id,
            "X-ABBX-Tool-Name": tool_name,
            "X-ABBX-Gateway-Ts": ts,
            "X-ABBX-Gateway-Auth": sig,
        }

    def verify_backend_headers(
        self,
        headers: dict[str, str],
        *,
        expected_tenant_id: str | None = None,
        expected_session_binding: tuple[str, str, str] | None = None,
        expected_request_body_sha256: str | None = None,
        require_replay_protection: bool = False,
    ) -> tuple[bool, str]:
        lowered = {k.lower(): v for k, v in headers.items()}
        gw_id = lowered.get("x-abbx-gateway-id", "").strip()
        tenant_id = lowered.get("x-abbx-tenant-id", "").strip()
        principal = lowered.get("x-abbx-verified-principal", "").strip()
        session_id = lowered.get("x-abbx-session-binding", "").strip()
        tool_name = lowered.get("x-abbx-tool-name", "").strip()
        ts_raw = lowered.get("x-abbx-gateway-ts", "").strip()
        sig = lowered.get("x-abbx-gateway-auth", "").strip()
        nonce = lowered.get("x-abbx-gateway-nonce", "").strip()
        body_hash = lowered.get("x-abbx-request-sha256", "").strip().lower()

        if not (gw_id and tenant_id and principal and session_id and tool_name and ts_raw and sig):
            return False, "DIRECT_BACKEND_BYPASS_MISSING_GATEWAY_AUTH"
        if require_replay_protection and not nonce:
            return False, "MISSING_GATEWAY_REPLAY_NONCE"
        spoofed_agent = lowered.get("x-agent-id", "").strip()
        if spoofed_agent and spoofed_agent != principal:
            return False, "AGENT_SUPPLIED_IDENTITY_MISMATCH_REJECTED"
        try:
            ts_int = int(ts_raw)
        except ValueError:
            return False, "INVALID_GATEWAY_TIMESTAMP"
        now_int = int(time.time())
        if abs(now_int - ts_int) > self._max_skew:
            return False, "STALE_GATEWAY_AUTH_SIGNATURE"
        if nonce or body_hash:
            msg = f"{gw_id}|{tenant_id}|{principal}|{session_id}|{tool_name}|{ts_raw}|{nonce}|{body_hash}".encode("utf-8")
        else:
            msg = f"{gw_id}|{tenant_id}|{principal}|{session_id}|{tool_name}|{ts_raw}".encode("utf-8")
        expected_sig = hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, "INVALID_GATEWAY_AUTH_SIGNATURE"
        if expected_request_body_sha256 is not None:
            if not body_hash or not hmac.compare_digest(body_hash, expected_request_body_sha256.strip().lower()):
                return False, "REQUEST_BODY_HASH_MISMATCH"
        if nonce:
            replay_key = f"{gw_id}:{tenant_id}:{nonce}"
            with self._replay_lock:
                self._evict_expired_nonces(now_int)
                if replay_key in self._seen_nonces:
                    return False, "GATEWAY_NONCE_REPLAY_DETECTED"
                self._seen_nonces[replay_key] = now_int
        if expected_tenant_id and tenant_id != expected_tenant_id:
            return False, "CROSS_TENANT_BACKEND_ACCESS_DENIED"
        if expected_session_binding is not None:
            exp_tenant, exp_principal, exp_session = expected_session_binding
            if (tenant_id, principal, session_id) != (exp_tenant, exp_principal, exp_session):
                return False, "SESSION_CREDENTIAL_BINDING_MISMATCH"
        return True, "GATEWAY_BOUNDARY_VERIFIED"
