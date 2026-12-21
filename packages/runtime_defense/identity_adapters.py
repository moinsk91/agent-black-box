# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Enterprise Identity Security Adapters & Durable Control Plane (ABBX v1.4.0 — Batches 3–7).

Provides:
- Batch 3: Versioned provider-independent `EnterpriseIdentityAdapter` contract with explicit
  operation states (`REQUESTED`, `ACCEPTED_BY_PROVIDER`, `PROPAGATION_PENDING`, `CONFIRMED`,
  `FAILED`, `UNSUPPORTED`, `OUTCOME_UNKNOWN`). Never claims identity containment solely
  because an external provider returned HTTP 200.
- Batch 4: Optional `MicrosoftEntraIdAdapter` (Microsoft Graph v1.0 endpoints; mock-validated
  only; live Microsoft Entra tenant integration is EXTERNALLY UNVALIDATED).
- Batch 5: Optional `OktaIdentityAdapter` (Okta Management API v1 & OAuth 2.0 revocation with
  rate-limit handling & bounded retries; mock-validated only; live Okta org EXTERNALLY UNVALIDATED).
- Batch 6: Optional `CloudflareAccessIdentityAdapter` (Cloudflare Zero Trust API v4 distinguishing
  user sessions, app sessions, service token rotation, and irreversible service token deletion;
  mock-validated only; does NOT touch the ABBX Cloudflare account).
- Batch 7: Durable `IdentitySecurityControlPlane` with tenant scope, administrative RBAC,
  idempotent operation IDs, approval gates for destructive/irreversible actions, reconciliation,
  and explicit authorized recovery (no automatic restoration of revoked/deleted credentials).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import secrets
from threading import RLock
import time
from typing import Any, Protocol
from urllib.parse import quote

import httpx


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


class IdentityOperationStatus(str, Enum):
    REQUESTED = "REQUESTED"
    ACCEPTED_BY_PROVIDER = "ACCEPTED_BY_PROVIDER"
    PROPAGATION_PENDING = "PROPAGATION_PENDING"
    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"
    UNSUPPORTED = "UNSUPPORTED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


class IdentityOperationType(str, Enum):
    VERIFY_IDENTITY = "VERIFY_IDENTITY"
    CHECK_SESSION_STATUS = "CHECK_SESSION_STATUS"
    SUSPEND_CREDENTIAL = "SUSPEND_CREDENTIAL"
    INVALIDATE_SESSION = "INVALIDATE_SESSION"
    REVOKE_TOKEN = "REVOKE_TOKEN"
    ROTATE_SERVICE_TOKEN = "ROTATE_SERVICE_TOKEN"
    DELETE_SERVICE_TOKEN = "DELETE_SERVICE_TOKEN"
    RESTORE_CREDENTIAL = "RESTORE_CREDENTIAL"
    RECONCILE = "RECONCILE"


class IdentityPrincipalKind(str, Enum):
    USER = "USER"
    SERVICE_PRINCIPAL = "SERVICE_PRINCIPAL"
    WORKLOAD_IDENTITY = "WORKLOAD_IDENTITY"
    ACCESS_APPLICATION = "ACCESS_APPLICATION"
    SERVICE_TOKEN = "SERVICE_TOKEN"


IRREVERSIBLE_IDENTITY_OPERATIONS: frozenset[IdentityOperationType] = frozenset(
    {
        IdentityOperationType.DELETE_SERVICE_TOKEN,
        IdentityOperationType.REVOKE_TOKEN,
    }
)


@dataclass(frozen=True)
class IdentityProviderCapabilities:
    contract_version: str
    provider_id: str
    provider_name: str
    externally_validated: bool
    validation_disclosure: str
    supports_identity_verification: bool
    supports_session_status: bool
    supports_credential_suspension: bool
    supports_session_invalidation: bool
    supports_token_revocation: bool
    supports_service_token_rotation: bool
    supports_service_token_deletion: bool
    supports_reversible_recovery: bool
    supports_propagation_reconciliation: bool
    required_least_privilege_scopes: tuple[str, ...]
    propagation_caveats: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "provider_id": self.provider_id,
            "provider_name": self.provider_name,
            "externally_validated": self.externally_validated,
            "validation_disclosure": self.validation_disclosure,
            "supports_identity_verification": self.supports_identity_verification,
            "supports_session_status": self.supports_session_status,
            "supports_credential_suspension": self.supports_credential_suspension,
            "supports_session_invalidation": self.supports_session_invalidation,
            "supports_token_revocation": self.supports_token_revocation,
            "supports_service_token_rotation": self.supports_service_token_rotation,
            "supports_service_token_deletion": self.supports_service_token_deletion,
            "supports_reversible_recovery": self.supports_reversible_recovery,
            "supports_propagation_reconciliation": self.supports_propagation_reconciliation,
            "required_least_privilege_scopes": list(self.required_least_privilege_scopes),
            "propagation_caveats": list(self.propagation_caveats),
        }


@dataclass(frozen=True)
class IdentityOperationResult:
    operation_id: str
    provider_id: str
    tenant_id: str
    operation_type: IdentityOperationType
    principal_id: str
    principal_kind: IdentityPrincipalKind
    status: IdentityOperationStatus
    reversible: bool
    http_status: int | None
    provider_ack_id: str | None
    propagation_note: str
    externally_validated: bool
    evidence_hash_sha256: str
    recorded_at_utc: datetime
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "provider_id": self.provider_id,
            "tenant_id": self.tenant_id,
            "operation_type": self.operation_type.value,
            "principal_id": self.principal_id,
            "principal_kind": self.principal_kind.value,
            "status": self.status.value,
            "reversible": self.reversible,
            "http_status": self.http_status,
            "provider_ack_id": self.provider_ack_id,
            "propagation_note": self.propagation_note,
            "externally_validated": self.externally_validated,
            "evidence_hash_sha256": self.evidence_hash_sha256,
            "recorded_at_utc": self.recorded_at_utc.isoformat(),
            "metadata": dict(self.metadata),
        }


class EnterpriseIdentityAdapter(Protocol):
    @property
    def provider_id(self) -> str: ...
    def discover_capabilities(self) -> IdentityProviderCapabilities: ...
    def execute_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        operation_type: IdentityOperationType,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        parameters: dict[str, Any] | None = None,
    ) -> IdentityOperationResult: ...
    def reconcile_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        prior_operation_type: IdentityOperationType,
        provider_ack_id: str | None = None,
    ) -> IdentityOperationResult: ...


def _evidence_digest(
    operation_id: str,
    provider_id: str,
    tenant_id: str,
    operation_type: IdentityOperationType,
    principal_id: str,
    status: IdentityOperationStatus,
) -> str:
    canonical = json.dumps(
        {
            "op": operation_id,
            "provider": provider_id,
            "tenant": tenant_id,
            "type": operation_type.value,
            "principal": principal_id,
            "status": status.value,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return _sha256_hex(canonical)


def _validate_https_or_localhost(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    lowered = cleaned.lower()
    if lowered.startswith("https://"):
        return cleaned
    if lowered.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]", "http://mock.")):
        return cleaned
    raise ValueError(f"Enterprise identity provider endpoint must use HTTPS (got {base_url!r})")


class MicrosoftEntraIdAdapter:
    """Optional Microsoft Entra ID (Microsoft Graph v1.0) adapter (Batch 4).

    Mock-provider validated only. Live Microsoft Entra tenant integration is EXTERNALLY UNVALIDATED.
    Distinguishes user sign-in session revocation (`POST /v1.0/users/{id}/revokeSignInSessions`)
    from service principal disablement (`PATCH /v1.0/servicePrincipals/{id}`) and irreversible
    client secret removal (`POST /v1.0/servicePrincipals/{id}/removePassword`).
    """

    def __init__(
        self,
        *,
        graph_base_url: str = "https://graph.microsoft.com",
        access_token: str = "mock_entra_graph_token",
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = _validate_https_or_localhost(graph_base_url)
        self._access_token = access_token
        self._timeout = max(0.2, float(timeout_seconds))
        self._transport = transport

    @property
    def provider_id(self) -> str:
        return "microsoft_entra_id"

    def discover_capabilities(self) -> IdentityProviderCapabilities:
        return IdentityProviderCapabilities(
            contract_version="1.4",
            provider_id=self.provider_id,
            provider_name="Microsoft Entra ID (Microsoft Graph v1.0)",
            externally_validated=False,
            validation_disclosure=(
                "MOCK-PROVIDER CONTRACT VALIDATED ONLY: Live Microsoft Entra ID tenant integration "
                "is externally unvalidated and requires explicit tenant app registration and admin consent."
            ),
            supports_identity_verification=True,
            supports_session_status=True,
            supports_credential_suspension=True,
            supports_session_invalidation=True,
            supports_token_revocation=False,
            supports_service_token_rotation=False,
            supports_service_token_deletion=True,
            supports_reversible_recovery=True,
            supports_propagation_reconciliation=True,
            required_least_privilege_scopes=(
                "User.Read.All",
                "User.RevokeSessions.All",
                "Application.ReadWrite.All",
            ),
            propagation_caveats=(
                "revokeSignInSessions resets signInSessionsValidFromDateTime and invalidates refresh tokens, "
                "but existing short-lived JWT access tokens may remain valid until expiry unless CAE is enforced.",
                "Disabling a servicePrincipal (accountEnabled=false) blocks new token issuance; previously issued "
                "workload access tokens remain valid until exp.",
                "removePassword permanently deletes the client secret and is NOT reversible.",
            ),
        )

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._base_url,
            timeout=self._timeout,
            transport=self._transport,
            headers={
                "Authorization": f"Bearer {self._access_token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    def execute_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        operation_type: IdentityOperationType,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        parameters: dict[str, Any] | None = None,
    ) -> IdentityOperationResult:
        params = dict(parameters or {})
        now = _utc_now()
        safe_pid = quote(principal_id, safe="")

        if operation_type in (IdentityOperationType.REVOKE_TOKEN, IdentityOperationType.ROTATE_SERVICE_TOKEN):
            return IdentityOperationResult(
                operation_id=operation_id,
                provider_id=self.provider_id,
                tenant_id=tenant_id,
                operation_type=operation_type,
                principal_id=principal_id,
                principal_kind=principal_kind,
                status=IdentityOperationStatus.UNSUPPORTED,
                reversible=False,
                http_status=None,
                provider_ack_id=None,
                propagation_note=(
                    "Microsoft Graph v1.0 does not support arbitrary stateless JWT access-token revocation "
                    "or direct service-token rotation; use INVALIDATE_SESSION (user) or SUSPEND_CREDENTIAL (SP)."
                ),
                externally_validated=False,
                evidence_hash_sha256=_evidence_digest(
                    operation_id, self.provider_id, tenant_id, operation_type, principal_id, IdentityOperationStatus.UNSUPPORTED
                ),
                recorded_at_utc=now,
            )

        try:
            with self._client() as client:
                if operation_type in (IdentityOperationType.VERIFY_IDENTITY, IdentityOperationType.CHECK_SESSION_STATUS):
                    path = (
                        f"/v1.0/users/{safe_pid}"
                        if principal_kind == IdentityPrincipalKind.USER
                        else f"/v1.0/servicePrincipals/{safe_pid}"
                    )
                    resp = client.get(path)
                    if resp.status_code == 200:
                        body = resp.json()
                        st = IdentityOperationStatus.CONFIRMED
                        return IdentityOperationResult(
                            operation_id=operation_id,
                            provider_id=self.provider_id,
                            tenant_id=tenant_id,
                            operation_type=operation_type,
                            principal_id=principal_id,
                            principal_kind=principal_kind,
                            status=st,
                            reversible=True,
                            http_status=resp.status_code,
                            provider_ack_id=resp.headers.get("request-id") or _new_id("entra_req"),
                            propagation_note="Read-only Graph directory state inspected (mock-validated).",
                            externally_validated=False,
                            evidence_hash_sha256=_evidence_digest(
                                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                            ),
                            recorded_at_utc=now,
                            metadata={"directory_state": body},
                        )
                    st = IdentityOperationStatus.FAILED
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=True,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("request-id"),
                        propagation_note=f"Graph lookup returned HTTP {resp.status_code}.",
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                    )

                if operation_type == IdentityOperationType.INVALIDATE_SESSION:
                    if principal_kind != IdentityPrincipalKind.USER:
                        st = IdentityOperationStatus.UNSUPPORTED
                        return IdentityOperationResult(
                            operation_id=operation_id,
                            provider_id=self.provider_id,
                            tenant_id=tenant_id,
                            operation_type=operation_type,
                            principal_id=principal_id,
                            principal_kind=principal_kind,
                            status=st,
                            reversible=False,
                            http_status=None,
                            provider_ack_id=None,
                            propagation_note="revokeSignInSessions applies only to USER principals, not service principals.",
                            externally_validated=False,
                            evidence_hash_sha256=_evidence_digest(
                                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                            ),
                            recorded_at_utc=now,
                        )
                    resp = client.post(f"/v1.0/users/{safe_pid}/revokeSignInSessions", json={})
                    # Never claim CONFIRMED solely from HTTP 200; propagation delay applies!
                    st = (
                        IdentityOperationStatus.PROPAGATION_PENDING
                        if resp.status_code in (200, 204)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=False,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("request-id") or _new_id("entra_ack"),
                        propagation_note=(
                            "Graph accepted revokeSignInSessions; propagation pending and short-lived access "
                            "tokens may remain valid until expiry without CAE."
                            if st == IdentityOperationStatus.PROPAGATION_PENDING
                            else f"Graph revokeSignInSessions failed with HTTP {resp.status_code}."
                        ),
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"endpoint": f"/v1.0/users/{safe_pid}/revokeSignInSessions"},
                    )

                if operation_type in (IdentityOperationType.SUSPEND_CREDENTIAL, IdentityOperationType.RESTORE_CREDENTIAL):
                    if principal_kind not in (
                        IdentityPrincipalKind.SERVICE_PRINCIPAL,
                        IdentityPrincipalKind.WORKLOAD_IDENTITY,
                    ):
                        st = IdentityOperationStatus.UNSUPPORTED
                        return IdentityOperationResult(
                            operation_id=operation_id,
                            provider_id=self.provider_id,
                            tenant_id=tenant_id,
                            operation_type=operation_type,
                            principal_id=principal_id,
                            principal_kind=principal_kind,
                            status=st,
                            reversible=True,
                            http_status=None,
                            provider_ack_id=None,
                            propagation_note="Service principal accountEnabled toggle applies to SERVICE_PRINCIPAL/WORKLOAD_IDENTITY.",
                            externally_validated=False,
                            evidence_hash_sha256=_evidence_digest(
                                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                            ),
                            recorded_at_utc=now,
                        )
                    target_enabled = operation_type == IdentityOperationType.RESTORE_CREDENTIAL
                    resp = client.patch(
                        f"/v1.0/servicePrincipals/{safe_pid}",
                        json={"accountEnabled": target_enabled},
                    )
                    st = (
                        IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                        if resp.status_code in (200, 204)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=True,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("request-id") or _new_id("entra_sp"),
                        propagation_note=(
                            f"Graph accepted accountEnabled={target_enabled}; reconcile directory state to confirm."
                            if st == IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                            else f"Graph PATCH servicePrincipal failed with HTTP {resp.status_code}."
                        ),
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"accountEnabled": target_enabled},
                    )

                if operation_type == IdentityOperationType.DELETE_SERVICE_TOKEN:
                    key_id = str(params.get("key_id") or "").strip()
                    if not key_id:
                        st = IdentityOperationStatus.FAILED
                        return IdentityOperationResult(
                            operation_id=operation_id,
                            provider_id=self.provider_id,
                            tenant_id=tenant_id,
                            operation_type=operation_type,
                            principal_id=principal_id,
                            principal_kind=principal_kind,
                            status=st,
                            reversible=False,
                            http_status=None,
                            provider_ack_id=None,
                            propagation_note="key_id is required for /servicePrincipals/{id}/removePassword.",
                            externally_validated=False,
                            evidence_hash_sha256=_evidence_digest(
                                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                            ),
                            recorded_at_utc=now,
                        )
                    resp = client.post(
                        f"/v1.0/servicePrincipals/{safe_pid}/removePassword",
                        json={"keyId": key_id},
                    )
                    st = (
                        IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                        if resp.status_code in (200, 204)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=False,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("request-id") or _new_id("entra_rmpw"),
                        propagation_note=(
                            "IRREVERSIBLE client secret deletion accepted by Graph; cannot be automatically restored."
                            if st == IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                            else f"Graph removePassword failed with HTTP {resp.status_code}."
                        ),
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"key_id": key_id, "irreversible": True},
                    )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            st = IdentityOperationStatus.OUTCOME_UNKNOWN
            return IdentityOperationResult(
                operation_id=operation_id,
                provider_id=self.provider_id,
                tenant_id=tenant_id,
                operation_type=operation_type,
                principal_id=principal_id,
                principal_kind=principal_kind,
                status=st,
                reversible=operation_type not in IRREVERSIBLE_IDENTITY_OPERATIONS,
                http_status=None,
                provider_ack_id=None,
                propagation_note=f"Provider transport failure ({exc.__class__.__name__}); outcome unknown, reconcile before retry.",
                externally_validated=False,
                evidence_hash_sha256=_evidence_digest(
                    operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                ),
                recorded_at_utc=now,
            )

        st = IdentityOperationStatus.UNSUPPORTED
        return IdentityOperationResult(
            operation_id=operation_id,
            provider_id=self.provider_id,
            tenant_id=tenant_id,
            operation_type=operation_type,
            principal_id=principal_id,
            principal_kind=principal_kind,
            status=st,
            reversible=False,
            http_status=None,
            provider_ack_id=None,
            propagation_note=f"Unsupported Entra operation: {operation_type.value}",
            externally_validated=False,
            evidence_hash_sha256=_evidence_digest(
                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
            ),
            recorded_at_utc=now,
        )

    def reconcile_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        prior_operation_type: IdentityOperationType,
        provider_ack_id: str | None = None,
    ) -> IdentityOperationResult:
        check = self.execute_operation(
            operation_id=operation_id,
            tenant_id=tenant_id,
            operation_type=IdentityOperationType.CHECK_SESSION_STATUS,
            principal_id=principal_id,
            principal_kind=principal_kind,
        )
        if check.status != IdentityOperationStatus.CONFIRMED:
            return check
        directory_state = dict(check.metadata.get("directory_state") or {})
        confirmed = False
        if prior_operation_type == IdentityOperationType.SUSPEND_CREDENTIAL:
            confirmed = directory_state.get("accountEnabled") is False
        elif prior_operation_type == IdentityOperationType.RESTORE_CREDENTIAL:
            confirmed = directory_state.get("accountEnabled") is True
        elif prior_operation_type == IdentityOperationType.INVALIDATE_SESSION:
            confirmed = bool(directory_state.get("signInSessionsValidFromDateTime"))
        elif prior_operation_type == IdentityOperationType.DELETE_SERVICE_TOKEN:
            confirmed = bool(directory_state.get("passwordRemoved", True))
        final_status = IdentityOperationStatus.CONFIRMED if confirmed else IdentityOperationStatus.PROPAGATION_PENDING
        return IdentityOperationResult(
            operation_id=operation_id,
            provider_id=self.provider_id,
            tenant_id=tenant_id,
            operation_type=IdentityOperationType.RECONCILE,
            principal_id=principal_id,
            principal_kind=principal_kind,
            status=final_status,
            reversible=prior_operation_type not in IRREVERSIBLE_IDENTITY_OPERATIONS,
            http_status=check.http_status,
            provider_ack_id=provider_ack_id or check.provider_ack_id,
            propagation_note=(
                "Reconciled Graph directory state confirms requested posture (mock-validated)."
                if confirmed
                else "Graph directory state has not yet reflected requested posture; propagation pending."
            ),
            externally_validated=False,
            evidence_hash_sha256=_evidence_digest(
                operation_id, self.provider_id, tenant_id, IdentityOperationType.RECONCILE, principal_id, final_status
            ),
            recorded_at_utc=_utc_now(),
            metadata={"reconciled_prior_type": prior_operation_type.value, "directory_state": directory_state},
        )


class OktaIdentityAdapter:
    """Optional Okta Management API v1 & OAuth 2.0 revocation adapter (Batch 5).

    Mock-provider validated only. Live Okta organization integration is EXTERNALLY UNVALIDATED.
    Includes bounded HTTP 429 rate-limit retry handling and propagation uncertainty modeling.
    """

    def __init__(
        self,
        *,
        okta_domain_url: str = "https://mock.okta.example",
        api_token: str = "mock_okta_scoped_token",
        auth_server_id: str = "default",
        timeout_seconds: float = 5.0,
        max_retries: int = 2,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = _validate_https_or_localhost(okta_domain_url)
        self._api_token = api_token
        self._auth_server_id = auth_server_id
        self._timeout = max(0.2, float(timeout_seconds))
        self._max_retries = max(0, min(3, int(max_retries)))
        self._transport = transport

    @property
    def provider_id(self) -> str:
        return "okta"

    def discover_capabilities(self) -> IdentityProviderCapabilities:
        return IdentityProviderCapabilities(
            contract_version="1.4",
            provider_id=self.provider_id,
            provider_name="Okta Management API v1 & OAuth 2.0",
            externally_validated=False,
            validation_disclosure=(
                "MOCK-PROVIDER CONTRACT VALIDATED ONLY: Live Okta org integration is externally "
                "unvalidated and requires scoped OAuth 2.0 service app credentials."
            ),
            supports_identity_verification=True,
            supports_session_status=True,
            supports_credential_suspension=True,
            supports_session_invalidation=True,
            supports_token_revocation=True,
            supports_service_token_rotation=False,
            supports_service_token_deletion=False,
            supports_reversible_recovery=True,
            supports_propagation_reconciliation=True,
            required_least_privilege_scopes=("okta.users.read", "okta.users.manage"),
            propagation_caveats=(
                "OAuth /oauth2/v1/revoke returns HTTP 200 even for unknown/expired tokens; HTTP 200 alone "
                "is recorded as ACCEPTED_BY_PROVIDER, never CONFIRMED.",
                "Downstream resource servers verifying JWTs locally without introspection may accept "
                "revoked access tokens until exp.",
            ),
        )

    def _request_with_rate_limit(
        self,
        client: httpx.Client,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> tuple[httpx.Response, int]:
        retries_used = 0
        while True:
            resp = client.request(method, url, **kwargs)
            if resp.status_code == 429 and retries_used < self._max_retries:
                retries_used += 1
                retry_after = min(0.05, max(0.0, float(resp.headers.get("Retry-After", "0.01"))))
                time.sleep(retry_after)
                continue
            return resp, retries_used

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._base_url,
            timeout=self._timeout,
            transport=self._transport,
            headers={
                "Authorization": f"SSWS {self._api_token}",
                "Accept": "application/json",
            },
        )

    def execute_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        operation_type: IdentityOperationType,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        parameters: dict[str, Any] | None = None,
    ) -> IdentityOperationResult:
        params = dict(parameters or {})
        now = _utc_now()
        safe_pid = quote(principal_id, safe="")

        if operation_type in (
            IdentityOperationType.ROTATE_SERVICE_TOKEN,
            IdentityOperationType.DELETE_SERVICE_TOKEN,
        ):
            st = IdentityOperationStatus.UNSUPPORTED
            return IdentityOperationResult(
                operation_id=operation_id,
                provider_id=self.provider_id,
                tenant_id=tenant_id,
                operation_type=operation_type,
                principal_id=principal_id,
                principal_kind=principal_kind,
                status=st,
                reversible=False,
                http_status=None,
                provider_ack_id=None,
                propagation_note=f"Okta adapter does not support {operation_type.value}.",
                externally_validated=False,
                evidence_hash_sha256=_evidence_digest(
                    operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                ),
                recorded_at_utc=now,
            )

        try:
            with self._client() as client:
                if operation_type in (IdentityOperationType.VERIFY_IDENTITY, IdentityOperationType.CHECK_SESSION_STATUS):
                    resp, retries = self._request_with_rate_limit(client, "GET", f"/api/v1/users/{safe_pid}")
                    st = IdentityOperationStatus.CONFIRMED if resp.status_code == 200 else IdentityOperationStatus.FAILED
                    body = resp.json() if resp.status_code == 200 else {}
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=True,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("x-okta-request-id") or _new_id("okta_req"),
                        propagation_note="Okta user state queried (mock-validated).",
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"user_state": body, "rate_limit_retries": retries},
                    )

                if operation_type == IdentityOperationType.INVALIDATE_SESSION:
                    resp, retries = self._request_with_rate_limit(
                        client,
                        "DELETE",
                        f"/api/v1/users/{safe_pid}/sessions",
                        params={"oauthTokens": "true"},
                    )
                    st = (
                        IdentityOperationStatus.PROPAGATION_PENDING
                        if resp.status_code in (200, 204)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=False,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("x-okta-request-id") or _new_id("okta_sess"),
                        propagation_note=(
                            "Okta accepted DELETE /users/{id}/sessions?oauthTokens=true; propagation pending "
                            "across local JWT verifiers."
                            if st == IdentityOperationStatus.PROPAGATION_PENDING
                            else f"Okta clearUserSessions failed with HTTP {resp.status_code}."
                        ),
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"rate_limit_retries": retries},
                    )

                if operation_type == IdentityOperationType.REVOKE_TOKEN:
                    token_ref = str(params.get("token") or "").strip()
                    token_hint = str(params.get("token_type_hint") or "refresh_token")
                    if not token_ref:
                        st = IdentityOperationStatus.FAILED
                        return IdentityOperationResult(
                            operation_id=operation_id,
                            provider_id=self.provider_id,
                            tenant_id=tenant_id,
                            operation_type=operation_type,
                            principal_id=principal_id,
                            principal_kind=principal_kind,
                            status=st,
                            reversible=False,
                            http_status=None,
                            provider_ack_id=None,
                            propagation_note="token parameter is required for Okta OAuth 2.0 revocation.",
                            externally_validated=False,
                            evidence_hash_sha256=_evidence_digest(
                                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                            ),
                            recorded_at_utc=now,
                        )
                    resp, retries = self._request_with_rate_limit(
                        client,
                        "POST",
                        f"/oauth2/{self._auth_server_id}/v1/revoke",
                        data={"token": token_ref, "token_type_hint": token_hint},
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                    )
                    # Per Okta docs, /revoke returns 200 even for unknown tokens -> ACCEPTED_BY_PROVIDER!
                    st = (
                        IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                        if resp.status_code == 200
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=False,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("x-okta-request-id") or _new_id("okta_rev"),
                        propagation_note=(
                            "Okta OAuth /revoke returned HTTP 200 (ACCEPTED_BY_PROVIDER; HTTP 200 alone "
                            "does not confirm token existed or propagated to offline verifiers)."
                            if st == IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                            else f"Okta /revoke failed with HTTP {resp.status_code}."
                        ),
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"token_type_hint": token_hint, "rate_limit_retries": retries},
                    )

                if operation_type in (IdentityOperationType.SUSPEND_CREDENTIAL, IdentityOperationType.RESTORE_CREDENTIAL):
                    action = "suspend" if operation_type == IdentityOperationType.SUSPEND_CREDENTIAL else "unsuspend"
                    resp, retries = self._request_with_rate_limit(
                        client, "POST", f"/api/v1/users/{safe_pid}/lifecycle/{action}"
                    )
                    st = (
                        IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                        if resp.status_code in (200, 204)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=True,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("x-okta-request-id") or _new_id("okta_lc"),
                        propagation_note=f"Okta lifecycle/{action} accepted; reconcile user status to confirm.",
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"lifecycle_action": action, "rate_limit_retries": retries},
                    )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            st = IdentityOperationStatus.OUTCOME_UNKNOWN
            return IdentityOperationResult(
                operation_id=operation_id,
                provider_id=self.provider_id,
                tenant_id=tenant_id,
                operation_type=operation_type,
                principal_id=principal_id,
                principal_kind=principal_kind,
                status=st,
                reversible=operation_type not in IRREVERSIBLE_IDENTITY_OPERATIONS,
                http_status=None,
                provider_ack_id=None,
                propagation_note=f"Okta transport error ({exc.__class__.__name__}); outcome unknown.",
                externally_validated=False,
                evidence_hash_sha256=_evidence_digest(
                    operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                ),
                recorded_at_utc=now,
            )

        st = IdentityOperationStatus.UNSUPPORTED
        return IdentityOperationResult(
            operation_id=operation_id,
            provider_id=self.provider_id,
            tenant_id=tenant_id,
            operation_type=operation_type,
            principal_id=principal_id,
            principal_kind=principal_kind,
            status=st,
            reversible=False,
            http_status=None,
            provider_ack_id=None,
            propagation_note=f"Unsupported Okta operation: {operation_type.value}",
            externally_validated=False,
            evidence_hash_sha256=_evidence_digest(
                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
            ),
            recorded_at_utc=now,
        )

    def reconcile_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        prior_operation_type: IdentityOperationType,
        provider_ack_id: str | None = None,
    ) -> IdentityOperationResult:
        check = self.execute_operation(
            operation_id=operation_id,
            tenant_id=tenant_id,
            operation_type=IdentityOperationType.CHECK_SESSION_STATUS,
            principal_id=principal_id,
            principal_kind=principal_kind,
        )
        if check.status != IdentityOperationStatus.CONFIRMED:
            return check
        user_state = dict(check.metadata.get("user_state") or {})
        confirmed = False
        if prior_operation_type == IdentityOperationType.SUSPEND_CREDENTIAL:
            confirmed = str(user_state.get("status", "")).upper() == "SUSPENDED"
        elif prior_operation_type == IdentityOperationType.RESTORE_CREDENTIAL:
            confirmed = str(user_state.get("status", "")).upper() == "ACTIVE"
        elif prior_operation_type in (IdentityOperationType.INVALIDATE_SESSION, IdentityOperationType.REVOKE_TOKEN):
            confirmed = user_state.get("activeSessions", 0) == 0
        final_status = IdentityOperationStatus.CONFIRMED if confirmed else IdentityOperationStatus.PROPAGATION_PENDING
        return IdentityOperationResult(
            operation_id=operation_id,
            provider_id=self.provider_id,
            tenant_id=tenant_id,
            operation_type=IdentityOperationType.RECONCILE,
            principal_id=principal_id,
            principal_kind=principal_kind,
            status=final_status,
            reversible=prior_operation_type not in IRREVERSIBLE_IDENTITY_OPERATIONS,
            http_status=check.http_status,
            provider_ack_id=provider_ack_id or check.provider_ack_id,
            propagation_note=(
                "Okta directory status confirms requested state (mock-validated)."
                if confirmed
                else "Okta status does not yet confirm requested state; propagation pending."
            ),
            externally_validated=False,
            evidence_hash_sha256=_evidence_digest(
                operation_id, self.provider_id, tenant_id, IdentityOperationType.RECONCILE, principal_id, final_status
            ),
            recorded_at_utc=_utc_now(),
            metadata={"user_state": user_state, "reconciled_prior_type": prior_operation_type.value},
        )


class CloudflareAccessIdentityAdapter:
    """Optional Cloudflare Zero Trust / Access API v4 adapter (Batch 6).

    Mock-provider validated ONLY. Does NOT access or modify the ABBX Cloudflare account.
    Explicitly separates user session revocation, application token revocation, service token
    rotation, and IRREVERSIBLE service token deletion.
    """

    def __init__(
        self,
        *,
        api_base_url: str = "https://api.cloudflare.com",
        account_id: str = "mock_cf_account_id",
        api_token: str = "mock_cf_access_token",
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = _validate_https_or_localhost(api_base_url)
        self._account_id = account_id
        self._api_token = api_token
        self._timeout = max(0.2, float(timeout_seconds))
        self._transport = transport

    @property
    def provider_id(self) -> str:
        return "cloudflare_access"

    def discover_capabilities(self) -> IdentityProviderCapabilities:
        return IdentityProviderCapabilities(
            contract_version="1.4",
            provider_id=self.provider_id,
            provider_name="Cloudflare Zero Trust Access API v4",
            externally_validated=False,
            validation_disclosure=(
                "MOCK-PROVIDER CONTRACT VALIDATED ONLY: Does not connect to or modify the ABBX "
                "Cloudflare account. Live account integration is externally unvalidated."
            ),
            supports_identity_verification=True,
            supports_session_status=True,
            supports_credential_suspension=False,
            supports_session_invalidation=True,
            supports_token_revocation=True,
            supports_service_token_rotation=True,
            supports_service_token_deletion=True,
            supports_reversible_recovery=False,
            supports_propagation_reconciliation=True,
            required_least_privilege_scopes=(
                "Access: Organizations, Identity Providers, and Groups:Edit",
                "Access: Service Tokens:Edit",
                "Access: Apps and Policies:Edit",
            ),
            propagation_caveats=(
                "User revocation (/access/organizations/revoke_user) invalidates edge sessions; "
                "downstream apps caching CF_Authorization JWTs without re-checking edge remain exposed until exp.",
                "DELETE /access/service_tokens/{id} is DESTRUCTIVE and IRREVERSIBLE; never treat as reversible containment.",
                "Service token rotation invalidates the previous secret at previous_client_secret_expires_at.",
            ),
        )

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._base_url,
            timeout=self._timeout,
            transport=self._transport,
            headers={
                "Authorization": f"Bearer {self._api_token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    def execute_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        operation_type: IdentityOperationType,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        parameters: dict[str, Any] | None = None,
    ) -> IdentityOperationResult:
        params = dict(parameters or {})
        now = _utc_now()
        safe_pid = quote(principal_id, safe="")
        acct = quote(self._account_id, safe="")

        if operation_type in (
            IdentityOperationType.SUSPEND_CREDENTIAL,
            IdentityOperationType.RESTORE_CREDENTIAL,
        ):
            st = IdentityOperationStatus.UNSUPPORTED
            return IdentityOperationResult(
                operation_id=operation_id,
                provider_id=self.provider_id,
                tenant_id=tenant_id,
                operation_type=operation_type,
                principal_id=principal_id,
                principal_kind=principal_kind,
                status=st,
                reversible=False,
                http_status=None,
                provider_ack_id=None,
                propagation_note=(
                    "Cloudflare Access does not support reversible credential suspend/restore; "
                    "use INVALIDATE_SESSION, ROTATE_SERVICE_TOKEN, or approved DELETE_SERVICE_TOKEN."
                ),
                externally_validated=False,
                evidence_hash_sha256=_evidence_digest(
                    operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                ),
                recorded_at_utc=now,
            )

        try:
            with self._client() as client:
                if operation_type in (IdentityOperationType.VERIFY_IDENTITY, IdentityOperationType.CHECK_SESSION_STATUS):
                    path = (
                        f"/client/v4/accounts/{acct}/access/service_tokens/{safe_pid}"
                        if principal_kind == IdentityPrincipalKind.SERVICE_TOKEN
                        else f"/client/v4/accounts/{acct}/access/users"
                    )
                    resp = client.get(path, params={"email": principal_id} if principal_kind == IdentityPrincipalKind.USER else None)
                    st = IdentityOperationStatus.CONFIRMED if resp.status_code == 200 else IdentityOperationStatus.FAILED
                    body = resp.json() if resp.status_code == 200 else {}
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=True,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("cf-ray") or _new_id("cf_req"),
                        propagation_note="Cloudflare Access state queried (mock-validated).",
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"cf_state": body},
                    )

                if operation_type == IdentityOperationType.INVALIDATE_SESSION:
                    if principal_kind == IdentityPrincipalKind.ACCESS_APPLICATION:
                        resp = client.post(
                            f"/client/v4/accounts/{acct}/access/apps/{safe_pid}/revoke_tokens",
                            json={},
                        )
                        endpoint = "access/apps/{app_id}/revoke_tokens"
                    else:
                        resp = client.post(
                            f"/client/v4/accounts/{acct}/access/organizations/revoke_user",
                            json={
                                "email": principal_id,
                                "devices": bool(params.get("devices", True)),
                                "warp_session_reauth": bool(params.get("warp_session_reauth", True)),
                            },
                        )
                        endpoint = "access/organizations/revoke_user"
                    st = (
                        IdentityOperationStatus.PROPAGATION_PENDING
                        if resp.status_code == 200 and resp.json().get("success", True)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=False,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("cf-ray") or _new_id("cf_rev"),
                        propagation_note=(
                            f"Cloudflare Access accepted {endpoint}; edge propagation pending."
                            if st == IdentityOperationStatus.PROPAGATION_PENDING
                            else f"Cloudflare Access {endpoint} failed (HTTP {resp.status_code})."
                        ),
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"endpoint": endpoint},
                    )

                if operation_type == IdentityOperationType.ROTATE_SERVICE_TOKEN:
                    resp = client.post(
                        f"/client/v4/accounts/{acct}/access/service_tokens/{safe_pid}/rotate",
                        json={"previous_client_secret_expires_at": params.get("previous_client_secret_expires_at", now.isoformat())},
                    )
                    st = (
                        IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                        if resp.status_code == 200 and resp.json().get("success", True)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=False,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("cf-ray") or _new_id("cf_rot"),
                        propagation_note="Cloudflare Access service token rotation accepted; prior secret scheduled for expiry.",
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"credential_action": "ROTATED"},
                    )

                if operation_type == IdentityOperationType.DELETE_SERVICE_TOKEN:
                    resp = client.delete(
                        f"/client/v4/accounts/{acct}/access/service_tokens/{safe_pid}",
                    )
                    st = (
                        IdentityOperationStatus.ACCEPTED_BY_PROVIDER
                        if resp.status_code == 200 and resp.json().get("success", True)
                        else IdentityOperationStatus.FAILED
                    )
                    return IdentityOperationResult(
                        operation_id=operation_id,
                        provider_id=self.provider_id,
                        tenant_id=tenant_id,
                        operation_type=operation_type,
                        principal_id=principal_id,
                        principal_kind=principal_kind,
                        status=st,
                        reversible=False,
                        http_status=resp.status_code,
                        provider_ack_id=resp.headers.get("cf-ray") or _new_id("cf_del"),
                        propagation_note=(
                            "DESTRUCTIVE IRREVERSIBLE service token deletion accepted by Cloudflare Access; "
                            "cannot be restored automatically."
                        ),
                        externally_validated=False,
                        evidence_hash_sha256=_evidence_digest(
                            operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                        ),
                        recorded_at_utc=now,
                        metadata={"credential_action": "DELETED", "irreversible": True},
                    )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            st = IdentityOperationStatus.OUTCOME_UNKNOWN
            return IdentityOperationResult(
                operation_id=operation_id,
                provider_id=self.provider_id,
                tenant_id=tenant_id,
                operation_type=operation_type,
                principal_id=principal_id,
                principal_kind=principal_kind,
                status=st,
                reversible=False,
                http_status=None,
                provider_ack_id=None,
                propagation_note=f"Cloudflare API transport failure ({exc.__class__.__name__}); outcome unknown.",
                externally_validated=False,
                evidence_hash_sha256=_evidence_digest(
                    operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
                ),
                recorded_at_utc=now,
            )

        st = IdentityOperationStatus.UNSUPPORTED
        return IdentityOperationResult(
            operation_id=operation_id,
            provider_id=self.provider_id,
            tenant_id=tenant_id,
            operation_type=operation_type,
            principal_id=principal_id,
            principal_kind=principal_kind,
            status=st,
            reversible=False,
            http_status=None,
            provider_ack_id=None,
            propagation_note=f"Unsupported Cloudflare Access operation: {operation_type.value}",
            externally_validated=False,
            evidence_hash_sha256=_evidence_digest(
                operation_id, self.provider_id, tenant_id, operation_type, principal_id, st
            ),
            recorded_at_utc=now,
        )

    def reconcile_operation(
        self,
        *,
        operation_id: str,
        tenant_id: str,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        prior_operation_type: IdentityOperationType,
        provider_ack_id: str | None = None,
    ) -> IdentityOperationResult:
        check = self.execute_operation(
            operation_id=operation_id,
            tenant_id=tenant_id,
            operation_type=IdentityOperationType.CHECK_SESSION_STATUS,
            principal_id=principal_id,
            principal_kind=principal_kind,
        )
        if prior_operation_type == IdentityOperationType.DELETE_SERVICE_TOKEN and check.http_status == 404:
            final_status = IdentityOperationStatus.CONFIRMED
            note = "Reconciled HTTP 404 confirms service token deletion (mock-validated)."
        elif check.status == IdentityOperationStatus.CONFIRMED:
            cf_state = dict(check.metadata.get("cf_state") or {})
            result_obj = cf_state.get("result") or {}
            if prior_operation_type == IdentityOperationType.INVALIDATE_SESSION:
                confirmed = bool(result_obj.get("sessions_revoked", False))
            elif prior_operation_type == IdentityOperationType.ROTATE_SERVICE_TOKEN:
                confirmed = bool(result_obj.get("rotated", False))
            else:
                confirmed = False
            final_status = IdentityOperationStatus.CONFIRMED if confirmed else IdentityOperationStatus.PROPAGATION_PENDING
            note = (
                "Cloudflare Access state confirms requested posture (mock-validated)."
                if confirmed
                else "Cloudflare Access state still propagating."
            )
        else:
            return check
        return IdentityOperationResult(
            operation_id=operation_id,
            provider_id=self.provider_id,
            tenant_id=tenant_id,
            operation_type=IdentityOperationType.RECONCILE,
            principal_id=principal_id,
            principal_kind=principal_kind,
            status=final_status,
            reversible=False,
            http_status=check.http_status,
            provider_ack_id=provider_ack_id or check.provider_ack_id,
            propagation_note=note,
            externally_validated=False,
            evidence_hash_sha256=_evidence_digest(
                operation_id, self.provider_id, tenant_id, IdentityOperationType.RECONCILE, principal_id, final_status
            ),
            recorded_at_utc=_utc_now(),
            metadata={"reconciled_prior_type": prior_operation_type.value},
        )


@dataclass
class IdentityControlOperationRecord:
    operation_id: str
    idempotency_key: str
    tenant_id: str
    provider_id: str
    operation_type: IdentityOperationType
    principal_id: str
    principal_kind: IdentityPrincipalKind
    resource_scope: str
    requested_by: str
    requested_role: str
    approval_id: str | None
    status: IdentityOperationStatus
    reversible: bool
    provider_ack_id: str | None
    propagation_note: str
    externally_validated: bool
    evidence_hash_sha256: str
    created_at_utc: datetime
    updated_at_utc: datetime
    expires_at_utc: datetime | None
    reconciled_at_utc: datetime | None = None
    rolled_back_at_utc: datetime | None = None
    duplicate_ack_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "idempotency_key": self.idempotency_key,
            "tenant_id": self.tenant_id,
            "provider_id": self.provider_id,
            "operation_type": self.operation_type.value,
            "principal_id": self.principal_id,
            "principal_kind": self.principal_kind.value,
            "resource_scope": self.resource_scope,
            "requested_by": self.requested_by,
            "requested_role": self.requested_role,
            "approval_id": self.approval_id,
            "status": self.status.value,
            "reversible": self.reversible,
            "provider_ack_id": self.provider_ack_id,
            "propagation_note": self.propagation_note,
            "externally_validated": self.externally_validated,
            "evidence_hash_sha256": self.evidence_hash_sha256,
            "created_at_utc": self.created_at_utc.isoformat(),
            "updated_at_utc": self.updated_at_utc.isoformat(),
            "expires_at_utc": self.expires_at_utc.isoformat() if self.expires_at_utc else None,
            "reconciled_at_utc": self.reconciled_at_utc.isoformat() if self.reconciled_at_utc else None,
            "rolled_back_at_utc": self.rolled_back_at_utc.isoformat() if self.rolled_back_at_utc else None,
            "duplicate_ack_count": self.duplicate_ack_count,
        }


class IdentityControlPlaneError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


ALLOWED_IDENTITY_CONTROL_ROLES: frozenset[str] = frozenset(
    {"CONTAINMENT_OPERATOR", "TENANT_ADMIN", "PLATFORM_ADMIN"}
)


class IdentitySecurityControlPlane:
    """Durable tenant-scoped Identity Containment Control Plane (Batch 7)."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._adapters: dict[str, EnterpriseIdentityAdapter] = {}
        self._operations: dict[str, IdentityControlOperationRecord] = {}
        self._idempotency_index: dict[tuple[str, str], str] = {}

    def register_adapter(self, adapter: EnterpriseIdentityAdapter) -> None:
        with self._lock:
            self._adapters[adapter.provider_id] = adapter

    def list_provider_capabilities(self) -> list[dict[str, Any]]:
        with self._lock:
            return [a.discover_capabilities().to_dict() for a in self._adapters.values()]

    def execute_identity_operation(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        operation_type: IdentityOperationType,
        principal_id: str,
        principal_kind: IdentityPrincipalKind,
        resource_scope: str,
        requested_by: str,
        requested_role: str,
        idempotency_key: str,
        approval_id: str | None = None,
        ttl_seconds: int | None = None,
        parameters: dict[str, Any] | None = None,
    ) -> IdentityControlOperationRecord:
        if requested_by.startswith("agent:") or requested_role.upper() not in ALLOWED_IDENTITY_CONTROL_ROLES:
            raise IdentityControlPlaneError(
                "unauthorized_identity_operation",
                f"Caller '{requested_by}' with role '{requested_role}' is not authorized for identity containment.",
            )
        if operation_type in IRREVERSIBLE_IDENTITY_OPERATIONS and not (approval_id and approval_id.strip()):
            raise IdentityControlPlaneError(
                "destructive_operation_approval_required",
                f"Irreversible operation {operation_type.value} requires explicit approval_id.",
            )

        with self._lock:
            existing_id = self._idempotency_index.get((tenant_id, idempotency_key))
            if existing_id is not None:
                existing = self._operations[existing_id]
                if existing.principal_id != principal_id or existing.operation_type != operation_type:
                    raise IdentityControlPlaneError(
                        "idempotency_key_conflict",
                        "Idempotency key reused with mismatched principal or operation type.",
                    )
                existing.duplicate_ack_count += 1
                return existing

            adapter = self._adapters.get(provider_id)
            if adapter is None:
                raise IdentityControlPlaneError("unknown_identity_provider", f"Provider '{provider_id}' is not registered.")

            op_id = _new_id("idop")

        result = adapter.execute_operation(
            operation_id=op_id,
            tenant_id=tenant_id,
            operation_type=operation_type,
            principal_id=principal_id,
            principal_kind=principal_kind,
            parameters=parameters,
        )
        now = _utc_now()
        expires = now + timedelta(seconds=max(1, int(ttl_seconds))) if ttl_seconds else None
        rec = IdentityControlOperationRecord(
            operation_id=op_id,
            idempotency_key=idempotency_key,
            tenant_id=tenant_id,
            provider_id=provider_id,
            operation_type=operation_type,
            principal_id=principal_id,
            principal_kind=principal_kind,
            resource_scope=resource_scope,
            requested_by=requested_by,
            requested_role=requested_role.upper(),
            approval_id=approval_id,
            status=result.status,
            reversible=result.reversible,
            provider_ack_id=result.provider_ack_id,
            propagation_note=result.propagation_note,
            externally_validated=result.externally_validated,
            evidence_hash_sha256=result.evidence_hash_sha256,
            created_at_utc=now,
            updated_at_utc=now,
            expires_at_utc=expires,
        )
        with self._lock:
            self._operations[op_id] = rec
            self._idempotency_index[(tenant_id, idempotency_key)] = op_id
        return rec

    def reconcile(
        self,
        *,
        tenant_id: str,
        operation_id: str,
        requested_by: str,
        requested_role: str,
    ) -> IdentityControlOperationRecord:
        if requested_role.upper() not in ALLOWED_IDENTITY_CONTROL_ROLES:
            raise IdentityControlPlaneError("unauthorized_reconciliation", "Unauthorized reconciliation caller.")
        with self._lock:
            rec = self._operations.get(operation_id)
            if rec is None or rec.tenant_id != tenant_id:
                raise IdentityControlPlaneError("operation_not_found", "Identity operation not found for tenant.")
            adapter = self._adapters[rec.provider_id]
        reconciled = adapter.reconcile_operation(
            operation_id=rec.operation_id,
            tenant_id=rec.tenant_id,
            principal_id=rec.principal_id,
            principal_kind=rec.principal_kind,
            prior_operation_type=rec.operation_type,
            provider_ack_id=rec.provider_ack_id,
        )
        with self._lock:
            rec.status = reconciled.status
            rec.propagation_note = reconciled.propagation_note
            rec.reconciled_at_utc = _utc_now()
            rec.updated_at_utc = rec.reconciled_at_utc
            return rec

    def rollback_or_recover(
        self,
        *,
        tenant_id: str,
        operation_id: str,
        requested_by: str,
        requested_role: str,
        explicit_recovery_approval_id: str | None = None,
    ) -> IdentityControlOperationRecord:
        if requested_by.startswith("agent:") or requested_role.upper() not in ALLOWED_IDENTITY_CONTROL_ROLES:
            raise IdentityControlPlaneError("unauthorized_recovery", "Unauthorized identity recovery caller.")
        with self._lock:
            rec = self._operations.get(operation_id)
            if rec is None or rec.tenant_id != tenant_id:
                raise IdentityControlPlaneError("operation_not_found", "Identity operation not found for tenant.")
            if not rec.reversible or rec.operation_type in IRREVERSIBLE_IDENTITY_OPERATIONS:
                raise IdentityControlPlaneError(
                    "irreversible_operation_cannot_auto_restore",
                    (
                        f"Operation {rec.operation_type.value} is irreversible and cannot be automatically restored. "
                        "Provision a new credential via an out-of-band authorized workflow."
                    ),
                )
            if not explicit_recovery_approval_id:
                raise IdentityControlPlaneError(
                    "recovery_approval_required",
                    "Explicit authorized recovery approval_id is required to restore suspended credentials.",
                )
            adapter = self._adapters[rec.provider_id]

        res = adapter.execute_operation(
            operation_id=_new_id("idrec"),
            tenant_id=tenant_id,
            operation_type=IdentityOperationType.RESTORE_CREDENTIAL,
            principal_id=rec.principal_id,
            principal_kind=rec.principal_kind,
        )
        with self._lock:
            now = _utc_now()
            rec.status = res.status
            rec.propagation_note = f"Recovery requested (approval={explicit_recovery_approval_id}): {res.propagation_note}"
            rec.rolled_back_at_utc = now
            rec.updated_at_utc = now
            return rec

    def list_operations(self, *, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_dict() for r in self._operations.values() if r.tenant_id == tenant_id]
