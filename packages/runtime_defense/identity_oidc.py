# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Trusted Agent Identity Integration (Batch 10) & OIDC Human Approval Authentication (Batch 11).

Security Invariants:
1. Agent-supplied raw identity headers (`X-Agent-Id`, `X-User-Email`, etc.) are NEVER trusted.
   Agent identity is resolved strictly through `AgentIdentityProvider` implementations that verify
   short-lived RS256-signed runtime credentials bound to authenticated transport context, trusted
   issuer allowlist, audience (`aud`), expiration (`exp`), not-before (`nbf`), and live revocation
   status (credential suspension, session invalidation, grant revocation).
2. Human approval decisions require standards-based OIDC RS256 JWT verification (`OidcHumanApproverVerifier`)
   against an allowlisted issuer's JWKS (with key rotation by `kid`), exact audience, `exp`/`nbf`,
   explicit `abbx:human_approver` role claim, strict separation from agent/service principals,
   durable `jti` replay ledger (`abb_oidc_approval_jti_ledger`), and exact `action_fingerprint_sha256`
   binding.
3. Reuses the RFC 8017 §8.2.2 RS256 JWK cryptographic verifier from `packages.cloudflare_access`.
4. Production approval activation remains strictly disabled when `APP_ENV=production`.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import secrets
from threading import RLock
import time
from typing import Any, Callable, Literal, Mapping, Protocol

from packages.cloudflare_access import (
    CloudflareAccessError,
    RsaJwkPublicKey,
    _SHA256_DIGEST_INFO_PREFIX,
    _b64url_decode_strict,
    _strict_json_loads,
    verify_rs256_jwk_signature,
)

from .containment_adapters import IdentityRevocationAdapter
from .coordinator import (
    DefenseSecurityError,
    ProductionEnforcementBlockedError,
    _is_production_env,
)
from .models import (
    AdminPrincipal,
    AgentIdentityBinding,
    StrictDefenseModel,
    TrustedTransportCaller,
    _validate_safe_token,
)
from .pool import DefenseConnectionPool

_FORBIDDEN_HEADER_FIELDS = frozenset({"jwk", "jku", "x5u", "x5c", "crit"})
_MILLER_RABIN_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
_SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
)


def _utc(dt: datetime | None = None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _int_to_b64url(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return _b64url_encode(val.to_bytes(length, "big"))


def _is_probable_prime(n: int) -> bool:
    if n < 2 or (n & 1) == 0:
        return n == 2
    for sp in _SMALL_PRIMES:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    r = 0
    while (d & 1) == 0:
        d >>= 1
        r += 1
    for a in _MILLER_RABIN_BASES:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_1024bit_prime(e: int = 65537) -> int:
    while True:
        # Ensure top two bits set so p*q is guaranteed >= 2048 bits (256 bytes)
        candidate = (secrets.randbits(1024) | (3 << 1022)) | 1
        if (candidate - 1) % e == 0:
            continue
        if _is_probable_prime(candidate):
            return candidate


@dataclass(frozen=True)
class SyntheticRsa2048KeyPair:
    """Ephemeral in-memory RSA-2048 keypair for isolated local mock OIDC & synthetic runtime IdP testing."""

    kid: str
    n: int
    e: int
    d: int
    modulus_bytes: int = 256

    def to_public_jwk(self) -> dict[str, Any]:
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.kid,
            "n": _int_to_b64url(self.n),
            "e": _int_to_b64url(self.e),
        }

    def sign_rs256_jwt(self, payload: dict[str, Any], *, extra_headers: dict[str, Any] | None = None) -> str:
        header = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        if extra_headers:
            header.update(extra_headers)
        h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")

        digest = hashlib.sha256(signing_input).digest()
        t = _SHA256_DIGEST_INFO_PREFIX + digest
        ps_len = self.modulus_bytes - len(t) - 3
        em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
        m = int.from_bytes(em, "big")
        s = pow(m, self.d, self.n)
        sig_bytes = s.to_bytes(self.modulus_bytes, "big")
        return f"{h_b64}.{p_b64}.{_b64url_encode(sig_bytes)}"


_KEYPAIR_CACHE_LOCK = RLock()
_KEYPAIR_CACHE: dict[str, SyntheticRsa2048KeyPair] = {}


def get_or_create_synthetic_rsa2048_keypair(kid: str) -> SyntheticRsa2048KeyPair:
    _validate_safe_token(kid, "kid")
    with _KEYPAIR_CACHE_LOCK:
        cached = _KEYPAIR_CACHE.get(kid)
        if cached is not None:
            return cached
    e = 65537
    p = _generate_1024bit_prime(e)
    q = _generate_1024bit_prime(e)
    while q == p:
        q = _generate_1024bit_prime(e)
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    kp = SyntheticRsa2048KeyPair(kid=kid, n=n, e=e, d=d, modulus_bytes=256)
    with _KEYPAIR_CACHE_LOCK:
        _KEYPAIR_CACHE[kid] = kp
    return kp


class MockJwksEndpoint:
    """Local mock JWKS server/provider supporting multiple active keys and live key rotation."""

    def __init__(self, issuer: str, initial_kid: str = "mock-key-2026-v1") -> None:
        self.issuer = issuer
        self._lock = RLock()
        kp = get_or_create_synthetic_rsa2048_keypair(initial_kid)
        self._keys: dict[str, SyntheticRsa2048KeyPair] = {initial_kid: kp}
        self._active_kid = initial_kid
        self.fetch_count = 0

    @property
    def active_key(self) -> SyntheticRsa2048KeyPair:
        with self._lock:
            return self._keys[self._active_kid]

    def rotate_signing_key(self, new_kid: str, *, retire_previous: bool = False) -> SyntheticRsa2048KeyPair:
        kp = get_or_create_synthetic_rsa2048_keypair(new_kid)
        with self._lock:
            if retire_previous:
                self._keys.clear()
            self._keys[new_kid] = kp
            self._active_kid = new_kid
        return kp

    def fetch_jwks(self) -> dict[str, Any]:
        with self._lock:
            self.fetch_count += 1
            return {"keys": [k.to_public_jwk() for k in self._keys.values()]}


def _parse_and_verify_rs256_jwt(
    *,
    raw_jwt: str,
    allowed_issuers: frozenset[str],
    expected_audience: str,
    resolve_public_key: Callable[[str, str], RsaJwkPublicKey],
    now_epoch: int,
    clock_skew_seconds: int = 30,
    max_lifetime_seconds: int = 3600,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(raw_jwt, str) or not raw_jwt or len(raw_jwt) > 8192:
        raise DefenseSecurityError("invalid_jwt_format", "JWT is missing, non-string, or exceeds maximum length.")
    parts = raw_jwt.split(".")
    if len(parts) != 3:
        raise DefenseSecurityError("invalid_jwt_structure", "JWT must contain header.payload.signature.")

    try:
        header = _strict_json_loads(_b64url_decode_strict(parts[0], field_name="header"), field_name="header")
        payload = _strict_json_loads(_b64url_decode_strict(parts[1], field_name="payload"), field_name="payload")
        sig_bytes = _b64url_decode_strict(parts[2], field_name="signature")
    except CloudflareAccessError as exc:
        raise DefenseSecurityError(f"jwt_parse_error:{exc.code}", exc.message) from exc

    if header.get("alg") != "RS256":
        raise DefenseSecurityError("unsupported_jwt_alg", f"Only RS256 is permitted; got {header.get('alg')!r}.")
    forbidden = set(header.keys()) & _FORBIDDEN_HEADER_FIELDS
    if forbidden:
        raise DefenseSecurityError("forbidden_jwt_header", f"Forbidden header keys present: {sorted(forbidden)}.")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise DefenseSecurityError("missing_jwt_kid", "JWT header must specify a valid 'kid'.")

    iss = payload.get("iss")
    if not isinstance(iss, str) or iss not in allowed_issuers:
        raise DefenseSecurityError("untrusted_jwt_issuer", f"Issuer {iss!r} is not in trusted issuer allowlist.")

    aud = payload.get("aud")
    aud_ok = (isinstance(aud, str) and aud == expected_audience) or (
        isinstance(aud, list) and all(isinstance(x, str) for x in aud) and expected_audience in aud
    )
    if not aud_ok:
        raise DefenseSecurityError("invalid_jwt_audience", f"JWT audience does not match {expected_audience!r}.")

    exp = payload.get("exp")
    nbf = payload.get("nbf")
    iat = payload.get("iat")
    for cname, cval in (("exp", exp), ("nbf", nbf)):
        if not isinstance(cval, int) or isinstance(cval, bool):
            raise DefenseSecurityError(f"invalid_jwt_{cname}", f"JWT claim '{cname}' must be an integer epoch.")
    if iat is not None and (not isinstance(iat, int) or isinstance(iat, bool)):
        raise DefenseSecurityError("invalid_jwt_iat", "JWT claim 'iat' must be an integer epoch.")

    assert isinstance(exp, int) and isinstance(nbf, int)
    if now_epoch - clock_skew_seconds >= exp:
        raise DefenseSecurityError("jwt_expired", "JWT has expired.")
    if now_epoch + clock_skew_seconds < nbf:
        raise DefenseSecurityError("jwt_not_yet_valid", "JWT not-before ('nbf') timestamp is in the future.")
    if exp - nbf > max_lifetime_seconds or exp <= nbf:
        raise DefenseSecurityError("jwt_excessive_lifetime", "JWT lifetime exceeds policy maximum.")

    pub_key = resolve_public_key(iss, kid)
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    if not verify_rs256_jwk_signature(pub_key, signing_input, sig_bytes):
        raise DefenseSecurityError("invalid_jwt_signature", "RS256 cryptographic signature verification failed.")

    return dict(header), dict(payload)


class _JwksCacheResolver:
    """Thread-safe JWKS cache with key-rotation refresh on unknown `kid` and fail-closed errors."""

    def __init__(self, jwks_sources: Mapping[str, Callable[[], dict[str, Any]]], *, cache_ttl_seconds: float = 300.0) -> None:
        self._sources = dict(jwks_sources)
        self._ttl = max(1.0, float(cache_ttl_seconds))
        self._lock = RLock()
        self._cache: dict[str, tuple[float, dict[str, RsaJwkPublicKey]]] = {}

    def register_source(self, issuer: str, fetcher: Callable[[], dict[str, Any]]) -> None:
        with self._lock:
            self._sources[issuer] = fetcher
            self._cache.pop(issuer, None)

    def resolve_key(self, issuer: str, kid: str) -> RsaJwkPublicKey:
        now_mono = time.monotonic()
        with self._lock:
            entry = self._cache.get(issuer)
            if entry is not None and now_mono < entry[0] and kid in entry[1]:
                return entry[1][kid]
            fetcher = self._sources.get(issuer)

        if fetcher is None:
            raise DefenseSecurityError("missing_jwks_source", f"No JWKS endpoint configured for issuer {issuer!r}.")

        try:
            doc = fetcher()
            raw_keys = doc.get("keys") if isinstance(doc, Mapping) else None
            if not isinstance(raw_keys, list) or not raw_keys:
                raise DefenseSecurityError("invalid_jwks_document", "JWKS document must contain a non-empty 'keys' list.")
            parsed: dict[str, RsaJwkPublicKey] = {}
            for item in raw_keys:
                pk = RsaJwkPublicKey.from_jwk_dict(item)
                if pk.kid in parsed:
                    raise DefenseSecurityError("duplicate_jwks_kid", f"Duplicate kid {pk.kid!r} in JWKS.")
                parsed[pk.kid] = pk
        except DefenseSecurityError:
            raise
        except CloudflareAccessError as exc:
            raise DefenseSecurityError(f"invalid_jwk:{exc.code}", exc.message) from exc
        except Exception as exc:
            raise DefenseSecurityError("jwks_fetch_failed", f"Failed to load JWKS for {issuer!r}: {exc.__class__.__name__}") from exc

        with self._lock:
            self._cache[issuer] = (now_mono + self._ttl, parsed)

        if kid not in parsed:
            raise DefenseSecurityError("unknown_jwt_kid", f"Signing key kid {kid!r} not found in rotated JWKS for {issuer!r}.")
        return parsed[kid]


# ============================================================================
# BATCH 10 — TRUSTED AGENT IDENTITY INTEGRATION
# ============================================================================


class VerifiedAgentCallerContext(StrictDefenseModel):
    provider_id: str
    issuer: str
    credential_id: str
    principal_type: Literal["service_principal", "agent_instance", "session_bound", "runtime_bound"]
    agent_instance_id: str
    agent_definition_id: str
    service_identity_id: str
    session_id: str
    runtime_id: str
    transport_identity: str
    mcp_server_id: str
    expires_at_epoch: int

    def to_trusted_transport_caller(self) -> TrustedTransportCaller:
        return TrustedTransportCaller(
            transport_identity=self.transport_identity,
            service_identity_id=self.service_identity_id,
            mcp_server_id=self.mcp_server_id,
            authenticated_via="synthetic_trusted_fixture",
        )

    def to_agent_identity_binding(self) -> AgentIdentityBinding:
        return AgentIdentityBinding(
            agent_instance_id=self.agent_instance_id,
            agent_definition_id=self.agent_definition_id,
            service_identity_id=self.service_identity_id,
            identity_verified=True,
            spoofing_detected=False,
        )


class AgentIdentityProvider(Protocol):
    @property
    def provider_id(self) -> str: ...
    def verify_runtime_credential(
        self,
        *,
        raw_credential_jwt: str,
        authenticated_transport_identity: str,
        expected_session_id: str | None = None,
        expected_runtime_id: str | None = None,
        untrusted_agent_headers: Mapping[str, str] | None = None,
        now_utc: datetime | None = None,
    ) -> VerifiedAgentCallerContext: ...


class SyntheticSignedAgentIdentityProvider:
    """Isolated synthetic RS256 agent/service/session/runtime identity provider with revocation checks."""

    def __init__(
        self,
        *,
        jwks_sources: Mapping[str, Callable[[], dict[str, Any]]],
        allowed_issuers: frozenset[str] = frozenset({"https://idp.synthetic.abbx.local"}),
        expected_audience: str = "abbx-mcp-runtime-gateway",
        revocation_adapter: IdentityRevocationAdapter | None = None,
        max_token_lifetime_seconds: int = 900,
        provider_id: str = "abbx-synthetic-agent-idp-v1",
    ) -> None:
        self._provider_id = provider_id
        self._allowed_issuers = allowed_issuers
        self._expected_audience = expected_audience
        self._revocation = revocation_adapter
        self._max_lifetime = max(30, int(max_token_lifetime_seconds))
        self._jwks = _JwksCacheResolver(jwks_sources)

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def verify_runtime_credential(
        self,
        *,
        raw_credential_jwt: str,
        authenticated_transport_identity: str,
        expected_session_id: str | None = None,
        expected_runtime_id: str | None = None,
        untrusted_agent_headers: Mapping[str, str] | None = None,
        now_utc: datetime | None = None,
    ) -> VerifiedAgentCallerContext:
        ts = _utc(now_utc)
        now_epoch = int(ts.timestamp())
        _header, claims = _parse_and_verify_rs256_jwt(
            raw_jwt=raw_credential_jwt,
            allowed_issuers=self._allowed_issuers,
            expected_audience=self._expected_audience,
            resolve_public_key=self._jwks.resolve_key,
            now_epoch=now_epoch,
            max_lifetime_seconds=self._max_lifetime,
        )

        cred_id = str(claims.get("jti") or "")
        agent_inst = str(claims.get("sub") or "")
        agent_def = str(claims.get("agent_definition_id") or "")
        svc_id = str(claims.get("service_identity_id") or "")
        sess_id = str(claims.get("session_id") or "")
        rt_id = str(claims.get("runtime_id") or "")
        trans_id = str(claims.get("transport_identity") or "")
        srv_id = str(claims.get("mcp_server_id") or "mcp_generic")
        ptype = str(claims.get("principal_type") or "agent_instance")

        if ptype not in {"service_principal", "agent_instance", "session_bound", "runtime_bound"}:
            raise DefenseSecurityError("invalid_agent_principal_type", f"Unsupported principal_type: {ptype!r}.")
        for fname, fval in (
            ("jti", cred_id),
            ("sub", agent_inst),
            ("agent_definition_id", agent_def),
            ("service_identity_id", svc_id),
            ("session_id", sess_id),
            ("runtime_id", rt_id),
            ("transport_identity", trans_id),
        ):
            _validate_safe_token(fval, fname)

        # Bind credential strictly to authenticated transport (reject cross-transport token theft!)
        if trans_id != authenticated_transport_identity:
            raise DefenseSecurityError(
                "transport_binding_mismatch",
                f"Credential transport_identity {trans_id!r} does not match authenticated transport {authenticated_transport_identity!r}.",
            )
        if expected_session_id is not None and sess_id != expected_session_id:
            raise DefenseSecurityError(
                "session_binding_mismatch",
                f"Credential session {sess_id!r} does not match envelope session {expected_session_id!r}.",
            )
        if expected_runtime_id is not None and rt_id != expected_runtime_id:
            raise DefenseSecurityError(
                "runtime_binding_mismatch",
                f"Credential runtime_id {rt_id!r} does not match active runtime {expected_runtime_id!r}.",
            )

        # Detect raw header spoofing attempts if an agent passes conflicting X-Agent-Id headers
        if untrusted_agent_headers:
            spoofed_agent = untrusted_agent_headers.get("X-Agent-Id") or untrusted_agent_headers.get("x-agent-id")
            if spoofed_agent and spoofed_agent.strip() != agent_inst:
                raise DefenseSecurityError(
                    "untrusted_identity_header_spoof_rejected",
                    f"Untrusted X-Agent-Id header {spoofed_agent!r} conflicts with verified token subject {agent_inst!r}.",
                )

        # Live revocation & suspension checks via IdentityRevocationAdapter
        if self._revocation is not None:
            if self._revocation.is_credential_suspended(cred_id):
                raise DefenseSecurityError(
                    "agent_credential_suspended",
                    f"Synthetic runtime credential {cred_id!r} is suspended.",
                )
            if self._revocation.is_session_invalidated(sess_id):
                raise DefenseSecurityError(
                    "agent_session_invalidated",
                    f"Session {sess_id!r} has been invalidated by containment.",
                )

        return VerifiedAgentCallerContext(
            provider_id=self._provider_id,
            issuer=str(claims["iss"]),
            credential_id=cred_id,
            principal_type=ptype,  # type: ignore[arg-type]
            agent_instance_id=agent_inst,
            agent_definition_id=agent_def,
            service_identity_id=svc_id,
            session_id=sess_id,
            runtime_id=rt_id,
            transport_identity=trans_id,
            mcp_server_id=srv_id,
            expires_at_epoch=int(claims["exp"]),
        )

    def get_status_summary(self) -> dict[str, Any]:
        return {
            "provider_id": self._provider_id,
            "allowed_issuers": sorted(self._allowed_issuers),
            "expected_audience": self._expected_audience,
            "max_token_lifetime_seconds": self._max_lifetime,
            "production_idp_connected": False,
            "synthetic_only": True,
        }


# ============================================================================
# BATCH 11 — OIDC HUMAN APPROVAL AUTHENTICATION
# ============================================================================


class VerifiedOidcApprover(StrictDefenseModel):
    issuer: str
    subject: str
    email: str | None = None
    jti: str
    roles: tuple[str, ...]
    approved_approval_id: str
    approved_action_fingerprint_sha256: str
    expires_at_utc: datetime

    def to_admin_principal(self) -> AdminPrincipal:
        return AdminPrincipal(
            principal_id=self.subject,
            role="human_approver",
            authenticated=True,
        )


class OidcHumanApproverVerifier:
    """Standards-based RS256 OIDC approver identity & action-fingerprint binding verifier."""

    def __init__(
        self,
        *,
        jwks_sources: Mapping[str, Callable[[], dict[str, Any]]],
        allowed_issuers: frozenset[str] = frozenset({"https://oidc.synthetic.abbx.local"}),
        expected_audience: str = "abbx-human-approval-console",
        required_approver_role: str = "abbx:human_approver",
        forbidden_agent_subjects: frozenset[str] = frozenset(),
        pg_pool: DefenseConnectionPool | None = None,
        max_token_lifetime_seconds: int = 1800,
    ) -> None:
        self._allowed_issuers = allowed_issuers
        self._expected_audience = expected_audience
        self._required_role = required_approver_role
        self._forbidden_agents = set(forbidden_agent_subjects)
        self._pg_pool = pg_pool
        self._max_lifetime = max(60, int(max_token_lifetime_seconds))
        self._jwks = _JwksCacheResolver(jwks_sources)
        self._lock = RLock()
        self._consumed_jtis: dict[str, datetime] = {}

    def register_forbidden_agent_subject(self, agent_or_service_id: str) -> None:
        with self._lock:
            self._forbidden_agents.add(agent_or_service_id)

    def verify_and_consume_approver_jwt(
        self,
        *,
        raw_oidc_jwt: str,
        expected_approval_id: str,
        expected_action_fingerprint_sha256: str,
        requesting_agent_identities: frozenset[str] = frozenset(),
        now_utc: datetime | None = None,
    ) -> VerifiedOidcApprover:
        if _is_production_env():
            raise ProductionEnforcementBlockedError(
                "Production approval activation is disabled in Agent Black Box v1.3.0."
            )

        ts = _utc(now_utc)
        now_epoch = int(ts.timestamp())
        _header, claims = _parse_and_verify_rs256_jwt(
            raw_jwt=raw_oidc_jwt,
            allowed_issuers=self._allowed_issuers,
            expected_audience=self._expected_audience,
            resolve_public_key=self._jwks.resolve_key,
            now_epoch=now_epoch,
            max_lifetime_seconds=self._max_lifetime,
        )

        sub = claims.get("sub")
        jti = claims.get("jti")
        if not isinstance(sub, str) or not sub.strip():
            raise DefenseSecurityError("missing_oidc_sub", "OIDC token must include a non-empty 'sub' claim.")
        if not isinstance(jti, str) or not jti.strip():
            raise DefenseSecurityError("missing_oidc_jti", "OIDC approval token must include a unique 'jti' claim.")
        _validate_safe_token(sub, "oidc_sub")
        _validate_safe_token(jti, "oidc_jti")

        # Strict separation of human approver vs. agent/service identities
        principal_type = str(claims.get("principal_type") or "human_user").lower()
        if principal_type in {"agent", "agent_instance", "service", "service_principal", "runtime_bound"}:
            raise DefenseSecurityError(
                "agent_identity_forbidden_for_oidc_approval",
                f"OIDC subject {sub!r} carries non-human principal_type {principal_type!r}.",
            )
        with self._lock:
            forbidden = set(self._forbidden_agents) | set(requesting_agent_identities)
        if sub in forbidden:
            raise DefenseSecurityError(
                "approver_agent_separation_violation",
                f"Subject {sub!r} matches an acting or registered agent/service identity; self-approval is forbidden.",
            )

        # Explicit approver role mapping (read-only operators and ordinary viewers cannot approve!)
        raw_roles = claims.get("roles")
        if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
            raise DefenseSecurityError("missing_oidc_roles_claim", "OIDC token must include a 'roles' list claim.")
        if self._required_role not in raw_roles:
            raise DefenseSecurityError(
                "missing_human_approver_role",
                f"OIDC subject {sub!r} lacks required role {self._required_role!r}.",
            )

        # Exact approval_id & action_fingerprint_sha256 binding
        bound_apr = claims.get("approval_id")
        bound_fp = claims.get("action_fingerprint_sha256")
        if bound_apr != expected_approval_id:
            raise DefenseSecurityError(
                "oidc_approval_id_binding_mismatch",
                f"OIDC token approval_id {bound_apr!r} does not match target approval {expected_approval_id!r}.",
            )
        if bound_fp != expected_action_fingerprint_sha256:
            raise DefenseSecurityError(
                "oidc_action_fingerprint_binding_mismatch",
                "OIDC token action_fingerprint_sha256 does not match the exact pending action envelope fingerprint.",
            )

        exp_dt = datetime.fromtimestamp(int(claims["exp"]), tz=timezone.utc)
        iss_str = str(claims["iss"])

        # Durable single-use JTI replay ledger check
        self._consume_jti_once(
            jti=jti,
            issuer=iss_str,
            subject=sub,
            approval_id=expected_approval_id,
            fingerprint=expected_action_fingerprint_sha256,
            expires_at_utc=exp_dt,
            now_utc=ts,
        )

        email_val = claims.get("email") if isinstance(claims.get("email"), str) else None
        return VerifiedOidcApprover(
            issuer=iss_str,
            subject=sub,
            email=email_val,
            jti=jti,
            roles=tuple(raw_roles),
            approved_approval_id=expected_approval_id,
            approved_action_fingerprint_sha256=expected_action_fingerprint_sha256,
            expires_at_utc=exp_dt,
        )

    def _consume_jti_once(
        self,
        *,
        jti: str,
        issuer: str,
        subject: str,
        approval_id: str,
        fingerprint: str,
        expires_at_utc: datetime,
        now_utc: datetime,
    ) -> None:
        if self._pg_pool is not None:
            import psycopg

            try:
                with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO abb_oidc_approval_jti_ledger
                            (jti, issuer, subject, approval_id, action_fingerprint_sha256, expires_at_utc, consumed_at_utc)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (jti, issuer, subject, approval_id, fingerprint, expires_at_utc, now_utc),
                    )
            except psycopg.errors.UniqueViolation as exc:
                raise DefenseSecurityError("oidc_approval_jwt_replayed", f"OIDC approval token jti {jti!r} was already used.") from exc
            return

        with self._lock:
            # Prune expired in-memory JTIs
            for k, exp in list(self._consumed_jtis.items()):
                if now_utc >= exp:
                    del self._consumed_jtis[k]
            if jti in self._consumed_jtis:
                raise DefenseSecurityError("oidc_approval_jwt_replayed", f"OIDC approval token jti {jti!r} was already used.")
            self._consumed_jtis[jti] = expires_at_utc
