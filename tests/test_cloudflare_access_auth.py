"""Focused security and regression tests for Cloudflare Access browser authentication."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
import pytest

from packages.cloudflare_access import (
    CloudflareAccessConfig,
    CloudflareAccessError,
    CloudflareAccessVerifier,
    CloudflareJwksCache,
    RsaJwkPublicKey,
    validate_cloudflare_access_endpoints,
)
from packages.internal_auth import InternalServiceAuthMiddleware
from services.collector.app.dependencies import (
    get_access_verifier,
    get_forwarder,
    get_operator_bearer_token,
    get_settings,
    get_spool,
)
from services.collector.app.forwarder import CollectorForwarder
from services.collector.app.main import app as collector_app, require_token
from services.collector.app.settings import CollectorSettings
from services.collector.app.spool import SqliteSpool

# Three verified 1024-bit primes (used ONLY in unit tests to construct real 2048-bit RSA keys in <1ms)
_TEST_PRIME_P = (1 << 1024) - 105
_TEST_PRIME_Q = (1 << 1024) - 179
_TEST_PRIME_R = (1 << 1024) - 1397

_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
PINNED_CF_TEAM_DOMAIN = "acme-demo-team"
PINNED_CF_ISSUER = f"https://{PINNED_CF_TEAM_DOMAIN}.cloudflareaccess.com"
PINNED_CF_JWKS_URL = f"{PINNED_CF_ISSUER}/cdn-cgi/access/certs"
TEST_AUD = "a9f4c81e2d3b405968778899aabbccddeeff00112233445566778899aabbccdd"
TEST_OPERATOR_TOKEN = "op_bearer_" + ("7f" * 28)
FIXED_NOW = 1_763_000_000


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _int_to_b64url(val: int) -> str:
    byte_len = (val.bit_length() + 7) // 8
    return _b64url_encode(val.to_bytes(byte_len, "big"))


@dataclass(frozen=True)
class _TestRsaKeyPair:
    kid: str
    n: int
    e: int
    d: int
    modulus_bytes: int

    @classmethod
    def from_primes(cls, kid: str, p: int, q: int, e: int = 65537) -> "_TestRsaKeyPair":
        n = p * q
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        modulus_bytes = (n.bit_length() + 7) // 8
        assert modulus_bytes == 256
        return cls(kid=kid, n=n, e=e, d=d, modulus_bytes=modulus_bytes)

    def to_jwk(self) -> dict[str, str]:
        return {
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": self.kid,
            "n": _int_to_b64url(self.n),
            "e": _int_to_b64url(self.e),
        }

    def sign_rs256(self, signing_input: bytes) -> bytes:
        digest = hashlib.sha256(signing_input).digest()
        t = _SHA256_DER_PREFIX + digest
        ps_len = self.modulus_bytes - len(t) - 3
        em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
        m = int.from_bytes(em, "big")
        s = pow(m, self.d, self.n)
        return s.to_bytes(self.modulus_bytes, "big")

    def mint_jwt(
        self,
        *,
        header_overrides: dict[str, Any] | None = None,
        payload_overrides: dict[str, Any] | None = None,
        omit_claims: tuple[str, ...] = (),
    ) -> str:
        header: dict[str, Any] = {
            "alg": "RS256",
            "kid": self.kid,
            "typ": "JWT",
        }
        if header_overrides:
            header.update(header_overrides)

        payload: dict[str, Any] = {
            "iss": PINNED_CF_ISSUER,
            "aud": [TEST_AUD],
            "sub": "user-uuid-founder-001",
            "email": "operator@example.com",
            "iat": FIXED_NOW - 60,
            "nbf": FIXED_NOW - 60,
            "exp": FIXED_NOW + 3600,
        }
        if payload_overrides:
            payload.update(payload_overrides)
        for claim in omit_claims:
            payload.pop(claim, None)

        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig_b64 = _b64url_encode(self.sign_rs256(signing_input))
        return f"{header_b64}.{payload_b64}.{sig_b64}"


KEY_1 = _TestRsaKeyPair.from_primes("cf-key-2026-q4-primary", _TEST_PRIME_P, _TEST_PRIME_Q)
KEY_2_ROTATED = _TestRsaKeyPair.from_primes("cf-key-2026-q4-rotated", _TEST_PRIME_P, _TEST_PRIME_R)
ATTACKER_KEY = _TestRsaKeyPair.from_primes("cf-key-2026-q4-primary", _TEST_PRIME_Q, _TEST_PRIME_R)


def _make_verifier(
    *,
    enabled: bool = True,
    aud: str = TEST_AUD,
    jwks_keys: list[dict[str, Any]] | None = None,
    now: float = FIXED_NOW,
) -> CloudflareAccessVerifier:
    cfg = CloudflareAccessConfig(
        enabled=enabled,
        team_domain=PINNED_CF_TEAM_DOMAIN,
        issuer=PINNED_CF_ISSUER,
        jwks_url=PINNED_CF_JWKS_URL,
        application_aud=aud,
        clock_skew_seconds=15,
    )
    keys = jwks_keys if jwks_keys is not None else [KEY_1.to_jwk()]
    cache = CloudflareJwksCache(
        PINNED_CF_JWKS_URL,
        fetcher=lambda _url: {"keys": keys},
        monotonic_clock=lambda: 1000.0,
    )
    return CloudflareAccessVerifier(cfg, jwks_cache=cache, clock=lambda: now)


def test_valid_cloudflare_access_jwt_succeeds() -> None:
    verifier = _make_verifier()
    token = KEY_1.mint_jwt()
    identity = verifier.verify_jwt(token)
    assert identity.sub == "user-uuid-founder-001"
    assert identity.email == "operator@example.com"
    assert identity.iss == PINNED_CF_ISSUER
    assert identity.aud == TEST_AUD
    assert identity.kid == KEY_1.kid

    # String `aud` format is also accepted when exact match
    token_str_aud = KEY_1.mint_jwt(payload_overrides={"aud": TEST_AUD})
    assert verifier.verify_jwt(token_str_aud).aud == TEST_AUD


@pytest.mark.parametrize(
    ("bad_token", "expected_code"),
    [
        ("", "missing_jwt"),
        ("   ", "invalid_jwt_length"),
        ("onlyonepart", "malformed_jwt"),
        ("two.parts", "malformed_jwt"),
        ("four.parts.here.now", "malformed_jwt"),
        ("has space.in.token", "malformed_jwt"),
        ("!!!.payload.sig", "invalid_header_encoding"),
        (
            f"{_b64url_encode(b'not-json')}.{_b64url_encode(b'{}')}.{_b64url_encode(b'sig')}",
            "invalid_header_json",
        ),
    ],
)
def test_missing_or_malformed_jwts_are_rejected(bad_token: str, expected_code: str) -> None:
    verifier = _make_verifier()
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(bad_token)
    assert exc_info.value.code == expected_code


def test_duplicate_json_keys_in_header_or_payload_rejected() -> None:
    verifier = _make_verifier()

    # Duplicate key in header: {"alg":"RS256","alg":"RS256",...}
    dup_header_raw = b'{"alg":"RS256","alg":"RS256","kid":"cf-key-2026-q4-primary","typ":"JWT"}'
    dup_header_b64 = _b64url_encode(dup_header_raw)
    valid_payload_b64 = _b64url_encode(
        json.dumps(
            {
                "iss": PINNED_CF_ISSUER,
                "aud": [TEST_AUD],
                "sub": "user-uuid-001",
                "iat": FIXED_NOW - 60,
                "nbf": FIXED_NOW - 60,
                "exp": FIXED_NOW + 3600,
            }
        ).encode("utf-8")
    )
    sig_b64 = _b64url_encode(KEY_1.sign_rs256(f"{dup_header_b64}.{valid_payload_b64}".encode("ascii")))
    dup_header_token = f"{dup_header_b64}.{valid_payload_b64}.{sig_b64}"
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(dup_header_token)
    assert exc_info.value.code == "duplicate_json_key"

    # Duplicate key in payload: {"iss":..., "iss":...}
    valid_header_b64 = _b64url_encode(
        json.dumps({"alg": "RS256", "kid": KEY_1.kid, "typ": "JWT"}).encode("utf-8")
    )
    dup_payload_raw = (
        b'{"iss":"' + PINNED_CF_ISSUER.encode("ascii") + b'",'
        b'"iss":"' + PINNED_CF_ISSUER.encode("ascii") + b'",'
        b'"aud":["' + TEST_AUD.encode("ascii") + b'"],'
        b'"sub":"user-uuid-001",'
        b'"iat":' + str(FIXED_NOW - 60).encode("ascii") + b','
        b'"nbf":' + str(FIXED_NOW - 60).encode("ascii") + b','
        b'"exp":' + str(FIXED_NOW + 3600).encode("ascii") + b'}'
    )
    dup_payload_b64 = _b64url_encode(dup_payload_raw)
    sig2_b64 = _b64url_encode(KEY_1.sign_rs256(f"{valid_header_b64}.{dup_payload_b64}".encode("ascii")))
    dup_payload_token = f"{valid_header_b64}.{dup_payload_b64}.{sig2_b64}"
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(dup_payload_token)
    assert exc_info.value.code == "duplicate_json_key"



def test_expired_and_not_yet_valid_and_missing_temporal_claims_rejected() -> None:
    verifier = _make_verifier(now=FIXED_NOW)

    # Expired 5 minutes ago
    expired_token = KEY_1.mint_jwt(payload_overrides={"exp": FIXED_NOW - 300})
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(expired_token)
    assert exc_info.value.code == "token_expired"

    # Not yet valid (nbf 5 minutes in the future)
    future_nbf_token = KEY_1.mint_jwt(payload_overrides={"nbf": FIXED_NOW + 300})
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(future_nbf_token)
    assert exc_info.value.code == "token_not_yet_valid"

    # Missing exp
    no_exp_token = KEY_1.mint_jwt(omit_claims=("exp",))
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(no_exp_token)
    assert exc_info.value.code == "missing_or_invalid_exp"

    # Missing nbf
    no_nbf_token = KEY_1.mint_jwt(omit_claims=("nbf",))
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(no_nbf_token)
    assert exc_info.value.code == "missing_or_invalid_nbf"

    # Future iat
    future_iat_token = KEY_1.mint_jwt(payload_overrides={"iat": FIXED_NOW + 300})
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(future_iat_token)
    assert exc_info.value.code == "future_iat"


def test_forged_signature_and_tampered_payload_rejected() -> None:
    verifier = _make_verifier()

    # Signed by attacker RSA key claiming KEY_1's kid
    forged_token = ATTACKER_KEY.mint_jwt()
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(forged_token)
    assert exc_info.value.code == "invalid_signature"

    # Valid signature from KEY_1, but payload tampered after signing
    valid_token = KEY_1.mint_jwt()
    h_b64, _p_b64, s_b64 = valid_token.split(".")
    tampered_payload = _b64url_encode(
        json.dumps(
            {
                "iss": PINNED_CF_ISSUER,
                "aud": [TEST_AUD],
                "sub": "attacker-escalated",
                "email": "attacker@evil.example",
                "iat": FIXED_NOW - 60,
                "nbf": FIXED_NOW - 60,
                "exp": FIXED_NOW + 3600,
            }
        ).encode("utf-8")
    )
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(f"{h_b64}.{tampered_payload}.{s_b64}")
    assert exc_info.value.code == "invalid_signature"


@pytest.mark.parametrize(
    ("header_override", "expected_code"),
    [
        ({"alg": "none"}, "unsupported_alg"),
        ({"alg": "HS256"}, "unsupported_alg"),
        ({"alg": "RS384"}, "unsupported_alg"),
        ({"jwk": {"kty": "RSA"}}, "forbidden_header_parameter"),
        ({"jku": "https://attacker.example/jwks.json"}, "forbidden_header_parameter"),
        ({"x5u": "https://attacker.example/cert.pem"}, "forbidden_header_parameter"),
        ({"x5c": ["MIIB"]}, "forbidden_header_parameter"),
        ({"kid": ""}, "invalid_kid"),
        ({"kid": "../../etc/passwd"}, "invalid_kid"),
    ],
)
def test_wrong_algorithm_and_header_key_injection_rejected(
    header_override: dict[str, Any],
    expected_code: str,
) -> None:
    verifier = _make_verifier()
    token = KEY_1.mint_jwt(header_overrides=header_override)
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(token)
    assert exc_info.value.code == expected_code


def test_wrong_audience_wrong_issuer_and_placeholder_aud_rejected() -> None:
    verifier = _make_verifier()

    wrong_aud_token = KEY_1.mint_jwt(payload_overrides={"aud": ["00" * 32]})
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(wrong_aud_token)
    assert exc_info.value.code == "invalid_aud"

    wrong_iss_token = KEY_1.mint_jwt(payload_overrides={"iss": "https://other-team.cloudflareaccess.com"})
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(wrong_iss_token)
    assert exc_info.value.code == "invalid_iss"

    trailing_slash_iss_token = KEY_1.mint_jwt(payload_overrides={"iss": f"{PINNED_CF_ISSUER}/"})
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(trailing_slash_iss_token)
    assert exc_info.value.code == "invalid_iss"

    # Placeholder AUD in service config fails closed even for a signed token
    placeholder_verifier = _make_verifier(aud="CHANGE_ME_CLOUDFLARE_ACCESS_APPLICATION_AUD_64_HEX")
    with pytest.raises(CloudflareAccessError) as exc_info:
        placeholder_verifier.verify_jwt(KEY_1.mint_jwt())
    assert exc_info.value.code == "unconfigured_aud"


def test_pinned_cloudflare_endpoint_validation_blocks_ssrf_and_untrusted_teams() -> None:
    validate_cloudflare_access_endpoints(
        PINNED_CF_TEAM_DOMAIN,
        PINNED_CF_ISSUER,
        PINNED_CF_JWKS_URL,
        allowed_team_domains=(PINNED_CF_TEAM_DOMAIN,),
    )

    for bad_team, bad_iss, bad_jwks, expected_code in [
        ("other-team", "https://other-team.cloudflareaccess.com", "https://other-team.cloudflareaccess.com/cdn-cgi/access/certs", "untrusted_team_domain"),
        (PINNED_CF_TEAM_DOMAIN, "http://acme-demo-team.cloudflareaccess.com", PINNED_CF_JWKS_URL, "invalid_issuer_config"),
        (PINNED_CF_TEAM_DOMAIN, PINNED_CF_ISSUER, "http://acme-demo-team.cloudflareaccess.com/cdn-cgi/access/certs", "invalid_jwks_url_config"),
        (PINNED_CF_TEAM_DOMAIN, PINNED_CF_ISSUER, "https://127.0.0.1:8400/cdn-cgi/access/certs", "invalid_jwks_url_config"),
        (PINNED_CF_TEAM_DOMAIN, PINNED_CF_ISSUER, f"{PINNED_CF_JWKS_URL}?redirect=http://internal", "invalid_jwks_url_config"),
        (PINNED_CF_TEAM_DOMAIN, PINNED_CF_ISSUER, "https://acme-demo-team.cloudflareaccess.com:8443/cdn-cgi/access/certs", "invalid_jwks_url_config"),
    ]:
        with pytest.raises(CloudflareAccessError) as exc_info:
            validate_cloudflare_access_endpoints(bad_team, bad_iss, bad_jwks, allowed_team_domains=(PINNED_CF_TEAM_DOMAIN,))
        assert exc_info.value.code == expected_code


def test_weak_rsa_jwk_parameters_rejected() -> None:
    valid_jwk = KEY_1.to_jwk()
    assert RsaJwkPublicKey.from_jwk_dict(valid_jwk).modulus_bytes == 256

    # Reject 1024-bit RSA key (< 2048 bits)
    short_jwk = {**valid_jwk, "n": _int_to_b64url(_TEST_PRIME_P)}
    with pytest.raises(CloudflareAccessError) as exc_info:
        RsaJwkPublicKey.from_jwk_dict(short_jwk)
    assert exc_info.value.code == "invalid_jwk_key_size"

    # Reject small public exponent e=3
    weak_e_jwk = {**valid_jwk, "e": _int_to_b64url(3)}
    with pytest.raises(CloudflareAccessError) as exc_info:
        RsaJwkPublicKey.from_jwk_dict(weak_e_jwk)
    assert exc_info.value.code == "invalid_jwk_exponent"


def test_jwks_caching_key_rotation_refresh_and_fail_closed_outage() -> None:
    mono_now = [100.0]
    fetch_count = [0]
    current_jwks_keys = [[KEY_1.to_jwk()]]
    should_fail_fetch = [False]

    def fake_fetcher(url: str) -> dict[str, Any]:
        assert url == PINNED_CF_JWKS_URL
        fetch_count[0] += 1
        if should_fail_fetch[0]:
            raise CloudflareAccessError("jwks_fetch_failed", "Simulated network timeout")
        return {"keys": current_jwks_keys[0]}

    cache = CloudflareJwksCache(
        PINNED_CF_JWKS_URL,
        cache_ttl_seconds=300.0,
        min_refresh_interval_seconds=10.0,
        fetcher=fake_fetcher,
        monotonic_clock=lambda: mono_now[0],
    )
    cfg = CloudflareAccessConfig(
        enabled=True,
        team_domain=PINNED_CF_TEAM_DOMAIN,
        issuer=PINNED_CF_ISSUER,
        jwks_url=PINNED_CF_JWKS_URL,
        application_aud=TEST_AUD,
        allowed_team_domains=(PINNED_CF_TEAM_DOMAIN,),
    )
    verifier = CloudflareAccessVerifier(cfg, jwks_cache=cache, clock=lambda: FIXED_NOW)

    # 1. First verification populates cache (fetch_count == 1)
    token_1 = KEY_1.mint_jwt()
    assert verifier.verify_jwt(token_1).kid == KEY_1.kid
    assert fetch_count[0] == 1

    # 2. Second verification uses warm cache without network fetch (fetch_count still 1)
    mono_now[0] = 105.0
    assert verifier.verify_jwt(token_1).kid == KEY_1.kid
    assert fetch_count[0] == 1

    # 3. Unknown kid within 10s cooldown window does NOT trigger a network fetch and fails closed
    token_2 = KEY_2_ROTATED.mint_jwt()
    current_jwks_keys[0] = [KEY_1.to_jwk(), KEY_2_ROTATED.to_jwk()]
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(token_2)
    assert exc_info.value.code == "unknown_kid"
    assert fetch_count[0] == 1

    # 4. After cooldown window (>= 10s), unknown kid triggers JWKS rotation refresh and succeeds!
    mono_now[0] = 115.0
    assert verifier.verify_jwt(token_2).kid == KEY_2_ROTATED.kid
    assert fetch_count[0] == 2

    # 5. Once cache TTL expires (mono_now > 115 + 300) and JWKS endpoint is unreachable, fail closed!
    mono_now[0] = 500.0
    should_fail_fetch[0] = True
    with pytest.raises(CloudflareAccessError) as exc_info:
        verifier.verify_jwt(token_2)
    assert exc_info.value.code == "jwks_fetch_failed"


@dataclass(frozen=True)
class _AsgiResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


def _asgi_request(
    asgi_app: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> _AsgiResponse:
    """Execute an ASGI HTTP request in-memory without spawning threads or socket.socketpair()."""
    raw_body = b""
    req_headers: list[tuple[bytes, bytes]] = []
    if headers:
        for k, v in headers.items():
            req_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    if json_body is not None:
        raw_body = json.dumps(json_body).encode("utf-8")
        req_headers.append((b"content-type", b"application/json"))
        req_headers.append((b"content-length", str(len(raw_body)).encode("ascii")))

    from contextlib import AsyncExitStack

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": req_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("collector", 8400),
        "app": collector_app,
        "router": collector_app.router,
        "fastapi_middleware_astack": AsyncExitStack(),
    }

    received = False
    sent_events: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent_events.append(message)

    import fastapi.dependencies.utils as fa_dep_utils
    import fastapi.routing as fa_routing

    orig_dep_tp = fa_dep_utils.run_in_threadpool
    orig_route_tp = fa_routing.run_in_threadpool

    async def _inline_run_in_threadpool(func: Any, *args: Any, **kwargs: Any) -> Any:
        return func(*args, **kwargs)

    fa_dep_utils.run_in_threadpool = _inline_run_in_threadpool
    fa_routing.run_in_threadpool = _inline_run_in_threadpool
    coro = asgi_app(scope, receive, send)
    try:
        while True:
            coro.send(None)
    except StopIteration:
        pass
    finally:
        coro.close()
        fa_dep_utils.run_in_threadpool = orig_dep_tp
        fa_routing.run_in_threadpool = orig_route_tp

    status_code = 500
    resp_headers: dict[str, str] = {}
    body_chunks: list[bytes] = []
    for ev in sent_events:
        if ev["type"] == "http.response.start":
            status_code = int(ev["status"])
            for hk, hv in ev.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif ev["type"] == "http.response.body":
            body_chunks.append(ev.get("body", b""))

    return _AsgiResponse(
        status_code=status_code,
        headers=resp_headers,
        body=b"".join(body_chunks),
    )


def test_collector_internal_auth_endpoint_and_authorization_boundaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `/internal/auth/access` supports both Bearer and Cloudflare Access JWTs, never trusts
    unsigned headers, and never allows browser JWTs to bypass collector or internal service tokens.
    """
    collector_secret = "collector_secret_" + ("ab" * 24)
    monkeypatch.setenv("COLLECTOR_SHARED_TOKEN", collector_secret)
    spool = SqliteSpool(str(tmp_path / "collector.db"), max_pending_events=100)

    class _NoopTransport:
        async def deliver(self, _event: object) -> None:
            return None

    forwarder = CollectorForwarder(spool, _NoopTransport(), max_attempts=2)
    settings = CollectorSettings(
        upstream_api_url="http://normalizer:8500",
        shared_token=collector_secret,
        spool_path=str(tmp_path / "collector.db"),
    )
    verifier = _make_verifier()

    collector_app.dependency_overrides[get_settings] = lambda: settings
    collector_app.dependency_overrides[get_spool] = lambda: spool
    collector_app.dependency_overrides[get_forwarder] = lambda: forwarder
    collector_app.dependency_overrides[get_access_verifier] = lambda: verifier
    collector_app.dependency_overrides[get_operator_bearer_token] = lambda: TEST_OPERATOR_TOKEN

    try:
        valid_jwt = KEY_1.mint_jwt()

        # 1. Valid Cloudflare Access JWT -> 204 No Content
        r_jwt = _asgi_request(
            collector_app.router,
            "GET",
            "/internal/auth/access",
            headers={"Cf-Access-Jwt-Assertion": valid_jwt},
        )
        assert r_jwt.status_code == 204
        assert r_jwt.headers.get("x-agentbb-auth-mode") == "cloudflare_access"
        assert r_jwt.headers.get("cache-control") == "no-store"

        # 2. Valid Operator Bearer token -> 204 No Content
        r_bearer = _asgi_request(
            collector_app.router,
            "GET",
            "/internal/auth/access",
            headers={"Authorization": f"Bearer {TEST_OPERATOR_TOKEN}"},
        )
        assert r_bearer.status_code == 204
        assert r_bearer.headers.get("x-agentbb-auth-mode") == "bearer"

        # 3. Invalid Operator Bearer token -> 401 Unauthorized
        r_bad_bearer = _asgi_request(
            collector_app.router,
            "GET",
            "/internal/auth/access",
            headers={"Authorization": "Bearer wrong_operator_token"},
        )
        assert r_bad_bearer.status_code == 401
        assert r_bad_bearer.json()["detail"]["reason"] == "invalid_bearer_token"

        # 4. Unsigned identity headers without JWT -> 401 Unauthorized
        r_unsigned = _asgi_request(
            collector_app.router,
            "GET",
            "/internal/auth/access",
            headers={
                "Cf-Access-Authenticated-User-Email": "operator@example.com",
                "Cf-Access-Authenticated-User-Id": "user-uuid-founder-001",
            },
        )
        assert r_unsigned.status_code == 401
        assert r_unsigned.json()["detail"]["reason"] == "missing_credentials"

        # 5. Browser JWT MUST NOT grant access to protected collector ingest/admin endpoints
        valid_event_body = {
            "schema_version": "0.1",
            "event_id": "evt_cf_boundary_test_001",
            "event_type": "task.created",
            "timestamp": "2026-11-12T10:00:00Z",
            "execution": {"run_id": "run_boundary_001", "task_id": "task_boundary_001"},
            "actor": {
                "agent_definition_id": "finance_agent",
                "agent_instance_id": "finance_agent_01",
                "human_principal_id": "employee-alice",
            },
            "intent": {
                "goal_id": "goal_001",
                "goal_class": "invoice_analysis",
                "declared_action_class": "read_financial_data",
            },
            "evidence": {
                "source": "boundary_test",
                "evidence_class": "DIRECT",
                "confidence": 1.0,
                "integrity": "verified",
                "content_stored": False,
            },
        }
        for method, path, body in [
            ("GET", "/v1/collector/stats", None),
            ("POST", "/v1/collector/flush", None),
            ("POST", "/v1/events", valid_event_body),
        ]:
            with pytest.raises(HTTPException) as route_exc:
                _asgi_request(
                    collector_app.router,
                    method,
                    path,
                    headers={
                        "Cf-Access-Jwt-Assertion": valid_jwt,
                        "Authorization": f"Bearer {TEST_OPERATOR_TOKEN}",
                    },
                    json_body=body,
                )
            assert route_exc.value.status_code == 401, f"Expected 401 on {method} {path}, got {route_exc.value.status_code}"
            assert route_exc.value.detail == {"error": "collector_auth_failed"}

        # Also verify `require_token` dependency directly rejects missing X-AgentBB-Collector-Token
        with pytest.raises(HTTPException) as exc_info:
            require_token(x_agentbb_collector_token=None, settings=settings)
        assert exc_info.value.status_code == 401
    finally:
        collector_app.dependency_overrides.clear()


def test_browser_jwt_never_bypasses_internal_service_auth_middleware(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `InternalServiceAuthMiddleware` rejects browser JWTs and operator Bearer tokens."""
    from starlette.requests import Request

    monkeypatch.setenv("ABB_TENANT_ID", "tenant_prod_" + ("11" * 24))
    monkeypatch.setenv("ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD", "svc_tok_" + ("22" * 24))

    protected_api = FastAPI()
    middleware = InternalServiceAuthMiddleware(
        protected_api,
        expected_token="svc_tok_" + ("22" * 24),
        protected_prefixes=("/v1/",),
    )

    valid_jwt = KEY_1.mint_jwt()
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": "/v1/events",
        "raw_path": b"/v1/events",
        "query_string": b"",
        "headers": [
            (b"cf-access-jwt-assertion", valid_jwt.encode("latin-1")),
            (b"cf-access-authenticated-user-email", b"operator@example.com"),
            (b"authorization", f"Bearer {TEST_OPERATOR_TOKEN}".encode("latin-1")),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("api", 8000),
    }

    async def _should_never_be_called(_req: Request) -> Any:
        raise AssertionError("Downstream handler must not be invoked without X-AgentBB-Service-Token")

    coro = middleware.dispatch(Request(scope), _should_never_be_called)
    try:
        coro.send(None)
    except StopIteration as stop:
        resp = stop.value
    finally:
        coro.close()

    assert resp.status_code == 401
    assert json.loads(resp.body.decode("utf-8"))["detail"]["error"] == "invalid_internal_service_token"


