"""Cloudflare Access JWT verification and hybrid ingress authentication for Agent Black Box.

Security invariants enforced by this module:
1. Cryptographic verification of `Cf-Access-Jwt-Assertion` using RFC 8017 §8.2.2
   RSASSA-PKCS1-v1_5 with SHA-256 (`RS256`) against Cloudflare's rotating JWKS.
2. Strict algorithm pinning: only `RS256` is accepted (`none`, `HS256`, and embedded
   key headers `jwk`, `jku`, `x5u`, `x5c` are unconditionally rejected).
3. Pinned issuer and JWKS endpoint:
   - Team domain: configured via `ABB_CF_ACCESS_TEAM_DOMAIN`
   - Issuer: `https://<team-domain>.cloudflareaccess.com`
   - JWKS URL: `https://<team-domain>.cloudflareaccess.com/cdn-cgi/access/certs`
   - HTTPS-only with HTTP redirects disabled and response size bounded.
4. Strict claims validation: `iss`, `aud` (rejected if placeholder/empty), `exp`,
   `nbf` (both required), and `iat` (if present).
5. Safe JWKS caching with bounded TTL, rate-limited rotation refresh on unknown `kid`,
   and fail-closed rejection on network, parse, or key-lookup failure.
6. Preserves existing constant-time `Authorization: Bearer <ABB_STAGING_OPERATOR_TOKEN>`
   authentication for operator CLI/API verification scripts.
7. Never trusts unsigned identity headers (`Cf-Access-Authenticated-User-Email`, etc.)
   and never substitutes or bypasses `X-AgentBB-Collector-Token` or internal
   `X-AgentBB-Service-Token` headers.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Mapping

PINNED_CF_TEAM_DOMAIN = ""
PINNED_CF_ISSUER = ""
PINNED_CF_JWKS_URL = ""

MAX_JWT_LENGTH = 8192
MAX_JWKS_RESPONSE_BYTES = 65536
MAX_KID_LENGTH = 128
MAX_TOKEN_LIFETIME_SECONDS = 86400 * 31  # 31 days sanity ceiling
MIN_RSA_MODULUS_BYTES = 256  # >= 2048-bit RSA required
MAX_RSA_MODULUS_BYTES = 1024  # <= 8192-bit RSA sanity ceiling
MIN_RSA_EXPONENT = 65537

# RFC 8017 §9.2 DER-encoded DigestInfo prefix for SHA-256:
# SEQUENCE { SEQUENCE { OID sha256 (2.16.840.1.101.3.4.2.1), NULL }, OCTET STRING (32 bytes) }
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

_TEAM_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_KID_RE = re.compile(r"^[A-Za-z0-9_.\-:]{1,128}$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_FORBIDDEN_JWT_HEADER_KEYS = frozenset({"jwk", "jku", "x5u", "x5c", "crit"})
_PLACEHOLDER_MARKERS = ("change_me", "placeholder", "example", "your_", "unset", "todo")


class CloudflareAccessError(ValueError):
    """Raised when a Cloudflare Access JWT or JWKS fails validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _is_placeholder_or_weak(value: str | None, *, min_len: int = 32) -> bool:
    if not value:
        return True
    cleaned = value.strip()
    if len(cleaned) < min_len:
        return True
    lower = cleaned.lower()
    return any(marker in lower for marker in _PLACEHOLDER_MARKERS)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    res: dict[str, object] = {}
    for k, v in pairs:
        if k in res:
            raise CloudflareAccessError("duplicate_json_key", f"Duplicate key {k!r} in JSON object")
        res[k] = v
    return res


def _strict_json_loads(data: bytes, *, field_name: str) -> dict[str, object]:
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CloudflareAccessError(f"invalid_{field_name}_json", f"JWT {field_name} is not valid UTF-8") from exc
    try:
        parsed = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
    except CloudflareAccessError:
        raise
    except json.JSONDecodeError as exc:
        raise CloudflareAccessError(f"invalid_{field_name}_json", f"JWT {field_name} is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise CloudflareAccessError(f"invalid_{field_name}_type", f"JWT {field_name} must be a JSON object")
    return parsed


def _b64url_decode_strict(segment: str, *, field_name: str) -> bytes:
    if not segment or not isinstance(segment, str) or not _BASE64URL_RE.match(segment):
        raise CloudflareAccessError(f"invalid_{field_name}_encoding", f"Invalid base64url characters in {field_name}")
    rem = len(segment) % 4
    if rem == 1:
        raise CloudflareAccessError(f"invalid_{field_name}_encoding", f"Invalid base64url length in {field_name}")
    padded = segment + ("=" * ((4 - rem) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise CloudflareAccessError(f"invalid_{field_name}_encoding", f"Malformed base64url in {field_name}") from exc
    # Verify canonical encoding (reject non-zero trailing pad bits)
    reencoded = base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=")
    if not hmac.compare_digest(reencoded, segment):
        raise CloudflareAccessError(
            f"non_canonical_{field_name}_encoding",
            f"Non-canonical base64url encoding in {field_name}",
        )
    return decoded


def validate_cloudflare_access_endpoints(
    team_domain: str,
    issuer: str,
    jwks_url: str,
    *,
    allowed_team_domains: tuple[str, ...] | None = None,
) -> None:
    """Validate that team domain, issuer, and JWKS URL are pinned to Cloudflare Access over HTTPS."""
    cleaned_team = (team_domain or "").strip()
    if not _TEAM_DOMAIN_RE.match(cleaned_team):
        raise CloudflareAccessError("invalid_team_domain", "Invalid Cloudflare Access team domain format")
    if allowed_team_domains and cleaned_team not in allowed_team_domains:
        raise CloudflareAccessError(
            "untrusted_team_domain",
            f"Cloudflare team domain {cleaned_team!r} is not in allowed team domains",
        )

    expected_host = f"{cleaned_team}.cloudflareaccess.com"
    expected_issuer = f"https://{expected_host}"
    expected_jwks_url = f"https://{expected_host}/cdn-cgi/access/certs"

    if (issuer or "").strip() != expected_issuer:
        raise CloudflareAccessError(
            "invalid_issuer_config",
            f"Configured issuer must match {expected_issuer!r}",
        )

    parsed_jwks = urllib.parse.urlsplit((jwks_url or "").strip())
    if (
        parsed_jwks.scheme != "https"
        or parsed_jwks.netloc != expected_host
        or parsed_jwks.hostname != expected_host
        or parsed_jwks.port is not None
        or parsed_jwks.username is not None
        or parsed_jwks.password is not None
        or parsed_jwks.path != "/cdn-cgi/access/certs"
        or parsed_jwks.query != ""
        or parsed_jwks.fragment != ""
        or (jwks_url or "").strip() != expected_jwks_url
    ):
        raise CloudflareAccessError(
            "invalid_jwks_url_config",
            f"Configured JWKS URL must match {expected_jwks_url!r}",
        )


@dataclass(frozen=True)
class RsaJwkPublicKey:
    """Validated RSA public key parsed from a Cloudflare Access JWK."""

    kid: str
    n: int
    e: int
    modulus_bytes: int

    @classmethod
    def from_jwk_dict(cls, jwk: Mapping[str, object]) -> "RsaJwkPublicKey":
        if not isinstance(jwk, Mapping):
            raise CloudflareAccessError("invalid_jwk", "JWK entry must be a JSON object")
        kty = jwk.get("kty")
        if kty != "RSA":
            raise CloudflareAccessError("unsupported_jwk_kty", f"JWK kty must be RSA, got {kty!r}")
        alg = jwk.get("alg")
        if alg is not None and alg != "RS256":
            raise CloudflareAccessError("unsupported_jwk_alg", f"JWK alg must be RS256, got {alg!r}")
        use = jwk.get("use")
        if use is not None and use != "sig":
            raise CloudflareAccessError("unsupported_jwk_use", f"JWK use must be sig, got {use!r}")

        kid = jwk.get("kid")
        if not isinstance(kid, str) or not _KID_RE.match(kid):
            raise CloudflareAccessError("invalid_jwk_kid", "JWK kid is missing or invalid")

        n_b64 = jwk.get("n")
        e_b64 = jwk.get("e")
        if not isinstance(n_b64, str) or not isinstance(e_b64, str):
            raise CloudflareAccessError("invalid_jwk_params", "JWK n and e must be base64url strings")

        n_raw = _b64url_decode_strict(n_b64, field_name="jwk_n")
        e_raw = _b64url_decode_strict(e_b64, field_name="jwk_e")

        if len(n_raw) < MIN_RSA_MODULUS_BYTES or len(n_raw) > MAX_RSA_MODULUS_BYTES:
            raise CloudflareAccessError(
                "invalid_jwk_key_size",
                f"RSA modulus length {len(n_raw) * 8} bits is outside allowed range [2048, 8192]",
            )
        if n_raw[0] == 0 or e_raw[0] == 0:
            raise CloudflareAccessError(
                "non_minimal_jwk_integer",
                "JWK RSA integer encoding must not contain leading zero bytes (RFC 7518 §6.3.1)",
            )

        n_val = int.from_bytes(n_raw, "big")
        e_val = int.from_bytes(e_raw, "big")

        if (n_val & 1) == 0:
            raise CloudflareAccessError("invalid_jwk_modulus", "RSA modulus must be odd")
        if e_val < MIN_RSA_EXPONENT or (e_val & 1) == 0 or e_val >= n_val:
            raise CloudflareAccessError("invalid_jwk_exponent", "RSA public exponent is invalid")

        return cls(kid=kid, n=n_val, e=e_val, modulus_bytes=len(n_raw))


def get_active_rs256_crypto_backend() -> str:
    """Return the active RS256 signature verification backend ('cryptography_openssl' or 'rfc8017_stdlib_fallback')."""
    try:
        from cryptography.hazmat.primitives import hashes  # noqa: F401
        from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: F401

        return "cryptography_openssl"
    except ImportError:
        return "rfc8017_stdlib_fallback"


def verify_rs256_jwk_signature(
    public_key: RsaJwkPublicKey,
    signing_input: bytes,
    signature_bytes: bytes,
) -> bool:
    """Verify an RSASSA-PKCS1-v1_5 SHA-256 signature preferring maintained cryptography (OpenSSL)."""
    k = public_key.modulus_bytes
    if len(signature_bytes) != k:
        return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        pub = rsa.RSAPublicNumbers(public_key.e, public_key.n).public_key()
        try:
            pub.verify(signature_bytes, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return True
        except InvalidSignature:
            return False
    except ImportError:
        pass

    s = int.from_bytes(signature_bytes, "big")
    if s <= 1 or s >= public_key.n - 1:
        return False

    m = pow(s, public_key.e, public_key.n)
    em = m.to_bytes(k, "big")

    digest = hashlib.sha256(signing_input).digest()
    t = _SHA256_DIGEST_INFO_PREFIX + digest
    ps_len = k - len(t) - 3
    if ps_len < 8:
        return False

    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
    return hmac.compare_digest(em, expected_em)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject all HTTP redirects when fetching the pinned Cloudflare JWKS endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "HTTP redirects are forbidden for Cloudflare JWKS fetches",
            headers,
            fp,
        )


def fetch_cloudflare_jwks_json(
    jwks_url: str,
    *,
    timeout_seconds: float = 5.0,
) -> dict[str, object]:
    """Fetch and parse the JWKS JSON document from the pinned Cloudflare HTTPS endpoint."""
    parsed = urllib.parse.urlsplit(jwks_url)
    if parsed.scheme != "https" or not parsed.hostname or not parsed.hostname.endswith(".cloudflareaccess.com"):
        raise CloudflareAccessError("untrusted_jwks_url", "Refusing to fetch JWKS from non-Cloudflare HTTPS origin")

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.check_hostname = True
    ssl_ctx.verify_mode = ssl.CERT_REQUIRED

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_ctx),
        _NoRedirectHandler(),
    )
    req = urllib.request.Request(
        jwks_url,
        method="GET",
        headers={
            "Accept": "application/json",
            "User-Agent": "AgentBlackBox-AccessVerifier/1.0",
        },
    )
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise CloudflareAccessError("jwks_http_status", f"Unexpected JWKS HTTP status {status}")
            raw = resp.read(MAX_JWKS_RESPONSE_BYTES + 1)
    except CloudflareAccessError:
        raise
    except Exception as exc:
        raise CloudflareAccessError("jwks_fetch_failed", f"Failed to fetch Cloudflare JWKS: {exc}") from exc

    if len(raw) > MAX_JWKS_RESPONSE_BYTES:
        raise CloudflareAccessError("jwks_response_too_large", "Cloudflare JWKS response exceeded size limit")

    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CloudflareAccessError("jwks_invalid_json", "Cloudflare JWKS response is not valid JSON") from exc
    except CloudflareAccessError as exc:
        raise CloudflareAccessError("jwks_duplicate_json_key", exc.message) from exc

    if not isinstance(doc, dict):
        raise CloudflareAccessError("jwks_invalid_root", "Cloudflare JWKS root must be a JSON object")
    return doc


def parse_jwks_document(doc: Mapping[str, object]) -> dict[str, RsaJwkPublicKey]:
    """Extract validated RS256 public keys from a JWKS document."""
    raw_keys = doc.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise CloudflareAccessError("jwks_missing_keys", "JWKS document contains no keys list")

    parsed_keys: dict[str, RsaJwkPublicKey] = {}
    for entry in raw_keys:
        if not isinstance(entry, Mapping):
            continue
        if entry.get("kty") != "RSA":
            continue
        alg = entry.get("alg")
        if alg is not None and alg != "RS256":
            continue
        key = RsaJwkPublicKey.from_jwk_dict(entry)
        if key.kid in parsed_keys:
            raise CloudflareAccessError("jwks_duplicate_kid", f"Duplicate kid {key.kid!r} in JWKS document")
        parsed_keys[key.kid] = key

    if not parsed_keys:
        raise CloudflareAccessError("jwks_no_usable_rsa_keys", "JWKS document contained no valid RS256 keys")
    return parsed_keys


class CloudflareJwksCache:
    """Thread-safe JWKS key cache with TTL, rotation refresh cooldown, and fail-closed lookup."""

    def __init__(
        self,
        jwks_url: str = PINNED_CF_JWKS_URL,
        *,
        cache_ttl_seconds: float = 300.0,
        min_refresh_interval_seconds: float = 10.0,
        fetcher: Callable[[str], Mapping[str, object]] | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if cache_ttl_seconds <= 0:
            raise ValueError("cache_ttl_seconds must be positive")
        if min_refresh_interval_seconds < 0:
            raise ValueError("min_refresh_interval_seconds cannot be negative")
        self._jwks_url = jwks_url
        self._cache_ttl_seconds = float(cache_ttl_seconds)
        self._min_refresh_interval_seconds = float(min_refresh_interval_seconds)
        self._fetcher = fetcher or (lambda url: fetch_cloudflare_jwks_json(url))
        self._monotonic = monotonic_clock
        self._lock = threading.Lock()
        self._keys: dict[str, RsaJwkPublicKey] = {}
        self._last_fetch_mono: float | None = None
        self._expires_at_mono: float = 0.0

    def _refresh_locked(self, now_mono: float) -> None:
        doc = self._fetcher(self._jwks_url)
        new_keys = parse_jwks_document(doc)
        self._keys = new_keys
        self._last_fetch_mono = now_mono
        self._expires_at_mono = now_mono + self._cache_ttl_seconds

    def get_key(self, kid: str) -> RsaJwkPublicKey:
        if not isinstance(kid, str) or not _KID_RE.match(kid):
            raise CloudflareAccessError("invalid_kid", "JWT header kid is missing or invalid")

        with self._lock:
            now_mono = self._monotonic()
            cache_valid = bool(self._keys) and (now_mono < self._expires_at_mono)

            if cache_valid and kid in self._keys:
                return self._keys[kid]

            if not cache_valid:
                # Cache is empty or expired: must refresh now or fail closed.
                self._refresh_locked(now_mono)
                if kid in self._keys:
                    return self._keys[kid]
                raise CloudflareAccessError("unknown_kid", f"JWT kid {kid!r} not found in refreshed JWKS")

            # Cache is valid, but `kid` is not present (potential Cloudflare key rotation).
            can_rotate_refresh = (
                self._last_fetch_mono is None
                or (now_mono - self._last_fetch_mono) >= self._min_refresh_interval_seconds
            )
            if can_rotate_refresh:
                self._refresh_locked(now_mono)
                if kid in self._keys:
                    return self._keys[kid]

            raise CloudflareAccessError("unknown_kid", f"JWT kid {kid!r} not found in Cloudflare JWKS")


@dataclass(frozen=True)
class VerifiedAccessIdentity:
    """Verified identity claims extracted ONLY from a cryptographically verified Access JWT."""

    sub: str
    email: str | None
    iss: str
    aud: str
    kid: str
    exp: int
    nbf: int
    iat: int | None


@dataclass(frozen=True)
class CloudflareAccessConfig:
    """Configuration for Cloudflare Access browser authentication."""

    enabled: bool = False
    team_domain: str = PINNED_CF_TEAM_DOMAIN
    issuer: str = PINNED_CF_ISSUER
    jwks_url: str = PINNED_CF_JWKS_URL
    application_aud: str = ""
    clock_skew_seconds: int = 15
    cache_ttl_seconds: float = 300.0
    min_refresh_interval_seconds: float = 10.0
    allowed_team_domains: tuple[str, ...] | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "CloudflareAccessConfig":
        source = env if env is not None else os.environ
        enabled_raw = source.get("ABB_CF_ACCESS_ENABLED", "false").strip().lower()
        enabled = enabled_raw in {"1", "true", "yes", "on"}
        team_domain = source.get("ABB_CF_ACCESS_TEAM_DOMAIN", "").strip()
        default_issuer = f"https://{team_domain}.cloudflareaccess.com" if team_domain else ""
        default_jwks = f"{default_issuer}/cdn-cgi/access/certs" if default_issuer else ""
        issuer = source.get("ABB_CF_ACCESS_ISSUER", default_issuer).strip()
        jwks_url = source.get("ABB_CF_ACCESS_JWKS_URL", default_jwks).strip()
        application_aud = source.get("ABB_CF_ACCESS_AUD", "").strip()
        skew_raw = source.get("ABB_CF_ACCESS_CLOCK_SKEW_SECONDS", "15").strip()
        try:
            clock_skew = max(0, min(60, int(skew_raw)))
        except ValueError:
            clock_skew = 15
        allowed = (team_domain,) if team_domain else ()
        return cls(
            enabled=enabled,
            team_domain=team_domain,
            issuer=issuer,
            jwks_url=jwks_url,
            application_aud=application_aud,
            clock_skew_seconds=clock_skew,
            allowed_team_domains=allowed,
        )

    def validate_ready(self) -> None:
        validate_cloudflare_access_endpoints(
            self.team_domain,
            self.issuer,
            self.jwks_url,
            allowed_team_domains=self.allowed_team_domains,
        )
        if _is_placeholder_or_weak(self.application_aud, min_len=32):
            raise CloudflareAccessError(
                "unconfigured_aud",
                "ABB_CF_ACCESS_AUD is missing, too short, or still set to a placeholder value",
            )


def _is_finite_number(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _aud_matches(claim_aud: object, expected_aud: str) -> bool:
    if isinstance(claim_aud, str):
        return bool(claim_aud) and hmac.compare_digest(claim_aud, expected_aud)
    if isinstance(claim_aud, list) and claim_aud and len(claim_aud) <= 16:
        if not all(isinstance(item, str) and bool(item) for item in claim_aud):
            return False
        matched = False
        for item in claim_aud:
            if hmac.compare_digest(item, expected_aud):
                matched = True
        return matched
    return False


class CloudflareAccessVerifier:
    """Cryptographic verifier for Cloudflare Access `Cf-Access-Jwt-Assertion` tokens."""

    def __init__(
        self,
        config: CloudflareAccessConfig,
        *,
        jwks_cache: CloudflareJwksCache | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._clock = clock
        self._jwks_cache = jwks_cache or CloudflareJwksCache(
            config.jwks_url,
            cache_ttl_seconds=config.cache_ttl_seconds,
            min_refresh_interval_seconds=config.min_refresh_interval_seconds,
        )

    @property
    def config(self) -> CloudflareAccessConfig:
        return self._config

    def verify_jwt(self, token: str | None) -> VerifiedAccessIdentity:
        """Cryptographically verify a `Cf-Access-Jwt-Assertion` token or raise `CloudflareAccessError`."""
        if not self._config.enabled:
            raise CloudflareAccessError("cloudflare_access_disabled", "Cloudflare Access JWT verification is disabled")

        self._config.validate_ready()

        if not token or not isinstance(token, str):
            raise CloudflareAccessError("missing_jwt", "Missing Cf-Access-Jwt-Assertion header")

        cleaned = token.strip()
        if not cleaned or len(cleaned) > MAX_JWT_LENGTH:
            raise CloudflareAccessError("invalid_jwt_length", "JWT is empty or exceeds maximum length")
        if any(ch.isspace() for ch in cleaned):
            raise CloudflareAccessError("malformed_jwt", "JWT must not contain whitespace")

        parts = cleaned.split(".")
        if len(parts) != 3:
            raise CloudflareAccessError("malformed_jwt", "JWT must consist of exactly 3 dot-separated segments")

        header_b64, payload_b64, signature_b64 = parts
        header_bytes = _b64url_decode_strict(header_b64, field_name="header")
        payload_bytes = _b64url_decode_strict(payload_b64, field_name="payload")
        signature_bytes = _b64url_decode_strict(signature_b64, field_name="signature")

        header = _strict_json_loads(header_bytes, field_name="header")

        for forbidden_key in _FORBIDDEN_JWT_HEADER_KEYS:
            if forbidden_key in header:
                raise CloudflareAccessError(
                    "forbidden_header_parameter",
                    f"JWT header contains forbidden parameter {forbidden_key!r}",
                )

        alg = header.get("alg")
        if alg != "RS256":
            raise CloudflareAccessError("unsupported_alg", f"JWT alg must be RS256, got {alg!r}")

        typ = header.get("typ")
        if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
            raise CloudflareAccessError("invalid_typ", f"JWT typ must be JWT, got {typ!r}")

        kid = header.get("kid")
        if not isinstance(kid, str) or not _KID_RE.match(kid):
            raise CloudflareAccessError("invalid_kid", "JWT header kid is missing or invalid")

        payload = _strict_json_loads(payload_bytes, field_name="payload")

        # Verify cryptographic signature first using the rotating JWKS public key for `kid`
        public_key = self._jwks_cache.get_key(kid)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        if not verify_rs256_jwk_signature(public_key, signing_input, signature_bytes):
            raise CloudflareAccessError("invalid_signature", "JWT RS256 cryptographic signature verification failed")

        # Verify issuer (`iss`)
        iss = payload.get("iss")
        if not isinstance(iss, str) or not hmac.compare_digest(iss, self._config.issuer):
            raise CloudflareAccessError("invalid_iss", "JWT issuer does not match pinned Cloudflare Access team issuer")

        # Verify application audience (`aud`)
        if not _aud_matches(payload.get("aud"), self._config.application_aud):
            raise CloudflareAccessError("invalid_aud", "JWT audience does not match configured ABB_CF_ACCESS_AUD")

        # Verify temporal claims (`exp`, `nbf`, `iat`)
        now = float(self._clock())
        skew = float(self._config.clock_skew_seconds)

        exp_raw = payload.get("exp")
        if not _is_finite_number(exp_raw):
            raise CloudflareAccessError("missing_or_invalid_exp", "JWT exp claim is required and must be numeric")
        exp_val = float(exp_raw)
        if now - skew >= exp_val:
            raise CloudflareAccessError("token_expired", "JWT has expired")

        nbf_raw = payload.get("nbf")
        if not _is_finite_number(nbf_raw):
            raise CloudflareAccessError("missing_or_invalid_nbf", "JWT nbf claim is required and must be numeric")
        nbf_val = float(nbf_raw)
        if now + skew < nbf_val:
            raise CloudflareAccessError("token_not_yet_valid", "JWT nbf is in the future")

        if exp_val <= nbf_val or (exp_val - nbf_val) > MAX_TOKEN_LIFETIME_SECONDS:
            raise CloudflareAccessError("invalid_token_lifetime", "JWT lifetime window (exp - nbf) is invalid")

        iat_raw = payload.get("iat")
        iat_int: int | None = None
        if iat_raw is not None:
            if not _is_finite_number(iat_raw):
                raise CloudflareAccessError("invalid_iat", "JWT iat claim must be numeric")
            iat_val = float(iat_raw)
            if iat_val > now + skew:
                raise CloudflareAccessError("future_iat", "JWT iat is in the future")
            iat_int = int(iat_val)

        sub_raw = payload.get("sub")
        email_raw = payload.get("email")
        sub = sub_raw.strip() if isinstance(sub_raw, str) and sub_raw.strip() else ""
        email = email_raw.strip() if isinstance(email_raw, str) and email_raw.strip() else None
        if not sub and not email:
            # Cloudflare Access user tokens carry sub and email; service tokens carry common_name / sub.
            common_name = payload.get("common_name")
            if isinstance(common_name, str) and common_name.strip():
                sub = common_name.strip()
            else:
                raise CloudflareAccessError("missing_subject", "JWT payload must contain a non-empty sub or email claim")

        return VerifiedAccessIdentity(
            sub=sub or (email or ""),
            email=email,
            iss=iss,
            aud=self._config.application_aud,
            kid=kid,
            exp=int(exp_val),
            nbf=int(nbf_val),
            iat=iat_int,
        )


@dataclass(frozen=True)
class IngressAuthDecision:
    """Result of evaluating an internal Nginx `auth_request` subrequest."""

    allowed: bool
    mode: str
    reason: str
    identity: VerifiedAccessIdentity | None = None


def verify_operator_bearer_header(
    authorization_header: str | None,
    expected_operator_token: str | None,
) -> bool:
    """Verify `Authorization: Bearer <ABB_STAGING_OPERATOR_TOKEN>` in constant time."""
    if _is_placeholder_or_weak(expected_operator_token, min_len=32):
        return False
    if not authorization_header or not isinstance(authorization_header, str):
        return False
    prefix = "Bearer "
    if not authorization_header.startswith(prefix):
        return False
    supplied = authorization_header[len(prefix) :].strip()
    if not supplied or any(ch.isspace() for ch in supplied):
        return False
    return hmac.compare_digest(supplied, expected_operator_token.strip())


def evaluate_ingress_auth_request(
    *,
    authorization_header: str | None,
    cf_access_jwt_header: str | None,
    operator_bearer_token: str | None,
    access_verifier: CloudflareAccessVerifier | None,
) -> IngressAuthDecision:
    """Evaluate an ingress `auth_request` subrequest.

    Order of evaluation:
    1. Valid `Authorization: Bearer <ABB_STAGING_OPERATOR_TOKEN>` (preserves CLI/API verification).
       If an `Authorization` header is explicitly supplied with an invalid Bearer token and no
       Cloudflare Access JWT header is present, reject immediately (`invalid_bearer_token`).
    2. Valid `Cf-Access-Jwt-Assertion` verified cryptographically via `CloudflareAccessVerifier`.
    3. Fail-closed (`401 Unauthorized`) for all other requests.
    """
    if verify_operator_bearer_header(authorization_header, operator_bearer_token):
        return IngressAuthDecision(
            allowed=True,
            mode="bearer",
            reason="valid_operator_bearer_token",
            identity=None,
        )

    if cf_access_jwt_header and cf_access_jwt_header.strip():
        if access_verifier is None:
            return IngressAuthDecision(
                allowed=False,
                mode="none",
                reason="cloudflare_access_verifier_unavailable",
                identity=None,
            )
        try:
            identity = access_verifier.verify_jwt(cf_access_jwt_header)
        except CloudflareAccessError as exc:
            return IngressAuthDecision(
                allowed=False,
                mode="cloudflare_access",
                reason=exc.code,
                identity=None,
            )
        return IngressAuthDecision(
            allowed=True,
            mode="cloudflare_access",
            reason="valid_cloudflare_access_jwt",
            identity=identity,
        )

    if authorization_header and authorization_header.strip():
        return IngressAuthDecision(
            allowed=False,
            mode="bearer",
            reason="invalid_bearer_token",
            identity=None,
        )

    return IngressAuthDecision(
        allowed=False,
        mode="none",
        reason="missing_credentials",
        identity=None,
    )

