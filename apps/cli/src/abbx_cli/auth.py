# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Safe authentication handling for ABBX CLI.

Security invariants:
- Credentials are read strictly from environment variables (`ABBX_OPERATOR_TOKEN`,
  `ABBX_BEARER_TOKEN`, `ABBX_CF_ACCESS_JWT`) or an optional OS keyring backend—never
  from CLI flags (preventing shell-history / process-table exposure) and never from config files.
- Internal service tokens (`service_dev_*`, `X-AgentBB-Service-Token`) are
  explicitly rejected to prevent reusing privileged internal identities as user credentials.
- Development operator placeholders (`operator_dev_*`) are rejected for non-loopback targets.
- Plaintext HTTP authentication to non-loopback hosts is unconditionally refused.
- Unsigned Cloudflare headers (`Cf-Access-Authenticated-User-Email`, etc.) are never sent.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import os
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass

from abbx_cli.errors import EXIT_AUTH_ERROR, AbbxError

ENV_OPERATOR_TOKEN = "ABBX_OPERATOR_TOKEN"  # noqa: S105
ENV_BEARER_TOKEN = "ABBX_BEARER_TOKEN"  # noqa: S105
ENV_CF_ACCESS_JWT = "ABBX_CF_ACCESS_JWT"  # noqa: S105
KEYRING_SERVICE = "abbx-cli"

_FORBIDDEN_INTERNAL_PREFIXES = ("service_dev_", "collector_dev", "demo_reset_")
_LOOPBACK_ONLY_DEV_PREFIXES = ("operator_dev_",)


def is_loopback_host(hostname: str | None) -> bool:
    """Return True only if hostname resolves structurally to local loopback."""
    if not hostname:
        return False
    cleaned = hostname.strip().lower().strip("[]")
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def redact_secret(value: str | None) -> str:
    """Return a non-reversible redaction marker without leaking length or prefix."""
    if not value or not value.strip():
        return "[NOT SET]"
    return "[SET (redacted)]"


def _load_from_optional_keyring(account_key: str) -> str | None:
    if importlib.util.find_spec("keyring") is None:
        return None
    try:
        import keyring  # type: ignore[import-not-found]

        secret = keyring.get_password(KEYRING_SERVICE, account_key)
        return secret.strip() if isinstance(secret, str) and secret.strip() else None
    except Exception:
        return None


def _validate_not_internal_service_secret(token: str, source_name: str) -> None:
    lowered = token.strip().lower()
    if any(lowered.startswith(prefix) for prefix in _FORBIDDEN_INTERNAL_PREFIXES):
        raise AbbxError(
            code="forbidden_internal_service_credential",
            message=(
                f"{source_name} appears to hold an internal service or development placeholder token. "
                "Privileged internal service identities must not be reused as CLI user credentials."
            ),
            exit_code=EXIT_AUTH_ERROR,
            hint="Use a dedicated ABBX_OPERATOR_TOKEN, ingress Bearer token, or Cloudflare Access JWT.",
        )


@dataclass(frozen=True)
class AuthCredentials:
    """Resolved operator credentials kept strictly in memory."""

    operator_token: str | None = None
    bearer_token: str | None = None
    cf_access_jwt: str | None = None
    operator_source: str = "none"
    bearer_source: str = "none"
    cf_jwt_source: str = "none"

    def __repr__(self) -> str:
        return (
            f"AuthCredentials(operator_token={redact_secret(self.operator_token)!r}, "
            f"bearer_token={redact_secret(self.bearer_token)!r}, "
            f"cf_access_jwt={redact_secret(self.cf_access_jwt)!r})"
        )

    @property
    def has_credentials(self) -> bool:
        return bool(self.operator_token or self.bearer_token or self.cf_access_jwt)

    def redacted_summary(self) -> dict[str, str]:
        return {
            "operator_token": redact_secret(self.operator_token),
            "operator_source": self.operator_source,
            "bearer_token": redact_secret(self.bearer_token),
            "bearer_source": self.bearer_source,
            "cf_access_jwt": redact_secret(self.cf_access_jwt),
            "cf_jwt_source": self.cf_jwt_source,
        }

    def build_headers(self, target_url: str) -> dict[str, str]:
        """Construct outbound auth headers after enforcing transport security."""
        if not self.has_credentials:
            return {}

        parsed = urllib.parse.urlsplit(target_url)
        scheme = parsed.scheme.lower()
        loopback = is_loopback_host(parsed.hostname)
        if scheme != "https" and not loopback:
            raise AbbxError(
                code="insecure_remote_auth_transport",
                message="Refusing to transmit authentication credentials over plaintext HTTP to a remote host.",
                exit_code=EXIT_AUTH_ERROR,
                hint="Configure an https:// base_url or tunnel to 127.0.0.1 over SSH.",
            )

        headers: dict[str, str] = {}
        if self.operator_token:
            if "\r" in self.operator_token or "\n" in self.operator_token:
                raise AbbxError(
                    code="invalid_credential_format",
                    message="Operator token contains illegal control characters.",
                    exit_code=EXIT_AUTH_ERROR,
                )
            if not loopback and any(
                self.operator_token.lower().startswith(p) for p in _LOOPBACK_ONLY_DEV_PREFIXES
            ):
                raise AbbxError(
                    code="weak_remote_operator_token",
                    message="Refusing to use local development operator token against a non-loopback host.",
                    exit_code=EXIT_AUTH_ERROR,
                    hint="Generate a 32+ character random ABB_OPERATOR_READ_TOKEN for remote gateways.",
                )
            headers["X-ABBX-Operator-Token"] = self.operator_token
        if self.bearer_token:
            if "\r" in self.bearer_token or "\n" in self.bearer_token:
                raise AbbxError(
                    code="invalid_credential_format",
                    message="Bearer token contains illegal control characters.",
                    exit_code=EXIT_AUTH_ERROR,
                )
            if not loopback and any(
                self.bearer_token.lower().startswith(p) for p in _LOOPBACK_ONLY_DEV_PREFIXES
            ):
                raise AbbxError(
                    code="weak_remote_operator_token",
                    message="Refusing to use local development operator token against a non-loopback host.",
                    exit_code=EXIT_AUTH_ERROR,
                    hint="Use a non-default production secret for remote gateways.",
                )
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        if self.cf_access_jwt:
            if "\r" in self.cf_access_jwt or "\n" in self.cf_access_jwt:
                raise AbbxError(
                    code="invalid_credential_format",
                    message="Cloudflare Access JWT contains illegal control characters.",
                    exit_code=EXIT_AUTH_ERROR,
                )
            headers["Cf-Access-Jwt-Assertion"] = self.cf_access_jwt
        return headers


def resolve_auth_credentials(
    env: Mapping[str, str] | None = None,
    *,
    allow_keyring: bool = True,
) -> AuthCredentials:
    """Resolve operator credentials from environment variables or optional OS keyring."""
    source = env if env is not None else os.environ

    op_token = (source.get(ENV_OPERATOR_TOKEN) or "").strip() or None
    op_src = f"env:{ENV_OPERATOR_TOKEN}" if op_token else "none"
    if op_token is None and allow_keyring and env is None:
        kr_op = _load_from_optional_keyring("operator_token")
        if kr_op:
            op_token = kr_op
            op_src = "os_keyring"

    bearer = (source.get(ENV_BEARER_TOKEN) or "").strip() or None
    bearer_src = f"env:{ENV_BEARER_TOKEN}" if bearer else "none"
    if bearer is None and allow_keyring and env is None:
        kr_bearer = _load_from_optional_keyring("bearer_token")
        if kr_bearer:
            bearer = kr_bearer
            bearer_src = "os_keyring"

    cf_jwt = (source.get(ENV_CF_ACCESS_JWT) or "").strip() or None
    cf_src = f"env:{ENV_CF_ACCESS_JWT}" if cf_jwt else "none"
    if cf_jwt is None and allow_keyring and env is None:
        kr_jwt = _load_from_optional_keyring("cf_access_jwt")
        if kr_jwt:
            cf_jwt = kr_jwt
            cf_src = "os_keyring"

    if op_token:
        _validate_not_internal_service_secret(op_token, ENV_OPERATOR_TOKEN)
    if bearer:
        _validate_not_internal_service_secret(bearer, ENV_BEARER_TOKEN)
    if cf_jwt:
        _validate_not_internal_service_secret(cf_jwt, ENV_CF_ACCESS_JWT)

    return AuthCredentials(
        operator_token=op_token,
        bearer_token=bearer,
        cf_access_jwt=cf_jwt,
        operator_source=op_src,
        bearer_source=bearer_src,
        cf_jwt_source=cf_src,
    )
