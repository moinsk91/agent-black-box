from __future__ import annotations

import os
import ssl
from urllib.parse import urlsplit


_WEAK_VALUES = {
    "",
    "agentbb_dev",
    "collector_dev",
    "demo_reset_dev",
    "operator_dev_readonly",
    "password",
    "changeme",
    "change_me",
    "secret",
}


_PRODUCTION_PROFILE_VALUES = frozenset({"production", "prod", "hosted-prod", "live"})
_PRODUCTION_PROFILE_PREFIXES = ("prod-", "prod_", "production-", "production_", "hosted-prod-", "hosted-prod_", "live-", "live_")
_PRODUCTION_SEAL_VALUES = frozenset({"1", "true", "enforced", "locked"})


def _matches_prod(token: str) -> bool:
    return token in _PRODUCTION_PROFILE_VALUES or token.startswith(_PRODUCTION_PROFILE_PREFIXES)


def is_production(env: dict[str, str] | None = None) -> bool:
    src = env if env is not None else os.environ
    app_env = src.get("APP_ENV", "development").strip().lower()
    dep_prof = src.get("ABB_DEPLOYMENT_PROFILE", "").strip().lower()
    lock_seal = src.get("ABB_PRODUCTION_LOCK_SEAL", "").strip().lower()
    return (
        _matches_prod(app_env)
        or _matches_prod(dep_prof)
        or lock_seal in _PRODUCTION_SEAL_VALUES
    )


def require_production_secret(
    name: str,
    value: str | None,
    *,
    min_length: int = 24,
) -> str:
    candidate = (value or "").strip()

    if not is_production():
        return candidate

    lowered = candidate.lower()

    if (
        lowered in _WEAK_VALUES
        or "change_me" in lowered
        or "changeme" in lowered
        or lowered.startswith("service_dev_")
        or len(candidate) < min_length
    ):
        raise RuntimeError(
            f"{name} must be explicitly configured with a non-default "
            f"secret of at least {min_length} characters in production"
        )

    return candidate


def require_production_https_url(
    name: str,
    value: str | None,
) -> str:
    candidate = (value or "").strip()

    if not is_production():
        return candidate

    parsed = urlsplit(candidate)

    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise RuntimeError(
            f"{name} must use an explicit https:// URL in production"
        )

    return candidate


def require_production_ca_file(
    name: str,
    value: str | None,
) -> str:
    candidate = (value or "").strip()

    if not is_production():
        return candidate

    lowered = candidate.lower()

    if (
        not candidate
        or "change_me" in lowered
        or "changeme" in lowered
    ):
        raise RuntimeError(
            f"{name} must be explicitly configured with a CA certificate "
            f"path in production"
        )

    return candidate


def internal_httpx_verify() -> bool | ssl.SSLContext:
    if not is_production():
        return True

    ca_file = require_production_ca_file(
        "ABB_INTERNAL_CA_FILE",
        os.getenv("ABB_INTERNAL_CA_FILE"),
    )

    return ssl.create_default_context(cafile=ca_file)
