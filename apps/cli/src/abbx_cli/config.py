# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Cross-platform configuration loading, validation, and redaction for ABBX CLI."""

from __future__ import annotations

import os
import re
import stat
import sys
import tomllib
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from abbx_cli.auth import AuthCredentials, is_loopback_host, resolve_auth_credentials
from abbx_cli.errors import EXIT_USAGE_OR_VALIDATION, AbbxError

DEFAULT_BASE_URL = "http://127.0.0.1:3000"
DEFAULT_TIMEOUT_SECONDS = 10.0
MIN_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB ceiling
MIN_POLL_INTERVAL_SECONDS = 2.0
DEFAULT_POLL_INTERVAL_SECONDS = 3.0
MAX_POLL_INTERVAL_SECONDS = 300.0
DEFAULT_MAX_DISCOVERED_RUNS = 10

SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_FORBIDDEN_CONFIG_SECRET_KEYS = frozenset(
    {
        "token",
        "bearer_token",
        "cf_access_jwt",
        "password",
        "secret",
        "api_key",
        "service_token",
    }
)


def validate_identifier(value: str, *, field_name: str = "identifier") -> str:
    """Validate run_id, incident_id, event_id, or resource_id against injection & traversal."""
    cleaned = (value or "").strip()
    if not cleaned:
        raise AbbxError(
            code="invalid_identifier",
            message=f"{field_name} must not be empty.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise AbbxError(
            code="invalid_identifier",
            message=f"{field_name} contains forbidden path or control characters: {cleaned!r}",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    if not SAFE_IDENTIFIER_RE.fullmatch(cleaned):
        raise AbbxError(
            code="invalid_identifier",
            message=(
                f"Invalid {field_name} {cleaned!r}. Expected 1-128 alphanumeric, "
                "dot, underscore, colon, or hyphen characters."
            ),
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    return cleaned


def default_config_dir(
    env: Mapping[str, str] | None = None,
    *,
    platform_name: str | None = None,
) -> Path:
    """Return the OS-appropriate user configuration directory without root privileges."""
    source = env if env is not None else os.environ
    plat = platform_name or sys.platform

    explicit_dir = (source.get("ABBX_CONFIG_DIR") or "").strip()
    if explicit_dir:
        return Path(explicit_dir).expanduser()

    xdg = (source.get("XDG_CONFIG_HOME") or "").strip()
    if xdg:
        return Path(xdg).expanduser() / "abbx"

    if plat.startswith("win"):
        appdata = (source.get("APPDATA") or "").strip()
        if appdata:
            return Path(appdata) / "abbx"
        return Path.home() / "AppData" / "Roaming" / "abbx"

    if plat == "darwin":
        return Path.home() / "Library" / "Application Support" / "abbx"

    return Path.home() / ".config" / "abbx"


def default_config_path(
    env: Mapping[str, str] | None = None,
    *,
    platform_name: str | None = None,
) -> Path:
    source = env if env is not None else os.environ
    explicit_file = (source.get("ABBX_CONFIG_PATH") or "").strip()
    if explicit_file:
        return Path(explicit_file).expanduser()
    return default_config_dir(source, platform_name=platform_name) / "config.toml"


def validate_base_url(raw_url: str) -> str:
    """Validate gateway URL and enforce HTTPS for all non-loopback hosts."""
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        raise AbbxError(
            code="invalid_base_url",
            message="Gateway base_url must not be empty.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise AbbxError(
            code="invalid_base_url",
            message=f"Invalid base_url {cleaned!r}; expected http://127.0.0.1:3000 or https://<host>.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    if parsed.username or parsed.password:
        raise AbbxError(
            code="credentials_in_url_forbidden",
            message="Embedding credentials in base_url is forbidden.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
            hint="Supply credentials via ABBX_BEARER_TOKEN or ABBX_CF_ACCESS_JWT instead.",
        )
    if parsed.query or parsed.fragment:
        raise AbbxError(
            code="invalid_base_url",
            message="base_url must not include query strings or URL fragments.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    if scheme == "http" and not is_loopback_host(parsed.hostname):
        raise AbbxError(
            code="insecure_remote_http_forbidden",
            message=(
                f"Plaintext HTTP is refused for non-loopback host {parsed.hostname!r}. "
                "Remote Agent Black Box gateways require HTTPS with TLS verification."
            ),
            exit_code=EXIT_USAGE_OR_VALIDATION,
            hint="Use https://<gateway> or forward to 127.0.0.1 via SSH tunnel.",
        )
    return cleaned


@dataclass(frozen=True)
class CliConfig:
    """Validated runtime configuration for ABBX CLI."""

    base_url: str = DEFAULT_BASE_URL
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    ca_bundle: str | None = None
    default_run_id: str | None = None
    default_resource_id: str | None = None
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS
    max_discovered_runs: int = DEFAULT_MAX_DISCOVERED_RUNS
    config_file_path: Path | None = None
    config_file_exists: bool = False

    @property
    def is_loopback(self) -> bool:
        parsed = urllib.parse.urlsplit(self.base_url)
        return is_loopback_host(parsed.hostname)

    def to_redacted_dict(self, auth: AuthCredentials | None = None) -> dict[str, Any]:
        creds = auth or AuthCredentials()
        return {
            "base_url": self.base_url,
            "is_loopback_target": self.is_loopback,
            "tls_verify": True,
            "ca_bundle": self.ca_bundle,
            "timeout_seconds": self.timeout_seconds,
            "max_response_bytes": self.max_response_bytes,
            "poll_interval_seconds": self.poll_interval_seconds,
            "max_discovered_runs": self.max_discovered_runs,
            "default_run_id": self.default_run_id,
            "default_resource_id": self.default_resource_id,
            "config_file": str(self.config_file_path) if self.config_file_path else None,
            "config_file_exists": self.config_file_exists,
            "auth": creds.redacted_summary(),
        }


def _reject_secrets_in_toml(mapping: Mapping[str, Any], source_path: Path) -> None:
    for key, value in mapping.items():
        norm_key = str(key).strip().lower()
        if norm_key in _FORBIDDEN_CONFIG_SECRET_KEYS or any(
            marker in norm_key for marker in ("token", "secret", "password", "jwt", "api_key")
        ):
            raise AbbxError(
                code="secret_in_config_forbidden",
                message=f"Secret field {key!r} is forbidden in {source_path}.",
                exit_code=EXIT_USAGE_OR_VALIDATION,
                hint=(
                    "Remove secrets from config.toml and set ABBX_BEARER_TOKEN or "
                    "ABBX_CF_ACCESS_JWT in environment/keyring."
                ),
            )
        if isinstance(value, Mapping):
            _reject_secrets_in_toml(value, source_path)


def load_cli_config(
    *,
    config_path: Path | None = None,
    base_url_override: str | None = None,
    timeout_override: float | None = None,
    ca_bundle_override: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[CliConfig, AuthCredentials]:
    """Load merged configuration from config.toml, environment variables, and CLI overrides."""
    source = env if env is not None else os.environ
    resolved_path = config_path or default_config_path(source)
    file_data: dict[str, Any] = {}
    exists = resolved_path.is_file()

    if exists:
        try:
            raw_bytes = resolved_path.read_bytes()
            parsed = tomllib.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise AbbxError(
                code="config_parse_error",
                message=f"Failed to parse TOML configuration at {resolved_path}: {exc}",
                exit_code=EXIT_USAGE_OR_VALIDATION,
            ) from exc
        _reject_secrets_in_toml(parsed, resolved_path)
        section = parsed.get("abbx", parsed)
        if isinstance(section, dict):
            file_data = section

    raw_base_url = base_url_override or source.get("ABBX_BASE_URL") or file_data.get("base_url") or DEFAULT_BASE_URL
    base_url = validate_base_url(str(raw_base_url))

    raw_timeout = (
        timeout_override
        if timeout_override is not None
        else source.get("ABBX_TIMEOUT_SECONDS", file_data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS))
    )
    try:
        timeout_seconds = float(raw_timeout)
    except (TypeError, ValueError) as exc:
        raise AbbxError(
            code="invalid_timeout",
            message=f"Invalid timeout_seconds value: {raw_timeout!r}",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        ) from exc
    if not (MIN_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS):
        raise AbbxError(
            code="invalid_timeout",
            message=f"timeout_seconds must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )

    raw_poll = source.get(
        "ABBX_POLL_INTERVAL_SECONDS",
        file_data.get("poll_interval_seconds", DEFAULT_POLL_INTERVAL_SECONDS),
    )
    try:
        poll_interval = float(raw_poll)
    except (TypeError, ValueError) as exc:
        raise AbbxError(
            code="invalid_poll_interval",
            message=f"Invalid poll_interval_seconds value: {raw_poll!r}",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        ) from exc
    if not (MIN_POLL_INTERVAL_SECONDS <= poll_interval <= MAX_POLL_INTERVAL_SECONDS):
        raise AbbxError(
            code="invalid_poll_interval",
            message=(
                f"poll_interval_seconds must be between {MIN_POLL_INTERVAL_SECONDS}s "
                f"and {MAX_POLL_INTERVAL_SECONDS}s to prevent aggressive polling."
            ),
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )

    raw_max_runs = source.get(
        "ABBX_MAX_DISCOVERED_RUNS",
        file_data.get("max_discovered_runs", DEFAULT_MAX_DISCOVERED_RUNS),
    )
    try:
        max_runs = int(raw_max_runs)
    except (TypeError, ValueError) as exc:
        raise AbbxError(
            code="invalid_max_discovered_runs",
            message=f"Invalid max_discovered_runs: {raw_max_runs!r}",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        ) from exc
    if not (1 <= max_runs <= 50):
        raise AbbxError(
            code="invalid_max_discovered_runs",
            message="max_discovered_runs must be between 1 and 50.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )

    ca_bundle = (
        ca_bundle_override
        or (source.get("ABBX_CA_BUNDLE") or "").strip()
        or (str(file_data["ca_bundle"]).strip() if file_data.get("ca_bundle") else None)
    )
    if ca_bundle and not Path(ca_bundle).expanduser().is_file():
        raise AbbxError(
            code="ca_bundle_not_found",
            message=f"Configured CA bundle file does not exist: {ca_bundle}",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )

    default_run_id = source.get("ABBX_DEFAULT_RUN_ID") or file_data.get("default_run_id") or None
    if default_run_id:
        default_run_id = validate_identifier(str(default_run_id), field_name="default_run_id")

    default_resource_id = source.get("ABBX_DEFAULT_RESOURCE_ID") or file_data.get("default_resource_id") or None
    if default_resource_id:
        default_resource_id = validate_identifier(str(default_resource_id), field_name="default_resource_id")

    cfg = CliConfig(
        base_url=base_url,
        timeout_seconds=timeout_seconds,
        max_response_bytes=DEFAULT_MAX_RESPONSE_BYTES,
        ca_bundle=str(Path(ca_bundle).expanduser()) if ca_bundle else None,
        default_run_id=default_run_id,
        default_resource_id=default_resource_id,
        poll_interval_seconds=poll_interval,
        max_discovered_runs=max_runs,
        config_file_path=resolved_path,
        config_file_exists=exists,
    )
    creds = resolve_auth_credentials(env=env)
    return cfg, creds


def write_initial_config(
    target_path: Path,
    *,
    base_url: str = DEFAULT_BASE_URL,
    force: bool = False,
) -> Path:
    """Write a safe, secret-free TOML configuration file with restrictive permissions."""
    validated_url = validate_base_url(base_url)
    if target_path.exists() and not force:
        raise AbbxError(
            code="config_already_exists",
            message=f"Configuration file already exists at {target_path}.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
            hint="Pass --force to overwrite the existing configuration file.",
        )

    target_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            target_path.parent.chmod(0o700)
        except OSError:
            pass

    content = (
        "# ABBX CLI Configuration (Apache-2.0)\n"
        "# SECURITY RULE: Never store tokens, JWTs, or passwords in this file.\n"
        "# Supply authentication via ABBX_BEARER_TOKEN or ABBX_CF_ACCESS_JWT.\n\n"
        "[abbx]\n"
        f'base_url = "{validated_url}"\n'
        f"timeout_seconds = {DEFAULT_TIMEOUT_SECONDS}\n"
        f"poll_interval_seconds = {DEFAULT_POLL_INTERVAL_SECONDS}\n"
        f"max_discovered_runs = {DEFAULT_MAX_DISCOVERED_RUNS}\n"
    )
    target_path.write_text(content, encoding="utf-8")
    if os.name != "nt":
        try:
            target_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    return target_path
