#!/usr/bin/env python3
"""Agent Black Box — Beta V1 Configuration Preflight Tool.

Pure static inspection tool for local/self-hosted Beta V1 deployments.
- Inspects .env and environment settings against Beta V1 safety policies.
- Checks host exposure, credential defaults, containment mode, and demo/live confusion.
- NEVER starts containers, connects to networks, touches databases, or prints secrets.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

# Safe dev defaults recognized in development mode
_KNOWN_DEV_DEFAULTS: set[str] = {
    "agentbb_dev",
    "service_dev_prometheus",
    "service_dev_dashboard",
    "service_dev_normalizer",
    "service_dev_collector",
    "service_dev_graph_builder",
    "service_dev_detection_engine",
    "service_dev_incident_engine",
    "service_dev_swarm_engine",
    "service_dev_api_operator",
    "operator_dev_readonly",
    "test-token",
    "collector_dev",
    "demo_reset_dev",
    "agentbb-dev-grafana",
}

_DEV_PREFIXES: tuple[str, ...] = ("service_dev_", "operator_dev_")
_MIN_SECRET_LENGTH = 24
_EXTRA_SECRET_KEYS: tuple[str, ...] = (
    "ABB_OPERATOR_READ_TOKEN",
    "ABB_GRAFANA_ADMIN_PASSWORD",
    "DEMO_RESET_TOKEN",
    "COLLECTOR_SHARED_TOKEN",
)

_SAFE_LOCAL_BINDS: set[str] = {"127.0.0.1", "localhost", "::1"}


def is_weak_secret(val: str | None) -> bool:
    """True when a secret is a known development default, placeholder, or too short."""
    if val is None or not val.strip():
        return True
    lowered = val.strip().lower()
    if val in _KNOWN_DEV_DEFAULTS or lowered.startswith(_DEV_PREFIXES):
        return True
    if "change_me" in lowered or "changeme" in lowered:
        return True
    return len(val.strip()) < _MIN_SECRET_LENGTH


def parse_env_file(path: Path) -> dict[str, str]:
    env_vars: dict[str, str] = {}
    if not path.exists():
        return env_vars
    for line in path.read_text(encoding="utf-8").splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#") or "=" not in trimmed:
            continue
        key, _, val = trimmed.partition("=")
        key = key.strip()
        val = val.strip().strip("'\"")
        if key:
            env_vars[key] = val
    return env_vars


def redact_value(key: str, val: str | None) -> str:
    if val is None:
        return "[NOT SET]"
    if not val:
        return "[EMPTY]"
    is_sensitive = any(
        term in key.lower()
        for term in ("token", "password", "secret", "key", "auth")
    )
    if is_sensitive:
        if val in _KNOWN_DEV_DEFAULTS:
            return f"[DEV DEFAULT: {val}]"
        return f"[SET: {len(val)} chars, redacted]"
    return val


def run_preflight(env_path: Path | None, strict: bool = False) -> int:
    print("=" * 68)
    print("Agent Black Box — Beta V1 Configuration Preflight Check")
    print("=" * 68)

    config: dict[str, str] = {}
    if env_path and env_path.exists():
        print(f"[*] Reading configuration file: {env_path}")
        config.update(parse_env_file(env_path))
    else:
        print("[*] No .env file specified/found; inspecting current environment variables.")

    # Overlay with os.environ for runtime variables
    for key, val in os.environ.items():
        if key.startswith("ABB_") or key.startswith("POSTGRES_") or key.startswith("NEO4J_") or key in {
            "HOST_BIND_ADDRESS", "APP_ENV", "DASHBOARD_UPSTREAM_TIMEOUT_MS", "DASHBOARD_ALLOW_DEMO_FALLBACK",
            "DEMO_RESET_TOKEN", "COLLECTOR_SHARED_TOKEN"
        }:
            config.setdefault(key, val)

    issues: list[tuple[str, str]] = []  # (level, message)
    notices: list[str] = []

    # 1. Host Binding & Exposure
    bind_addr = config.get("HOST_BIND_ADDRESS", "127.0.0.1").strip()
    if bind_addr in _SAFE_LOCAL_BINDS:
        notices.append(f"HOST_BIND_ADDRESS={bind_addr} (Safe: bound to local loopback).")
    elif bind_addr in {"0.0.0.0", "::"}:
        issues.append((
            "HIGH",
            f"HOST_BIND_ADDRESS={bind_addr} binds all network interfaces. In Beta V1, "
            "bind to 127.0.0.1 unless reverse-proxy / firewall isolation is explicitly verified."
        ))
    else:
        issues.append((
            "MEDIUM",
            f"HOST_BIND_ADDRESS={bind_addr} is a non-loopback bind. Ensure this address is not publicly exposed."
        ))

    # 2. Environment Mode & Credentials
    app_env = config.get("APP_ENV", "development").strip().lower()
    notices.append(f"APP_ENV={app_env}")

    exposed = bind_addr not in _SAFE_LOCAL_BINDS
    if exposed and app_env == "development":
        issues.append((
            "HIGH",
            "APP_ENV=development with a non-loopback HOST_BIND_ADDRESS: development mode accepts weak "
            "default secrets and unauthenticated dashboard access. Do not expose this stack."
        ))

    secret_keys = [
        "POSTGRES_PASSWORD",
        "NEO4J_PASSWORD",
        "ABB_COLLECTOR_SHARED_TOKEN",
        "ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD",
        "ABB_INTERNAL_SERVICE_TOKEN_NORMALIZER",
    ]
    # Every per-service transport token and other known secrets present in the config.
    for extra in sorted(config):
        if extra.startswith("ABB_INTERNAL_SERVICE_TOKEN_") and extra not in secret_keys:
            secret_keys.append(extra)
    for extra in _EXTRA_SECRET_KEYS:
        if extra in config and extra not in secret_keys:
            secret_keys.append(extra)

    for k in secret_keys:
        val = config.get(k)
        redacted = redact_value(k, val)
        if val is None or not val:
            issues.append((
                "MEDIUM",
                f"Required setting '{k}' is missing or empty."
            ))
        elif is_weak_secret(val) and (app_env != "development" or exposed):
            reason = "non-development APP_ENV" if app_env != "development" else "non-loopback HOST_BIND_ADDRESS"
            issues.append((
                "HIGH",
                f"Setting '{k}' is a default, placeholder, or short (<{_MIN_SECRET_LENGTH} chars) secret under "
                f"{reason}. Generate a random secret (python scripts/generate_local_secrets.py) before deployment."
            ))
        elif is_weak_secret(val):
            notices.append(f"{k}: {redacted} (local-only development value; acceptable on loopback)")
        else:
            notices.append(f"{k}: {redacted}")

    # 3. Containment Safeguards (Observation Only in Beta V1)
    containment_mode = config.get("ABB_CONTAINMENT_DEFAULT_MODE", "observe").strip().lower()
    if containment_mode == "observe":
        notices.append("ABB_CONTAINMENT_DEFAULT_MODE=observe (Safe: observation-only default, no destructive blocking).")
    else:
        issues.append((
            "HIGH",
            f"ABB_CONTAINMENT_DEFAULT_MODE='{containment_mode}'. Beta V1 blueprint locks default to 'observe'. "
            "Automated tool blocking is not authorized in Beta V1."
        ))

    # 4. Experimental Telemetry Preview & Live Ingestion Gates
    otel_preview = config.get("ABB_NORMALIZER_ENABLE_OTEL_PREVIEW", "false").strip().lower() == "true"
    collector_otel_ingest = config.get("ABB_COLLECTOR_ENABLE_OTEL_INGEST", "false").strip().lower() == "true"
    normalizer_otel_ingest = config.get("ABB_NORMALIZER_ENABLE_OTEL_INGEST", "false").strip().lower() == "true"
    if not otel_preview:
        notices.append("ABB_NORMALIZER_ENABLE_OTEL_PREVIEW=false (Safe: experimental OTel adapter preview is disabled).")
    else:
        notices.append("ABB_NORMALIZER_ENABLE_OTEL_PREVIEW=true (NOTICE: OTel preview is enabled for testing).")

    if not collector_otel_ingest and not normalizer_otel_ingest:
        notices.append(
            "ABB_COLLECTOR_ENABLE_OTEL_INGEST=false & ABB_NORMALIZER_ENABLE_OTEL_INGEST=false "
            "(Safe: live OTel/OpenInference pipeline ingestion is disabled by default)."
        )
    elif collector_otel_ingest != normalizer_otel_ingest:
        issues.append((
            "MEDIUM",
            f"Mismatched OTel ingestion flags: ABB_COLLECTOR_ENABLE_OTEL_INGEST={collector_otel_ingest} "
            f"vs ABB_NORMALIZER_ENABLE_OTEL_INGEST={normalizer_otel_ingest}. Enable or disable both together."
        ))
    else:
        notices.append(
            "ABB_COLLECTOR_ENABLE_OTEL_INGEST=true & ABB_NORMALIZER_ENABLE_OTEL_INGEST=true "
            "(NOTICE: sanitized OTel/OpenInference ingestion is enabled for local pipeline testing)."
        )

    # 5. Dashboard Demo / Live Status Safeguards
    demo_fallback = config.get("DASHBOARD_ALLOW_DEMO_FALLBACK", "true").strip().lower() == "true"
    if demo_fallback:
        notices.append("DASHBOARD_ALLOW_DEMO_FALLBACK=true (Will display labeled Invoice 7281 demo fixture if services timeout).")
    else:
        notices.append("DASHBOARD_ALLOW_DEMO_FALLBACK=false (Strict live mode; will error if local upstream services are unavailable).")

    # Print Report
    print("\n[+] Configuration Assessment:")
    for note in notices:
        print(f"  [OK] {note}")

    if issues:
        print("\n[!] Warnings & Safety Issues Detected:")
        for level, msg in issues:
            print(f"  [{level}] {msg}")
    else:
        print("\n[+] Zero safety violations detected.")

    print("\n[*] Preflight complete. No network connections were made and no secrets were printed.")
    print("=" * 68)

    high_issues = [msg for lvl, msg in issues if lvl == "HIGH"]
    if high_issues and strict:
        return 1
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Agent Black Box Beta V1 Config Preflight")
    parser.add_argument("--env-file", type=Path, default=Path(".env"), help="Path to .env file (default: .env)")
    parser.add_argument("--strict", action="store_true", help="Fail with non-zero exit code on HIGH warnings")
    args = parser.parse_args()

    sys.exit(run_preflight(args.env_file, strict=args.strict))
