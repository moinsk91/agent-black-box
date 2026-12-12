#!/usr/bin/env python3
"""Agent Black Box - static exposure / bypass checker for the hosted (production overlay) deployment.

Pure static analysis. It NEVER starts, inspects or modifies Docker, never connects to a network
and never reads secrets. It verifies, from the compose files and the ingress config, that:

1. Only the `ingress` service publishes host ports, and only 80 -> 8080 and 443 -> 8443.
   Every service published by the base compose file is cleared (`ports: !reset []`) in the overlay.
2. No service uses host networking, privileged mode, host PID, or mounts the Docker socket.
3. The ingress config fails closed: the dashboard (`location /`) requires `auth_request`, the shipped
   auth snippet denies by default, only an explicit allow-list of POST ingest routes reaches the
   collector, and the collector's flush/stats routes are not exposed.

Requires PyYAML (operator/CI tool only; not needed by pilots). Exit code 0 = PASS, 1 = FAIL.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

ALLOWED_PUBLISHED = {("80", "8080"), ("443", "8443")}
ALLOWED_VPS_LOOPBACK_TARGETS = {"8080", "8443"}
FORBIDDEN_COLLECTOR_ROUTES = ("/v1/collector/flush", "/v1/collector/stats")


class _Reset:
    """Marker for compose `!reset` / `!override` tags."""


RESET = _Reset()


def _load_yaml(text: str) -> dict[str, Any]:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise SystemExit("PyYAML is required for check_production_exposure.py (pip install pyyaml)") from exc

    class Loader(yaml.SafeLoader):
        pass

    def _marker(loader, node):  # noqa: ANN001
        return RESET

    Loader.add_constructor("!reset", _marker)
    Loader.add_constructor("!override", _marker)
    return yaml.load(text, Loader=Loader) or {}  # noqa: S506 - SafeLoader subclass


def _port_pair(entry: Any) -> tuple[str, str, str]:
    """Return (host_ip, published, target) for a compose port entry."""
    if isinstance(entry, dict):
        return (str(entry.get("host_ip", "")), str(entry.get("published", "")), str(entry.get("target", "")))
    normalized = re.sub(r"\$\{[A-Za-z0-9_]+:-([^}]+)\}", r"\1", str(entry))
    parts = normalized.split(":")
    if len(parts) == 1:
        return ("", "", parts[0].split("/")[0])
    if len(parts) == 2:
        return ("", parts[0], parts[1].split("/")[0])
    return (parts[0], parts[1], parts[2].split("/")[0])


def effective_ports(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, list[tuple[str, str, str]]]:
    """Compose merge semantics for `ports`: lists concatenate; !reset/!override replace."""
    result: dict[str, list[tuple[str, str, str]]] = {}
    services = set((base.get("services") or {}).keys()) | set((overlay.get("services") or {}).keys())
    for name in sorted(services):
        base_ports = ((base.get("services") or {}).get(name) or {}).get("ports") or []
        over_service = (overlay.get("services") or {}).get(name) or {}
        if "ports" in over_service:
            over_ports = over_service["ports"]
            if isinstance(over_ports, _Reset):
                ports = []
            else:
                ports = list(base_ports) + list(over_ports or [])
        else:
            ports = list(base_ports)
        result[name] = [_port_pair(p) for p in ports if not isinstance(p, _Reset)]
    return result


def check_compose(base: dict[str, Any], overlay: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for name, ports in effective_ports(base, overlay).items():
        if name == "ingress":
            pairs = {(published, target) for _ip, published, target in ports}
            if pairs != ALLOWED_PUBLISHED:
                errors.append(f"ingress must publish exactly 80->8080 and 443->8443, found {sorted(pairs)}")
            continue
        if ports:
            errors.append(
                f"service '{name}' publishes host ports {[p[1] + ':' + p[2] for p in ports]} "
                "(backend-port bypass); add `ports: !reset []` in the production overlay"
            )

    merged_services = {}
    for source in (base, overlay):
        for name, svc in (source.get("services") or {}).items():
            merged_services.setdefault(name, {}).update({k: v for k, v in (svc or {}).items() if not isinstance(v, _Reset)})
    for name, svc in merged_services.items():
        if str(svc.get("network_mode", "")).lower() == "host":
            errors.append(f"service '{name}' uses host networking")
        if svc.get("privileged") is True:
            errors.append(f"service '{name}' is privileged")
        if str(svc.get("pid", "")).lower() == "host":
            errors.append(f"service '{name}' shares the host PID namespace")
        for volume in svc.get("volumes") or []:
            text = volume if isinstance(volume, str) else str(volume.get("source", ""))
            if "docker.sock" in text:
                errors.append(f"service '{name}' mounts the Docker socket")
    if "ingress" not in (overlay.get("services") or {}) and "ingress" not in (base.get("services") or {}):
        errors.append("no ingress service defined")
    return errors


def check_vps_standalone_compose(compose_data: dict[str, Any]) -> list[str]:
    """Verify standalone docker-compose.vps-staging.yml binds ingress strictly to 127.0.0.1 and exposes zero other ports."""
    errors: list[str] = []
    services = compose_data.get("services") or {}
    if "ingress" not in services:
        errors.append("no ingress service defined")
    for name, svc in sorted(services.items()):
        raw_ports = (svc or {}).get("ports") or []
        parsed_ports = [_port_pair(p) for p in raw_ports if not isinstance(p, _Reset)]
        if name == "ingress":
            if len(parsed_ports) != 2:
                errors.append(f"ingress must publish exactly 2 loopback ports (8080, 8443), found {parsed_ports}")
            targets = set()
            for host_ip, _pub, target in parsed_ports:
                targets.add(target)
                if host_ip != "127.0.0.1":
                    errors.append(f"ingress port target {target} must bind strictly to 127.0.0.1, found host_ip={host_ip!r}")
            if targets != ALLOWED_VPS_LOOPBACK_TARGETS:
                errors.append(f"ingress target ports must be {sorted(ALLOWED_VPS_LOOPBACK_TARGETS)}, found {sorted(targets)}")
        elif parsed_ports:
            errors.append(f"service '{name}' publishes host ports {parsed_ports} (must be empty in VPS staging)")

        if str((svc or {}).get("network_mode", "")).lower() == "host":
            errors.append(f"service '{name}' uses host networking")
        if (svc or {}).get("privileged") is True:
            errors.append(f"service '{name}' is privileged")
        if str((svc or {}).get("pid", "")).lower() == "host":
            errors.append(f"service '{name}' shares the host PID namespace")
        for volume in (svc or {}).get("volumes") or []:
            text = volume if isinstance(volume, str) else str(volume.get("source", ""))
            if "docker.sock" in text:
                errors.append(f"service '{name}' mounts the Docker socket")
    return errors


def check_ingress(nginx_text: str, auth_default_text: str) -> list[str]:
    errors: list[str] = []
    text = re.sub(r"(?m)^\s*#.*$", "", nginx_text)
    auth = re.sub(r"(?m)^\s*#.*$", "", auth_default_text).strip()

    if auth != "return 401;":
        errors.append("default auth snippet must be exactly `return 401;` (deny by default)")
    if not re.search(r"location\s*=\s*/_abb_auth\s*\{[^}]*internal;[^}]*include\s+/etc/nginx/abb-auth/auth\.conf;", text, re.S):
        errors.append("missing internal /_abb_auth location including the auth snippet")

    root_block = re.search(r"location\s+/\s*\{(.*?)\n\s{8}\}", text, re.S)
    if not root_block:
        errors.append("could not find `location /` block")
    else:
        body = root_block.group(1)
        if "auth_request /_abb_auth;" not in body:
            errors.append("`location /` (dashboard) does not require auth_request")
        if "proxy_pass http://dashboard:3000;" not in body:
            errors.append("`location /` does not proxy to the dashboard")

    allow = re.search(r"location\s+~\s+\^/v1/\(([^)]*)\)\$\s*\{(.*?)\n\s{8}\}", text, re.S)
    if not allow:
        errors.append("missing explicit regex allow-list for collector ingest routes")
    else:
        routes = set(allow.group(1).split("|"))
        if routes != {"events", "events/batch", "source-events", "otel/spans"}:
            errors.append(f"unexpected ingest allow-list: {sorted(routes)}")
        if "limit_except POST" not in allow.group(2):
            errors.append("ingest allow-list must be POST-only (limit_except POST)")
        if "limit_req zone=abb_ingest" not in allow.group(2):
            errors.append("ingest allow-list must be rate limited")
    if not re.search(r"location\s+/v1/\s*\{\s*return\s+404;\s*\}", text, re.S):
        errors.append("`location /v1/` must return 404 for non-allow-listed routes")

    for route in FORBIDDEN_COLLECTOR_ROUTES:
        if route in text:
            errors.append(f"ingress config references {route}; it must not be exposed")

    proxied = set(re.findall(r"proxy_pass\s+(\S+);", text))
    if proxied != {"https://collector:8400", "http://dashboard:3000"}:
        errors.append(f"ingress must proxy only to the collector and dashboard, found {sorted(proxied)}")
    if "limit_req zone=abb_ui" not in text:
        errors.append("dashboard location must be rate limited at the edge")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static exposure/bypass check (no Docker, no network).")
    parser.add_argument("--base", type=Path, default=ROOT / "docker-compose.yml")
    parser.add_argument("--overlay", type=Path, default=ROOT / "docker-compose.production.yml")
    parser.add_argument(
        "--vps-staging",
        type=Path,
        default=None,
        help="Check standalone VPS private staging compose file (verifies 127.0.0.1-only ingress binding)",
    )
    parser.add_argument("--nginx", type=Path, default=ROOT / "infrastructure/ingress/nginx.conf")
    parser.add_argument("--auth-default", type=Path, default=ROOT / "infrastructure/ingress/abb-auth/auth.conf")
    args = parser.parse_args(argv)

    if args.vps_staging is not None:
        errors = check_vps_standalone_compose(_load_yaml(args.vps_staging.read_text(encoding="utf-8")))
    else:
        errors = check_compose(
            _load_yaml(args.base.read_text(encoding="utf-8")),
            _load_yaml(args.overlay.read_text(encoding="utf-8")),
        )
    errors += check_ingress(args.nginx.read_text(encoding="utf-8"), args.auth_default.read_text(encoding="utf-8"))

    if errors:
        print("EXPOSURE_CHECK_FAIL")
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print("EXPOSURE_CHECK_PASS: only ingress publishes 80/443; dashboard gated (default deny); ingest allow-listed; no host/privileged/docker.sock.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
