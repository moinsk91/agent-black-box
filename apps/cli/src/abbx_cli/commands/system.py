# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""System, configuration, status, and diagnostic commands (`version`, `init`, `config`, `status`, `doctor`)."""

from __future__ import annotations

import platform
import sys
from pathlib import Path
from typing import Any

from rich.panel import Panel
from rich.table import Table

from abbx_cli import (
    PACKAGE_NAME,
    PLATFORM_BASELINE_VERSION,
    TARGET_PLATFORM_VERSION,
    __version__,
)
from abbx_cli.auth import AuthCredentials
from abbx_cli.client import AbbxClient
from abbx_cli.config import CliConfig, default_config_path, write_initial_config
from abbx_cli.errors import AbbxError
from abbx_cli.output import OutputContext, OutputFormat, safe_rich_cell


def execute_version(out: OutputContext) -> dict[str, Any]:
    info = {
        "package": PACKAGE_NAME,
        "cli_version": __version__,
        "platform_baseline": PLATFORM_BASELINE_VERSION,
        "target_platform_release": TARGET_PLATFORM_VERSION,
        "license": "Apache-2.0",
        "python_version": platform.python_version(),
        "os": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
    }
    if out.output_format == OutputFormat.JSON:
        out.emit_json(info)
    elif out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([info])
    elif out.output_format == OutputFormat.CSV:
        out.emit_csv([info], list(info.keys()))
    else:
        con = out.stdout_console()
        py_ver = safe_rich_cell(info["python_version"])
        os_arch = f"{safe_rich_cell(info['os'])}/{safe_rich_cell(info['architecture'])}"
        con.print(
            f"ABBX CLI v{safe_rich_cell(__version__)} "
            f"(Agent Black Box baseline v{PLATFORM_BASELINE_VERSION} -> target v{TARGET_PLATFORM_VERSION}, Apache-2.0) "
            f"[Python {py_ver} on {os_arch}]"
        )
    return info


def execute_init(
    out: OutputContext,
    *,
    config_path: Path | None,
    base_url: str,
    force: bool,
) -> dict[str, Any]:
    target = config_path or default_config_path()
    written = write_initial_config(target, base_url=base_url, force=force)
    result = {
        "initialized": True,
        "config_file": str(written),
        "base_url": base_url,
        "secrets_stored": False,
    }
    if out.output_format == OutputFormat.JSON:
        out.emit_json(result)
    elif out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([result])
    else:
        out.stdout_console().print(f"Initialized safe secret-free configuration at: {safe_rich_cell(str(written))}")
    return result


def execute_config_show(
    out: OutputContext,
    config: CliConfig,
    auth: AuthCredentials,
) -> dict[str, Any]:
    redacted = config.to_redacted_dict(auth)
    if out.output_format == OutputFormat.JSON:
        out.emit_json(redacted)
    elif out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([redacted])
    else:
        table = Table(title="ABBX CLI Configuration (Redacted)")
        table.add_column("Setting", style="cyan")
        table.add_column("Value")
        for key, val in redacted.items():
            if key == "auth" and isinstance(val, dict):
                for ak, av in val.items():
                    table.add_row(f"auth.{safe_rich_cell(ak)}", safe_rich_cell(av))
            else:
                table.add_row(safe_rich_cell(key), safe_rich_cell(val))
        out.stdout_console().print(table)
    return redacted


def execute_status(
    out: OutputContext,
    client: AbbxClient,
    *,
    probe_local_ports: bool = True,
) -> dict[str, Any]:
    summary = client.probe_health_summary(probe_local_ports=probe_local_ports)
    if out.output_format == OutputFormat.JSON:
        out.emit_json(summary)
        return summary
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([summary])
        return summary

    con = out.stdout_console()
    lines = [
        f"Gateway URL:          {safe_rich_cell(summary['gateway_url'])}",
        f"Gateway Reachable:    {safe_rich_cell(summary['gateway_reachable'])}",
        f"Live Data State:      {safe_rich_cell(summary['data_state'])}",
        f"Discovered Runs:      {safe_rich_cell(summary['discovered_runs_count'])}",
        f"Containment Mode:     {safe_rich_cell(summary['containment_mode'] or 'observe (observation-only)')}",
    ]
    con.print(Panel("\n".join(lines), title="Agent Black Box Platform Status"))

    local_svcs = summary.get("local_services") or {}
    if isinstance(local_svcs, dict) and local_svcs:
        tbl = Table(title="Local Self-Hosted Service Health (127.0.0.1)")
        tbl.add_column("Service")
        tbl.add_column("Port", justify="right")
        tbl.add_column("Healthy")
        tbl.add_column("Detail")
        for name, info in local_svcs.items():
            ok = bool(info.get("healthy"))
            detail = (
                f"HTTP {info['http_status']}"
                if info.get("http_status") is not None
                else str(info.get("error") or "unreachable")
            )
            tbl.add_row(
                safe_rich_cell(name),
                safe_rich_cell(info.get("port")),
                "OK" if ok else "UNREACHABLE",
                safe_rich_cell(detail),
            )
        con.print(tbl)
    return summary


def execute_doctor(
    out: OutputContext,
    config: CliConfig,
    auth: AuthCredentials,
    client: AbbxClient,
) -> tuple[dict[str, Any], bool]:
    checks: list[dict[str, Any]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(
        {
            "check": "python_runtime",
            "passed": py_ok,
            "detail": f"Python {platform.python_version()} ({platform.system()} {platform.machine()})",
        }
    )

    transport_ok = config.base_url.startswith("https://") or config.is_loopback
    checks.append(
        {
            "check": "transport_security",
            "passed": transport_ok,
            "detail": (
                f"Loopback target ({config.base_url})"
                if config.is_loopback
                else f"HTTPS TLS verification enabled ({config.base_url})"
            ),
        }
    )

    checks.append(
        {
            "check": "auth_configuration",
            "passed": True,
            "detail": (
                f"Bearer={auth.redacted_summary()['bearer_token']}, "
                f"CF_Access_JWT={auth.redacted_summary()['cf_access_jwt']}"
            ),
        }
    )

    gateway_ok = False
    try:
        health = client.probe_health_summary(probe_local_ports=False)
        gateway_ok = True
        checks.append(
            {
                "check": "live_gateway_reachability",
                "passed": True,
                "detail": (
                    f"Connected (dataState={health.get('data_state')}, "
                    f"discoveredRuns={health.get('discovered_runs_count')})"
                ),
            }
        )
    except AbbxError as exc:
        checks.append(
            {
                "check": "live_gateway_reachability",
                "passed": False,
                "detail": f"{exc.code}: {exc.message}",
            }
        )

    all_passed = all(bool(c["passed"]) for c in checks) and gateway_ok
    report = {
        "healthy": all_passed,
        "config": config.to_redacted_dict(auth),
        "checks": checks,
    }

    if out.output_format == OutputFormat.JSON:
        out.emit_json(report)
    elif out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(checks)
    elif out.output_format == OutputFormat.CSV:
        out.emit_csv(checks, ["check", "passed", "detail"])
    else:
        tbl = Table(title="ABBX CLI Diagnostic Report (`abbx doctor`)")
        tbl.add_column("Check")
        tbl.add_column("Status")
        tbl.add_column("Detail")
        for item in checks:
            status_str = "PASS" if item["passed"] else "FAIL"
            tbl.add_row(
                safe_rich_cell(item["check"]),
                status_str,
                safe_rich_cell(item["detail"]),
            )
        out.stdout_console().print(tbl)

    return report, all_passed
