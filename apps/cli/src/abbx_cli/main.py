# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Main Typer application entry point for ABBX CLI (`abbx` / `python -m abbx_cli`)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import typer

from abbx_cli import __version__
from abbx_cli.auth import AuthCredentials
from abbx_cli.client import AbbxClient
from abbx_cli.commands.defense import (
    execute_approvals_inspect,
    execute_approvals_list,
    execute_containment_inspect,
    execute_containment_list,
    execute_defense_adapters,
    execute_defense_decisions,
    execute_defense_gateway,
    execute_defense_inspect,
    execute_defense_journal,
    execute_defense_metrics,
    execute_defense_policies,
    execute_defense_pool,
    execute_defense_servers,
    execute_defense_shadow_reports,
    execute_defense_status,
    execute_defense_tools,
    execute_defense_unknown_outcomes,
    execute_defense_v140_panel,
    execute_defense_watch,
)
from abbx_cli.commands.export import execute_export_incident, execute_export_run
from abbx_cli.commands.forensics import (
    execute_investigate,
    execute_provenance_inspect,
    execute_swarm_inspect,
    execute_trace,
)
from abbx_cli.commands.inventory import (
    execute_agents_list,
    execute_detections_list,
    execute_events_get,
    execute_events_list,
    execute_incidents_get,
    execute_incidents_list,
    execute_runs_list,
)
from abbx_cli.commands.system import (
    execute_config_show,
    execute_doctor,
    execute_init,
    execute_status,
    execute_version,
)
from abbx_cli.commands.watch import run_bounded_watch
from abbx_cli.config import DEFAULT_BASE_URL, CliConfig, load_cli_config
from abbx_cli.errors import (
    EXIT_NETWORK_OR_UPSTREAM,
    AbbxError,
)
from abbx_cli.output import OutputContext, OutputFormat

app = typer.Typer(
    name="abbx",
    help=(
        "ABBX CLI — Read-only security forensics, causal graph tracing, evidence provenance, and "
        "multi-agent incident investigation for Agent Black Box (ABBX AI)."
    ),
    no_args_is_help=True,
    add_completion=False,
)

config_app = typer.Typer(help="Inspect ABBX CLI configuration (credentials redacted).", no_args_is_help=True)
agents_app = typer.Typer(help="Inspect observed AI agents from telemetry and causal graphs.", no_args_is_help=True)
runs_app = typer.Typer(help="Discover and inspect observed agent execution runs.", no_args_is_help=True)
events_app = typer.Typer(help="List, inspect, and watch observed security events.", no_args_is_help=True)
detections_app = typer.Typer(help="List security detections with verification status.", no_args_is_help=True)
incidents_app = typer.Typer(help="List, inspect, and watch correlated security incidents.", no_args_is_help=True)
swarm_app = typer.Typer(help="Inspect derived multi-agent swarm behavioral signals.", no_args_is_help=True)
provenance_app = typer.Typer(help="Inspect canonical evidence provenance and integrity ledgers.", no_args_is_help=True)
defense_app = typer.Typer(
    help="Read-only runtime defense status, policy versions, shadow/synthetic decisions, and metrics.",
    no_args_is_help=True,
)
approvals_app = typer.Typer(
    help="Read-only inspection of runtime defense human approval requests and audit decisions.",
    no_args_is_help=True,
)
containment_app = typer.Typer(
    help="Read-only inspection of cooperative synthetic agent restrictions and delegation freezes.",
    no_args_is_help=True,
)
export_app = typer.Typer(help="Export forensic evidence bundles with SHA-256 manifests.", no_args_is_help=True)

app.add_typer(config_app, name="config")
app.add_typer(agents_app, name="agents")
app.add_typer(runs_app, name="runs")
app.add_typer(events_app, name="events")
app.add_typer(detections_app, name="detections")
app.add_typer(incidents_app, name="incidents")
app.add_typer(swarm_app, name="swarm")
app.add_typer(provenance_app, name="provenance")
app.add_typer(defense_app, name="defense")
app.add_typer(approvals_app, name="approvals")
app.add_typer(containment_app, name="containment")
app.add_typer(export_app, name="export")


@dataclass
class RuntimeState:
    out: OutputContext
    config_path: Path | None
    base_url_override: str | None
    timeout_override: float | None
    ca_bundle_override: str | None

    def load_config_and_auth(self) -> tuple[CliConfig, AuthCredentials]:
        return load_cli_config(
            config_path=self.config_path,
            base_url_override=self.base_url_override,
            timeout_override=self.timeout_override,
            ca_bundle_override=self.ca_bundle_override,
        )

    def make_client(self) -> tuple[AbbxClient, CliConfig, AuthCredentials]:
        cfg, auth = self.load_config_and_auth()
        return AbbxClient(cfg, auth), cfg, auth


def _state(ctx: typer.Context) -> RuntimeState:
    st = ctx.obj
    if isinstance(st, RuntimeState):
        return st
    return RuntimeState(
        out=OutputContext(),
        config_path=None,
        base_url_override=None,
        timeout_override=None,
        ca_bundle_override=None,
    )


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"abbx-cli {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main_callback(
    ctx: typer.Context,
    base_url: str | None = typer.Option(
        None,
        "--base-url",
        help="Agent Black Box gateway URL (default: http://127.0.0.1:3000; remote hosts require https://).",
    ),
    config: Path | None = typer.Option(
        None,
        "--config",
        help="Path to TOML configuration file.",
    ),
    timeout: float | None = typer.Option(
        None,
        "--timeout",
        help="HTTP request timeout in seconds (1-60).",
    ),
    ca_bundle: str | None = typer.Option(
        None,
        "--ca-bundle",
        help="Optional path to custom PEM CA certificate bundle for TLS verification.",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE,
        "--format",
        "-f",
        case_sensitive=False,
        help="Output format: table, json, jsonl, or csv.",
    ),
    no_color: bool = typer.Option(
        False,
        "--no-color",
        help="Disable ANSI colors and terminal styling.",
    ),
    non_interactive: bool = typer.Option(
        False,
        "--non-interactive",
        help="Run without interactive prompts or terminal animations.",
    ),
    version_flag: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show CLI version and exit.",
    ),
) -> None:
    """Global options for ABBX CLI."""
    _ = version_flag
    ctx.obj = RuntimeState(
        out=OutputContext(
            output_format=output_format,
            no_color=no_color,
            non_interactive=non_interactive,
        ),
        config_path=config,
        base_url_override=base_url,
        timeout_override=timeout,
        ca_bundle_override=ca_bundle,
    )


def _guard(state: RuntimeState, fn: object, *args: object, **kwargs: object) -> None:
    try:
        callable_fn = fn  # type: ignore[assignment]
        callable_fn(*args, **kwargs)  # type: ignore[operator]
    except AbbxError as exc:
        state.out.emit_error(exc)
        raise typer.Exit(code=exc.exit_code) from exc


@app.command("version")
def cmd_version(ctx: typer.Context) -> None:
    """Display ABBX CLI version, platform baseline, and runtime environment."""
    st = _state(ctx)
    _guard(st, execute_version, st.out)


@app.command("init")
def cmd_init(
    ctx: typer.Context,
    force: bool = typer.Option(False, "--force", help="Overwrite existing configuration file."),
) -> None:
    """Initialize a safe, secret-free ABBX CLI configuration file."""
    st = _state(ctx)
    target_url = st.base_url_override or DEFAULT_BASE_URL
    _guard(
        st,
        execute_init,
        st.out,
        config_path=st.config_path,
        base_url=target_url,
        force=force,
    )


@config_app.command("show")
def cmd_config_show(ctx: typer.Context) -> None:
    """Display active merged CLI configuration with credentials redacted."""
    st = _state(ctx)

    def _run() -> None:
        cfg, auth = st.load_config_and_auth()
        execute_config_show(st.out, cfg, auth)

    _guard(st, _run)


@app.command("status")
def cmd_status(
    ctx: typer.Context,
    probe_local_services: bool = typer.Option(
        True,
        "--probe-local-services/--no-probe-local-services",
        help="When targeting loopback, also probe unauthenticated local service /health ports.",
    ),
) -> None:
    """Check live Agent Black Box gateway status, Operator API components, and discovered run state."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_status(st.out, client, probe_local_ports=probe_local_services)

    _guard(st, _run)


@app.command("doctor")
def cmd_doctor(ctx: typer.Context) -> None:
    """Run local runtime, configuration, TLS transport, and Operator API diagnostics."""
    st = _state(ctx)

    def _run() -> None:
        client, cfg, auth = st.make_client()
        with client:
            _report, healthy = execute_doctor(st.out, cfg, auth, client)
        if not healthy:
            raise typer.Exit(code=EXIT_NETWORK_OR_UPSTREAM)

    _guard(st, _run)


@runs_app.command("list")
def cmd_runs_list(
    ctx: typer.Context,
    agent_id: str | None = typer.Option(None, "--agent-id", help="Filter runs by observed agent ID (Operator API v1)."),
    since: str | None = typer.Option(None, "--since", help="ISO-8601 start timestamp filter (Operator API v1)."),
    until: str | None = typer.Option(None, "--until", help="ISO-8601 end timestamp filter (Operator API v1)."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor (Operator API v1)."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages (Operator API v1)."),
    limit: int = typer.Option(50, "--limit", help="Maximum runs to return (1-500)."),
    offset: int = typer.Option(0, "--offset", help="Pagination offset (>= 0)."),
) -> None:
    """List discovered agent execution runs from live telemetry."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_runs_list(
                st.out,
                client,
                agent_id=agent_id,
                since=since,
                until=until,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
                offset=offset,
            )

    _guard(st, _run)


@agents_app.command("list")
def cmd_agents_list(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Filter to a specific run ID."),
    since: str | None = typer.Option(None, "--since", help="ISO-8601 start timestamp filter (Operator API v1)."),
    until: str | None = typer.Option(None, "--until", help="ISO-8601 end timestamp filter (Operator API v1)."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor (Operator API v1)."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages (Operator API v1)."),
    limit: int = typer.Option(50, "--limit", help="Maximum agents to return (1-500)."),
    offset: int = typer.Option(0, "--offset", help="Pagination offset (>= 0)."),
) -> None:
    """List AI agents observed in telemetry and causal graphs."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_agents_list(
                st.out,
                client,
                run_id=run_id,
                since=since,
                until=until,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
                offset=offset,
            )

    _guard(st, _run)


@events_app.command("list")
def cmd_events_list(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Filter events to a specific run ID."),
    agent_id: str | None = typer.Option(None, "--agent-id", help="Filter events by agent ID (Operator API v1)."),
    event_type: str | None = typer.Option(
        None,
        "--event-type",
        help="Filter by canonical event type (Operator API v1).",
    ),
    since: str | None = typer.Option(None, "--since", help="ISO-8601 start timestamp filter (Operator API v1)."),
    until: str | None = typer.Option(None, "--until", help="ISO-8601 end timestamp filter (Operator API v1)."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor (Operator API v1)."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages (Operator API v1)."),
    limit: int = typer.Option(100, "--limit", help="Maximum events to return (1-500)."),
    offset: int = typer.Option(0, "--offset", help="Pagination offset (>= 0)."),
) -> None:
    """List observed security events with provenance and verification tier."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_events_list(
                st.out,
                client,
                run_id=run_id,
                agent_id=agent_id,
                event_type=event_type,
                since=since,
                until=until,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
                offset=offset,
            )

    _guard(st, _run)


@events_app.command("get")
def cmd_events_get(
    ctx: typer.Context,
    event_id: str = typer.Argument(..., help="Canonical security event ID."),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID to scope lookup."),
) -> None:
    """Inspect a specific observed security event by EVENT_ID."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_events_get(st.out, client, event_id=event_id, run_id=run_id)

    _guard(st, _run)


@events_app.command("watch")
def cmd_events_watch(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID to watch."),
    interval: float = typer.Option(3.0, "--interval", help="Polling interval in seconds (2.0-300.0)."),
    limit: int = typer.Option(100, "--limit", help="Maximum events fetched per poll (1-500)."),
    max_polls: int | None = typer.Option(None, "--max-polls", help="Optional poll count limit before exit."),
    max_failures: int = typer.Option(5, "--max-failures", help="Consecutive transient failure limit (1-20)."),
) -> None:
    """Watch newly observed security events via bounded HTTP polling."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            run_bounded_watch(
                st.out,
                client,
                kind="events",
                run_id=run_id,
                interval=interval,
                limit=limit,
                max_polls=max_polls,
                max_failures=max_failures,
            )

    _guard(st, _run)


@detections_app.command("list")
def cmd_detections_list(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Filter detections to a specific run ID."),
    severity: str | None = typer.Option(None, "--severity", help="Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)."),
    rule_id: str | None = typer.Option(None, "--rule-id", help="Filter by detection rule ID (Operator API v1)."),
    since: str | None = typer.Option(None, "--since", help="ISO-8601 start timestamp filter (Operator API v1)."),
    until: str | None = typer.Option(None, "--until", help="ISO-8601 end timestamp filter (Operator API v1)."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor (Operator API v1)."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages (Operator API v1)."),
    limit: int = typer.Option(100, "--limit", help="Maximum detections to return (1-500)."),
    offset: int = typer.Option(0, "--offset", help="Pagination offset (>= 0)."),
) -> None:
    """List deterministic security detections with PROVISIONAL_UNVERIFIED vs VERIFIED status."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_detections_list(
                st.out,
                client,
                run_id=run_id,
                severity=severity,
                rule_id=rule_id,
                since=since,
                until=until,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
                offset=offset,
            )

    _guard(st, _run)


@incidents_app.command("list")
def cmd_incidents_list(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Filter incidents to a specific run ID."),
    severity: str | None = typer.Option(None, "--severity", help="Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)."),
    status: str | None = typer.Option(None, "--status", help="Filter by incident status (Operator API v1)."),
    since: str | None = typer.Option(None, "--since", help="ISO-8601 start timestamp filter (Operator API v1)."),
    until: str | None = typer.Option(None, "--until", help="ISO-8601 end timestamp filter (Operator API v1)."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor (Operator API v1)."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages (Operator API v1)."),
    limit: int = typer.Option(50, "--limit", help="Maximum incidents to return (1-500)."),
    offset: int = typer.Option(0, "--offset", help="Pagination offset (>= 0)."),
) -> None:
    """List correlated security incidents (excluding synthesized empty-state placeholders)."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_incidents_list(
                st.out,
                client,
                run_id=run_id,
                severity=severity,
                status=status,
                since=since,
                until=until,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
                offset=offset,
            )

    _guard(st, _run)


@incidents_app.command("get")
def cmd_incidents_get(
    ctx: typer.Context,
    incident_id: str = typer.Argument(..., help="Correlated incident ID."),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID to scope lookup."),
) -> None:
    """Inspect a correlated security incident by INCIDENT_ID."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_incidents_get(st.out, client, incident_id=incident_id, run_id=run_id)

    _guard(st, _run)


@incidents_app.command("watch")
def cmd_incidents_watch(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID to watch."),
    interval: float = typer.Option(3.0, "--interval", help="Polling interval in seconds (2.0-300.0)."),
    limit: int = typer.Option(50, "--limit", help="Maximum incidents inspected per poll (1-500)."),
    max_polls: int | None = typer.Option(None, "--max-polls", help="Optional poll count limit before exit."),
    max_failures: int = typer.Option(5, "--max-failures", help="Consecutive transient failure limit (1-20)."),
) -> None:
    """Watch newly correlated security incidents via bounded HTTP polling."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            run_bounded_watch(
                st.out,
                client,
                kind="incidents",
                run_id=run_id,
                interval=interval,
                limit=limit,
                max_polls=max_polls,
                max_failures=max_failures,
            )

    _guard(st, _run)


@app.command("investigate")
def cmd_investigate(
    ctx: typer.Context,
    incident_id: str = typer.Argument(..., help="Correlated incident ID to investigate."),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID to scope lookup."),
) -> None:
    """Render full forensic dossier (incident, facts-only explanation, detections, timeline)."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_investigate(st.out, client, incident_id=incident_id, run_id=run_id)

    _guard(st, _run)


@app.command("trace")
def cmd_trace(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Agent execution run ID to trace."),
    resource_id: str | None = typer.Option(None, "--resource-id", help="Optional target resource ID."),
) -> None:
    """Inspect the causal and authority graph trace for RUN_ID."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_trace(st.out, client, run_id=run_id, resource_id=resource_id)

    _guard(st, _run)


@swarm_app.command("inspect")
def cmd_swarm_inspect(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Agent execution run ID to inspect."),
) -> None:
    """Inspect derived multi-agent swarm coordination and transfer signals for RUN_ID."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_swarm_inspect(st.out, client, run_id=run_id)

    _guard(st, _run)


@provenance_app.command("inspect")
def cmd_provenance_inspect(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Agent execution run ID to inspect."),
) -> None:
    """Inspect canonical evidence provenance, trace/span IDs, and integrity ledger for RUN_ID."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_provenance_inspect(st.out, client, run_id=run_id)

    _guard(st, _run)


@defense_app.command("status")
def cmd_defense_status(ctx: typer.Context) -> None:
    """Display Runtime Defense operating mode, active policy version, and production lock status."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_status(st.out, client)

    _guard(st, _run)


@defense_app.command("policies")
def cmd_defense_policies(
    ctx: typer.Context,
    policy_id: str | None = typer.Option(None, "--policy-id", help="Optional policy ID filter."),
) -> None:
    """List persisted Runtime Defense policy versions, lifecycle states, and SHA-256 fingerprints."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_policies(st.out, client, policy_id=policy_id)

    _guard(st, _run)


@defense_app.command("decisions")
def cmd_defense_decisions(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Filter decisions by run ID."),
    agent_id: str | None = typer.Option(None, "--agent-id", help="Filter decisions by agent ID."),
    mode: str | None = typer.Option(None, "--mode", help="Filter by mode (OBSERVE, SHADOW, APPROVAL, ENFORCE)."),
    decision: str | None = typer.Option(
        None,
        "--decision",
        help="Filter by verdict (ALLOW, FLAG, REQUIRE_APPROVAL, BLOCK, OBSERVED_ONLY).",
    ),
    simulated_only: bool | None = typer.Option(
        None,
        "--simulated-only/--actual-only",
        help="Filter counterfactual simulated decisions vs actual synthetic enforced decisions.",
    ),
    since: str | None = typer.Option(None, "--since", help="ISO-8601 start timestamp filter."),
    until: str | None = typer.Option(None, "--until", help="ISO-8601 end timestamp filter."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages."),
    limit: int = typer.Option(50, "--limit", help="Maximum decisions to return (1-500)."),
) -> None:
    """List pre-execution Runtime Defense decisions (shadow simulations vs synthetic enforcement)."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_decisions(
                st.out,
                client,
                run_id=run_id,
                agent_id=agent_id,
                mode=mode,
                decision=decision,
                simulated_only=simulated_only,
                since=since,
                until=until,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
            )

    _guard(st, _run)


@defense_app.command("inspect")
def cmd_defense_inspect(
    ctx: typer.Context,
    decision_id: str = typer.Argument(..., help="Runtime defense decision ID."),
) -> None:
    """Inspect a specific Runtime Defense decision, authority provenance, lease, and correlated events."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_inspect(st.out, client, decision_id=decision_id)

    _guard(st, _run)


@defense_app.command("watch")
def cmd_defense_watch(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID filter."),
    mode: str | None = typer.Option(None, "--mode", help="Optional operating mode filter."),
    decision: str | None = typer.Option(None, "--decision", help="Optional decision verdict filter."),
    interval: float = typer.Option(3.0, "--interval", help="Polling interval in seconds (2.0-300.0)."),
    limit: int = typer.Option(50, "--limit", help="Maximum decisions fetched per poll (1-500)."),
    max_polls: int | None = typer.Option(None, "--max-polls", help="Optional poll count limit before exit."),
    max_failures: int = typer.Option(5, "--max-failures", help="Consecutive transient failure limit (1-20)."),
) -> None:
    """Watch newly recorded Runtime Defense decisions via bounded HTTP polling."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_watch(
                st.out,
                client,
                run_id=run_id,
                mode=mode,
                decision=decision,
                interval=interval,
                limit=limit,
                max_polls=max_polls,
                max_failures=max_failures,
            )

    _guard(st, _run)


@defense_app.command("metrics")
def cmd_defense_metrics(ctx: typer.Context) -> None:
    """Display Runtime Defense metrics with strictly separated shadow vs synthetic enforced blocks."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_metrics(st.out, client)

    _guard(st, _run)


@defense_app.command("servers")
def cmd_defense_servers(ctx: typer.Context) -> None:
    """List registered cooperative MCP servers in the Runtime Defense registry."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_servers(st.out, client)

    _guard(st, _run)


@defense_app.command("tools")
def cmd_defense_tools(
    ctx: typer.Context,
    server_id: str | None = typer.Option(None, "--server-id", help="Optional MCP server ID filter."),
) -> None:
    """List registered MCP tools, canonical JSON Schema SHA-256 fingerprints, and policy bindings."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_tools(st.out, client, server_id=server_id)

    _guard(st, _run)


@defense_app.command("gateway")
def cmd_defense_gateway(ctx: typer.Context) -> None:
    """Inspect Generic MCP Security Gateway health, supported protocol versions, and SDK status."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_gateway(st.out, client)

    _guard(st, _run)


@defense_app.command("journal")
def cmd_defense_journal(
    ctx: typer.Context,
    state: str | None = typer.Option(None, "--state", help="Filter by 9-state execution journal status."),
    run_id: str | None = typer.Option(None, "--run-id", help="Filter journal records by run ID."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages."),
    limit: int = typer.Option(50, "--limit", help="Maximum records to return (1-500)."),
) -> None:
    """List crash-consistent 9-state execution journal records."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_journal(
                st.out,
                client,
                state=state,
                run_id=run_id,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
            )

    _guard(st, _run)


@defense_app.command("unknown-outcomes")
def cmd_defense_unknown_outcomes(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID filter."),
    limit: int = typer.Option(50, "--limit", help="Maximum records to return (1-200)."),
) -> None:
    """List ambiguous OUTCOME_UNKNOWN execution records requiring operator investigation."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_unknown_outcomes(st.out, client, run_id=run_id, limit=limit)

    _guard(st, _run)


@defense_app.command("adapters")
def cmd_defense_adapters(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID for containment inventory."),
) -> None:
    """Inspect trusted identity, OIDC approval, synthetic revocation, and runtime isolation adapters."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_adapters(st.out, client, run_id=run_id)

    _guard(st, _run)


@defense_app.command("pool")
def cmd_defense_pool(ctx: typer.Context) -> None:
    """Display PostgreSQL connection pool (psycopg_pool) and invalidation-coherent cache telemetry."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_pool(st.out, client)

    _guard(st, _run)


@defense_app.command("shadow-reports")
def cmd_defense_shadow_reports(ctx: typer.Context) -> None:
    """List shadow evaluation harness summary reports and actual elapsed durations."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_shadow_reports(st.out, client)

    _guard(st, _run)


@defense_app.command("tenants")
def cmd_defense_tenants(ctx: typer.Context) -> None:
    """List tenant workspaces and supported RBAC roles (read-only)."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(st.out, client.list_defense_tenants(), title="Tenant Inventory")

    _guard(st, _run)


@defense_app.command("identity-providers")
def cmd_defense_identity_providers(ctx: typer.Context) -> None:
    """Inspect enterprise identity provider adapter capabilities and validation disclosures."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(st.out, client.list_identity_providers(), title="Identity Providers")

    _guard(st, _run)


@defense_app.command("identity-ops")
def cmd_defense_identity_ops(
    ctx: typer.Context,
    tenant_id: str | None = typer.Option(None, "--tenant-id", help="Optional tenant filter."),
) -> None:
    """Inspect identity containment operation states and reconciliation history."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(
                st.out, client.list_identity_operations(tenant_id=tenant_id), title="Identity Operations"
            )

    _guard(st, _run)


@defense_app.command("workloads")
def cmd_defense_workloads(
    ctx: typer.Context,
    tenant_id: str | None = typer.Option(None, "--tenant-id", help="Optional tenant filter."),
) -> None:
    """List registered disposable workloads and container isolation status."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(
                st.out, client.list_managed_workloads(tenant_id=tenant_id), title="Managed Workloads"
            )

    _guard(st, _run)


@defense_app.command("network-egress")
def cmd_defense_network_egress(ctx: typer.Context) -> None:
    """Inspect default-deny disposable network egress containment posture."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(st.out, client.get_network_containment(), title="Network Egress Containment")

    _guard(st, _run)


@defense_app.command("cache-health")
def cmd_defense_cache_health(ctx: typer.Context) -> None:
    """Inspect distributed PostgreSQL authority cache generation and invalidation health."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(st.out, client.get_distributed_cache_health(), title="Distributed Cache Health")

    _guard(st, _run)


@defense_app.command("rate-limits")
def cmd_defense_rate_limits(ctx: typer.Context) -> None:
    """Inspect shared multi-instance rate limiter configuration and counters."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(st.out, client.get_shared_rate_limits(), title="Shared Rate Limits")

    _guard(st, _run)


@defense_app.command("distributed-containment")
def cmd_defense_distributed_containment(ctx: typer.Context) -> None:
    """Inspect distributed multi-gateway containment intents and acknowledgments."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_defense_v140_panel(
                st.out, client.get_distributed_containment(), title="Distributed Containment"
            )

    _guard(st, _run)


def _register_v150_swarm_cli_commands() -> None:
    specs = [
        ("swarm-inventory", "inventory", "Swarm Inventory"),
        ("temporal-authority", "temporal-authority-graph", "Temporal Authority Graph"),
        ("effective-authority", "effective-authority", "Effective Authority"),
        ("blast-radius", "blast-radius", "Blast Radius Estimate"),
        ("swarm-signals", "signals", "Correlated Security Signals"),
        ("swarm-plans", "plans", "Swarm Containment Plans"),
        ("swarm-executions", "executions", "Verified Containment Executions"),
        ("verification-evidence", "verification-evidence", "Containment Verification Evidence"),
        ("collateral-impact", "collateral-impact", "Collateral-Impact Metrics"),
        ("recovery-status", "recovery-status", "Recovery & Reconciliation Status"),
        ("machine-speed-metrics", "machine-speed-metrics", "Machine-Speed Response Metrics"),
    ]
    for cmd_name, endpoint_suffix, panel_title in specs:
        def _make_cmd(ep: str = endpoint_suffix, ttl: str = panel_title) -> object:
            def _cmd(
                ctx: typer.Context,
                tenant_id: str | None = typer.Option(None, "--tenant-id", help="Optional tenant scope."),
            ) -> None:
                st = _state(ctx)

                def _run() -> None:
                    client, _cfg, _auth = st.make_client()
                    with client:
                        execute_defense_v140_panel(
                            st.out, client.get_swarm_defense_endpoint(ep, tenant_id=tenant_id), title=ttl
                        )

                _guard(st, _run)

            _cmd.__doc__ = f"Inspect {ttl} (read-only v1.5.0 Operator API)."
            return _cmd

        defense_app.command(cmd_name)(_make_cmd())


_register_v150_swarm_cli_commands()


def _register_v160_ops_cli_commands() -> None:
    ops_specs = [
        ("ops-db-health", "database-health", "Database Health"),
        ("ops-pool-saturation", "pool-saturation", "Pool Saturation"),
        ("ops-outbox-status", "outbox-status", "Outbox & Queue Status"),
        ("ops-replica-health", "replica-health", "Replica Health"),
        ("ops-auth-consistency", "authorization-consistency", "Authorization Consistency"),
        ("ops-unknown-outcomes", "unknown-outcomes", "Unknown Execution Outcomes"),
        ("ops-evidence-integrity", "evidence-integrity", "Evidence Integrity"),
        ("ops-backup-status", "backup-verification", "Backup Verification"),
        ("ops-recovery-status", "recovery-status", "Operational Recovery Status"),
        ("ops-perf-metrics", "performance-metrics", "Operational Performance Metrics"),
    ]
    for cmd_name, endpoint_suffix, panel_title in ops_specs:
        def _make_ops_cmd(ep: str = endpoint_suffix, ttl: str = panel_title) -> object:
            def _cmd(
                ctx: typer.Context,
                tenant_id: str | None = typer.Option(None, "--tenant-id", help="Optional tenant scope."),
            ) -> None:
                st = _state(ctx)

                def _run() -> None:
                    client, _cfg, _auth = st.make_client()
                    with client:
                        execute_defense_v140_panel(
                            st.out, client.get_ops_defense_endpoint(ep, tenant_id=tenant_id), title=ttl
                        )

                _guard(st, _run)

            _cmd.__doc__ = f"Inspect {ttl} (read-only v1.6.0 Operator API)."
            return _cmd

        defense_app.command(cmd_name)(_make_ops_cmd())


_register_v160_ops_cli_commands()


@approvals_app.command("list")
def cmd_approvals_list(
    ctx: typer.Context,
    status: str | None = typer.Option(
        None,
        "--status",
        help="Filter by approval status (PENDING, APPROVED, REJECTED, EXPIRED, CANCELLED, CONSUMED).",
    ),
    run_id: str | None = typer.Option(None, "--run-id", help="Filter approvals by run ID."),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages."),
    limit: int = typer.Option(50, "--limit", help="Maximum approvals to return (1-500)."),
) -> None:
    """List Runtime Defense human approval requests."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_approvals_list(
                st.out,
                client,
                status=status,
                run_id=run_id,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
            )

    _guard(st, _run)


@approvals_app.command("inspect")
def cmd_approvals_inspect(
    ctx: typer.Context,
    approval_id: str = typer.Argument(..., help="Approval request ID."),
) -> None:
    """Inspect a specific Runtime Defense approval request and its human approver audit trail."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_approvals_inspect(st.out, client, approval_id=approval_id)

    _guard(st, _run)


@containment_app.command("list")
def cmd_containment_list(
    ctx: typer.Context,
    run_id: str | None = typer.Option(None, "--run-id", help="Filter containment records by run ID."),
    target_type: str | None = typer.Option(
        None,
        "--target-type",
        help="Filter by target type (AGENT, GRANT, DELEGATION, SWARM_CLUSTER).",
    ),
    target_id: str | None = typer.Option(None, "--target-id", help="Filter by target entity ID."),
    status: str | None = typer.Option(
        None,
        "--status",
        help="Filter by status (ACTIVE, RESUMED, ADVISORY).",
    ),
    cursor: str | None = typer.Option(None, "--cursor", help="Signed pagination cursor."),
    all_pages: bool = typer.Option(False, "--all-pages", help="Fetch all historical pages."),
    limit: int = typer.Option(50, "--limit", help="Maximum records to return (1-500)."),
) -> None:
    """List cooperative synthetic containment actions, delegation freezes, and swarm recommendations."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_containment_list(
                st.out,
                client,
                run_id=run_id,
                target_type=target_type,
                target_id=target_id,
                status=status,
                cursor=cursor,
                all_pages=all_pages,
                limit=limit,
            )

    _guard(st, _run)


@containment_app.command("inspect")
def cmd_containment_inspect(
    ctx: typer.Context,
    containment_id: str = typer.Argument(..., help="Containment record ID."),
) -> None:
    """Inspect a specific cooperative synthetic containment action and its correlated evidence."""
    st = _state(ctx)

    def _run() -> None:
        client, _cfg, _auth = st.make_client()
        with client:
            execute_containment_inspect(st.out, client, containment_id=containment_id)

    _guard(st, _run)


@export_app.command("incident")
def cmd_export_incident(
    ctx: typer.Context,
    incident_id: str = typer.Argument(..., help="Correlated incident ID to export."),
    output_dir: Path = typer.Option(
        Path("./abbx-exports"),
        "--output-dir",
        "-o",
        help="Destination parent directory for the forensic export bundle.",
    ),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID to scope lookup."),
    overwrite: bool = typer.Option(False, "--overwrite", help="Allow overwriting an existing export bundle."),
) -> None:
    """Export an incident forensic evidence bundle (JSON, JSONL, CSV, metadata, MANIFEST.sha256)."""
    st = _state(ctx)

    def _run() -> None:
        client, cfg, _auth = st.make_client()
        with client:
            execute_export_incident(
                st.out,
                client,
                cfg,
                incident_id=incident_id,
                output_dir=output_dir,
                run_id=run_id,
                overwrite=overwrite,
            )

    _guard(st, _run)


@export_app.command("run")
def cmd_export_run(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Agent execution run ID to export."),
    output_dir: Path = typer.Option(
        Path("./abbx-exports"),
        "--output-dir",
        "-o",
        help="Destination parent directory for the forensic export bundle.",
    ),
    resource_id: str | None = typer.Option(None, "--resource-id", help="Optional target resource ID."),
    overwrite: bool = typer.Option(False, "--overwrite", help="Allow overwriting an existing export bundle."),
) -> None:
    """Export a run forensic evidence bundle (JSON, JSONL, CSV, metadata, MANIFEST.sha256)."""
    st = _state(ctx)

    def _run() -> None:
        client, cfg, _auth = st.make_client()
        with client:
            execute_export_run(
                st.out,
                client,
                cfg,
                run_id=run_id,
                output_dir=output_dir,
                resource_id=resource_id,
                overwrite=overwrite,
            )

    _guard(st, _run)


def run() -> None:
    """Entry point invoked by `abbx` console script and `python -m abbx_cli`."""
    app()
