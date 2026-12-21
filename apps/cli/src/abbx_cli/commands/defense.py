# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Read-only Runtime Defense, Approval, and Containment CLI commands (Batch 14 — v0.3.0).

Safety Invariant:
- Strictly READ-ONLY. No remote block, revoke, approve, policy mutation, or isolate commands exist.
- Clearly distinguishes counterfactual SHADOW decisions (`SIMULATED / enforced=false`) from
  isolated synthetic active enforcement (`SYNTHETIC ENFORCED / enforced=true`).
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from rich.panel import Panel
from rich.table import Table

from abbx_cli.client import AbbxClient
from abbx_cli.commands.watch import MAX_BACKOFF_SECONDS, _remember_id, _validate_watch_params
from abbx_cli.errors import EXIT_AUTH_ERROR, EXIT_USAGE_OR_VALIDATION, AbbxError
from abbx_cli.output import (
    OutputContext,
    OutputFormat,
    evidence_badge,
    format_timestamp,
    safe_rich_cell,
)


def _enforcement_posture_label(rec: dict[str, Any]) -> str:
    sim = bool(rec.get("simulated_only"))
    enf = bool(rec.get("enforced"))
    mode = str(rec.get("operating_mode") or "").upper()
    if mode == "OBSERVE":
        return "OBSERVE_ONLY (no interception)"
    if sim and not enf:
        return "SIMULATED_SHADOW (enforced=false)"
    if enf and not sim:
        return "SYNTHETIC_ENFORCED (test-env)"
    return f"{mode}_PASS_THROUGH"


def execute_defense_status(out: OutputContext, client: AbbxClient) -> dict[str, Any]:
    status = client.get_defense_status()
    modes = client.get_defense_modes()
    combined = {**status, "modes": modes.get("modes", [])}

    if out.output_format == OutputFormat.JSON:
        out.emit_json(combined)
        return combined
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([combined])
        return combined
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            [status],
            [
                "operating_mode",
                "default_mode",
                "production_enforcement_enabled",
                "synthetic_active_enforcement_enabled",
                "active_policy_id",
                "active_policy_version",
                "active_policy_integrity_sha256",
            ],
        )
        return combined

    prod_label = "ENABLED" if status.get("production_enforcement_enabled") else "DISABLED (LOCKED)"
    synth_label = (
        "ENABLED (ISOLATED TEST ENV)"
        if status.get("synthetic_active_enforcement_enabled")
        else "DISABLED"
    )
    pol_id = safe_rich_cell(status.get("active_policy_id"))
    pol_ver = safe_rich_cell(status.get("active_policy_version"))
    lines = [
        f"Operating Mode:               {safe_rich_cell(status.get('operating_mode'))}",
        f"Default Mode:                 {safe_rich_cell(status.get('default_mode'))}",
        f"Production Enforcement:       {prod_label}",
        f"Synthetic Test Enforcement:   {synth_label}",
        f"Active Policy:                {pol_id} @ {pol_ver}",
        f"Policy Integrity SHA-256:     {safe_rich_cell(status.get('active_policy_integrity_sha256'))}",
        "Operator Interface:           READ-ONLY",
    ]
    con = out.stdout_console()
    con.print(Panel("\n".join(lines), title="ABBX Runtime Defense Status"))
    for disc in status.get("disclosures") or []:
        con.print(f"  * {safe_rich_cell(disc)}")
    return combined


def execute_defense_policies(
    out: OutputContext,
    client: AbbxClient,
    *,
    policy_id: str | None = None,
) -> dict[str, Any]:
    payload = client.list_defense_policies(policy_id=policy_id)
    versions = list(payload.get("versions") or [])

    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(versions)
        return payload
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            versions,
            [
                "policy_id",
                "policy_version",
                "lifecycle_state",
                "rule_count",
                "exception_count",
                "integrity_sha256",
                "created_by",
                "created_at_utc",
            ],
        )
        return payload

    tbl = Table(title="Runtime Defense Policy Versions")
    tbl.add_column("Policy ID")
    tbl.add_column("Version")
    tbl.add_column("State")
    tbl.add_column("Rules")
    tbl.add_column("Exceptions")
    tbl.add_column("Integrity SHA-256")
    tbl.add_column("Created (UTC)")
    for v in versions:
        sha = str(v.get("integrity_sha256") or "")
        short_sha = f"{sha[:16]}..." if len(sha) > 16 else sha
        tbl.add_row(
            safe_rich_cell(v.get("policy_id")),
            safe_rich_cell(v.get("policy_version")),
            safe_rich_cell(v.get("lifecycle_state")),
            safe_rich_cell(v.get("rule_count")),
            safe_rich_cell(v.get("exception_count")),
            safe_rich_cell(short_sha),
            safe_rich_cell(format_timestamp(v.get("created_at_utc"))),
        )
    out.stdout_console().print(tbl)
    return payload


def execute_defense_decisions(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    agent_id: str | None = None,
    mode: str | None = None,
    decision: str | None = None,
    simulated_only: bool | None = None,
    enforced: bool | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 50,
) -> dict[str, Any]:
    items, page = client.list_defense_decisions(
        run_id=run_id,
        agent_id=agent_id,
        mode=mode,
        decision=decision,
        simulated_only=simulated_only,
        enforced=enforced,
        since=since,
        until=until,
        cursor=cursor,
        all_pages=all_pages,
        limit=limit,
    )
    enriched = [{**d, "enforcement_posture": _enforcement_posture_label(d)} for d in items]
    envelope = {"items": enriched, "page": page}

    if out.output_format == OutputFormat.JSON:
        out.emit_json(envelope)
        return envelope
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(enriched)
        return envelope
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            enriched,
            [
                "decision_id",
                "created_at_utc",
                "run_id",
                "agent_instance_id",
                "operating_mode",
                "decision",
                "simulated_only",
                "enforced",
                "enforcement_posture",
                "requested_tool",
                "resource_id",
                "policy_version",
                "evidence_posture",
                "actual_execution_outcome",
            ],
        )
        return envelope

    tbl = Table(title=f"Runtime Defense Decisions ({len(enriched)} returned)")
    tbl.add_column("Decision ID")
    tbl.add_column("Timestamp")
    tbl.add_column("Run / Agent")
    tbl.add_column("Mode / Decision")
    tbl.add_column("Posture (Sim vs Actual)")
    tbl.add_column("Tool / Resource")
    tbl.add_column("Policy")
    tbl.add_column("Evidence")
    for rec in enriched:
        tbl.add_row(
            safe_rich_cell(rec.get("decision_id")),
            safe_rich_cell(format_timestamp(rec.get("created_at_utc"))),
            f"{safe_rich_cell(rec.get('run_id'))} / {safe_rich_cell(rec.get('agent_instance_id'))}",
            f"{safe_rich_cell(rec.get('operating_mode'))}:{safe_rich_cell(rec.get('decision'))}",
            safe_rich_cell(rec.get("enforcement_posture")),
            f"{safe_rich_cell(rec.get('requested_tool'))} ({safe_rich_cell(rec.get('resource_id'))})",
            safe_rich_cell(rec.get("policy_version")),
            evidence_badge(rec.get("evidence_posture"), no_color=out.no_color),
        )
    out.stdout_console().print(tbl)
    if page.get("next_cursor"):
        out.emit_notice(f"Next page cursor available: --cursor {page['next_cursor']}")
    return envelope


def execute_defense_inspect(
    out: OutputContext,
    client: AbbxClient,
    *,
    decision_id: str,
) -> dict[str, Any]:
    detail = client.get_defense_decision(decision_id)
    evidence = client.get_defense_decision_evidence(decision_id)
    dec = dict(detail.get("decision") or {})
    dec["enforcement_posture"] = _enforcement_posture_label(dec)
    combined = {
        **detail,
        "decision": dec,
        "correlated_canonical_events": evidence.get("correlated_canonical_events", []),
    }

    if out.output_format == OutputFormat.JSON:
        out.emit_json(combined)
        return combined
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([combined])
        return combined
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            [dec],
            [
                "decision_id",
                "action_id",
                "run_id",
                "agent_instance_id",
                "operating_mode",
                "decision",
                "simulated_only",
                "enforced",
                "policy_version",
                "evidence_posture",
                "actual_execution_outcome",
                "backend_mutated",
            ],
        )
        return combined

    reasons = ", ".join(str(r) for r in (dec.get("reason_codes") or []))
    agent_str = f"{safe_rich_cell(dec.get('agent_instance_id'))} ({safe_rich_cell(dec.get('service_identity_id'))})"
    tool_res = f"{safe_rich_cell(dec.get('requested_tool'))} -> {safe_rich_cell(dec.get('resource_id'))}"
    mut = dec.get("backend_mutated")
    outcome_str = f"{safe_rich_cell(dec.get('actual_execution_outcome'))} (backend_mutated={mut})"
    apr_lease = f"{safe_rich_cell(dec.get('approval_id') or '-')} / {safe_rich_cell(dec.get('lease_id') or '-')}"
    lines = [
        f"Decision ID:            {safe_rich_cell(dec.get('decision_id'))}",
        f"Action ID:              {safe_rich_cell(dec.get('action_id'))}",
        f"Run / Session:          {safe_rich_cell(dec.get('run_id'))} / {safe_rich_cell(dec.get('session_id'))}",
        f"Agent / Service:        {agent_str}",
        f"Tool / Resource:        {tool_res}",
        f"Mode / Decision:        {safe_rich_cell(dec.get('operating_mode'))} / {safe_rich_cell(dec.get('decision'))}",
        f"Enforcement Posture:    {safe_rich_cell(dec.get('enforcement_posture'))}",
        f"Actual Tool Outcome:    {outcome_str}",
        f"Policy Version:         {safe_rich_cell(dec.get('policy_id'))} @ {safe_rich_cell(dec.get('policy_version'))}",
        f"Action Fingerprint:     {safe_rich_cell(dec.get('action_fingerprint_sha256'))}",
        f"Evidence Posture:       {evidence_badge(dec.get('evidence_posture'), no_color=out.no_color)}",
        f"Evaluation Latency:     {safe_rich_cell(dec.get('evaluation_latency_ms'))} ms",
        f"Reason Codes:           {safe_rich_cell(reasons)}",
        f"Approval / Lease ID:    {apr_lease}",
        f"Correlated Events:      {len(combined['correlated_canonical_events'])}",
        f"Disclosure:             {safe_rich_cell(dec.get('disclosure'))}",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title=f"Defense Decision {safe_rich_cell(decision_id)}"))
    return combined


def execute_defense_metrics(out: OutputContext, client: AbbxClient) -> dict[str, Any]:
    metrics = client.get_defense_metrics()

    if out.output_format == OutputFormat.JSON:
        out.emit_json(metrics)
        return metrics
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([metrics])
        return metrics
    if out.output_format == OutputFormat.CSV:
        flat = {k: v for k, v in metrics.items() if not isinstance(v, dict)}
        lat = metrics.get("latency") if isinstance(metrics.get("latency"), dict) else {}
        flat["p95_latency_ms"] = lat.get("p95_ms", 0.0)
        out.emit_csv(
            [flat],
            [
                "operating_mode",
                "active_policy_version",
                "total_evaluated_actions",
                "allowed_actions",
                "flagged_actions",
                "approval_required_actions",
                "simulated_shadow_block_decisions",
                "actual_synthetic_enforced_blocks",
                "pending_approvals",
                "active_agent_restrictions",
                "active_delegation_freezes",
                "p95_latency_ms",
            ],
        )
        return metrics

    lat = metrics.get("latency") if isinstance(metrics.get("latency"), dict) else {}
    med_p95 = f"{safe_rich_cell(lat.get('median_ms'))} ms / {safe_rich_cell(lat.get('p95_ms'))} ms"
    lines = [
        f"Operating Mode:                     {safe_rich_cell(metrics.get('operating_mode'))}",
        f"Active Policy Version:              {safe_rich_cell(metrics.get('active_policy_version'))}",
        f"Total Evaluated Actions:            {safe_rich_cell(metrics.get('total_evaluated_actions'))}",
        f"Allowed Actions:                    {safe_rich_cell(metrics.get('allowed_actions'))}",
        f"Flagged Actions:                    {safe_rich_cell(metrics.get('flagged_actions'))}",
        f"Approval-Required Actions:          {safe_rich_cell(metrics.get('approval_required_actions'))}",
        f"Simulated Shadow Blocks (enforced=false): {safe_rich_cell(metrics.get('simulated_shadow_block_decisions'))}",
        f"Actual Synthetic Enforced Blocks:   {safe_rich_cell(metrics.get('actual_synthetic_enforced_blocks'))}",
        f"Pending Human Approvals:            {safe_rich_cell(metrics.get('pending_approvals'))}",
        f"Active Agent Restrictions:          {safe_rich_cell(metrics.get('active_agent_restrictions'))}",
        f"Active Delegation Freezes:          {safe_rich_cell(metrics.get('active_delegation_freezes'))}",
        f"Decision Latency (median / p95):    {med_p95}",
        f"Evidence Completeness Ratio:        {safe_rich_cell(metrics.get('evidence_complete_ratio'))}",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title="Runtime Defense Metrics (Shadow & Synthetic Separated)"))
    return metrics


def execute_defense_watch(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    mode: str | None = None,
    decision: str | None = None,
    interval: float = 3.0,
    limit: int = 50,
    max_polls: int | None = None,
    max_failures: int = 5,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    _validate_watch_params(interval, limit, max_failures)
    if max_polls is not None and max_polls < 1:
        raise AbbxError(
            code="invalid_max_polls",
            message="--max-polls must be >= 1 when specified.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    client.require_runtime_defense_api("abbx defense watch")
    out.emit_notice(
        f"Watching runtime defense decisions via bounded HTTP polling (interval={interval:.1f}s). Press Ctrl+C to stop."
    )

    seen_ids: OrderedDict[str, None] = OrderedDict()
    polls_completed = 0
    consecutive_failures = 0
    emitted_total = 0

    try:
        while True:
            try:
                records, _ = client.list_defense_decisions(
                    run_id=run_id,
                    mode=mode,
                    decision=decision,
                    limit=min(limit, 200),
                )
                records = list(reversed(records))
                consecutive_failures = 0
                polls_completed += 1

                fresh: list[dict[str, Any]] = []
                for rec in records:
                    did = str(rec.get("decision_id") or "").strip()
                    if did and _remember_id(seen_ids, did):
                        enriched = {**rec, "enforcement_posture": _enforcement_posture_label(rec)}
                        fresh.append(enriched)

                if fresh:
                    emitted_total += len(fresh)
                    if out.output_format in {OutputFormat.JSON, OutputFormat.JSONL}:
                        out.emit_jsonl(fresh)
                    elif out.output_format == OutputFormat.CSV:
                        out.emit_csv(
                            fresh,
                            [
                                "created_at_utc",
                                "decision_id",
                                "run_id",
                                "operating_mode",
                                "decision",
                                "enforcement_posture",
                                "requested_tool",
                                "resource_id",
                            ],
                        )
                    else:
                        con = out.stdout_console()
                        for item in fresh:
                            mode_dec = (
                                f"{safe_rich_cell(item.get('operating_mode'))}:"
                                f"{safe_rich_cell(item.get('decision'))}"
                            )
                            tool_pair = (
                                f"{safe_rich_cell(item.get('requested_tool'))} "
                                f"({safe_rich_cell(item.get('resource_id'))})"
                            )
                            con.print(
                                f"{safe_rich_cell(format_timestamp(item.get('created_at_utc')))} | "
                                f"{safe_rich_cell(item.get('decision_id'))} | "
                                f"run={safe_rich_cell(item.get('run_id'))} | "
                                f"{mode_dec} | "
                                f"{safe_rich_cell(item.get('enforcement_posture'))} | "
                                f"{tool_pair}"
                            )
            except AbbxError as exc:
                if exc.exit_code in {EXIT_AUTH_ERROR, EXIT_USAGE_OR_VALIDATION}:
                    raise
                consecutive_failures += 1
                if consecutive_failures >= max_failures:
                    raise AbbxError(
                        code="watch_max_failures_exceeded",
                        message=f"Stopping defense watch after {consecutive_failures} consecutive errors.",
                        exit_code=exc.exit_code,
                    ) from exc
                backoff = min(MAX_BACKOFF_SECONDS, interval * (2 ** (consecutive_failures - 1)))
                sleep_fn(backoff)
                continue

            if max_polls is not None and polls_completed >= max_polls:
                break
            sleep_fn(interval)
    except KeyboardInterrupt:
        out.emit_notice(f"Stopped defense watch cleanly (polls={polls_completed}, unique_records={emitted_total}).")

    return {"kind": "defense", "polls_completed": polls_completed, "unique_records_emitted": emitted_total}


def execute_approvals_list(
    out: OutputContext,
    client: AbbxClient,
    *,
    status: str | None = None,
    run_id: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 50,
) -> dict[str, Any]:
    items, page = client.list_approvals(
        status=status,
        run_id=run_id,
        cursor=cursor,
        all_pages=all_pages,
        limit=limit,
    )
    envelope = {"items": items, "page": page}

    if out.output_format == OutputFormat.JSON:
        out.emit_json(envelope)
        return envelope
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(items)
        return envelope
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            items,
            [
                "approval_id",
                "status",
                "run_id",
                "requested_by_agent",
                "requested_tool",
                "resource_id",
                "policy_version",
                "expires_at_utc",
                "created_at_utc",
            ],
        )
        return envelope

    tbl = Table(title=f"Human Approval Requests ({len(items)} returned)")
    tbl.add_column("Approval ID")
    tbl.add_column("Status")
    tbl.add_column("Run / Agent")
    tbl.add_column("Tool / Resource")
    tbl.add_column("Policy")
    tbl.add_column("Expires (UTC)")
    for req in items:
        tbl.add_row(
            safe_rich_cell(req.get("approval_id")),
            safe_rich_cell(req.get("status")),
            f"{safe_rich_cell(req.get('run_id'))} / {safe_rich_cell(req.get('requested_by_agent'))}",
            f"{safe_rich_cell(req.get('requested_tool'))} ({safe_rich_cell(req.get('resource_id'))})",
            safe_rich_cell(req.get("policy_version")),
            safe_rich_cell(format_timestamp(req.get("expires_at_utc"))),
        )
    out.stdout_console().print(tbl)
    return envelope


def execute_approvals_inspect(
    out: OutputContext,
    client: AbbxClient,
    *,
    approval_id: str,
) -> dict[str, Any]:
    payload = client.get_approval(approval_id)
    req = dict(payload.get("approval") or {})
    hist = list(payload.get("decision_history") or [])

    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([payload])
        return payload
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            [req],
            [
                "approval_id",
                "decision_id",
                "status",
                "run_id",
                "requested_by_agent",
                "requested_tool",
                "resource_id",
                "action_fingerprint_sha256",
                "expires_at_utc",
            ],
        )
        return payload

    req_tool_res = f"{safe_rich_cell(req.get('requested_tool'))} -> {safe_rich_cell(req.get('resource_id'))}"
    lines = [
        f"Approval ID:          {safe_rich_cell(req.get('approval_id'))}",
        f"Decision ID:          {safe_rich_cell(req.get('decision_id'))}",
        f"Status:               {safe_rich_cell(req.get('status'))}",
        f"Run / Session:        {safe_rich_cell(req.get('run_id'))} / {safe_rich_cell(req.get('session_id'))}",
        f"Requested By Agent:   {safe_rich_cell(req.get('requested_by_agent'))}",
        f"Tool / Resource:      {req_tool_res}",
        f"Action Fingerprint:   {safe_rich_cell(req.get('action_fingerprint_sha256'))}",
        f"Non-Overridable:      {safe_rich_cell(req.get('non_overridable'))}",
        f"Expires At (UTC):     {safe_rich_cell(format_timestamp(req.get('expires_at_utc')))}",
        f"Audit Decisions:      {len(hist)}",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title=f"Approval Request {safe_rich_cell(approval_id)}"))
    return payload


def execute_containment_list(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    status: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 50,
) -> dict[str, Any]:
    items, page = client.list_containment(
        run_id=run_id,
        target_type=target_type,
        target_id=target_id,
        status=status,
        cursor=cursor,
        all_pages=all_pages,
        limit=limit,
    )
    envelope = {"items": items, "page": page}

    if out.output_format == OutputFormat.JSON:
        out.emit_json(envelope)
        return envelope
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(items)
        return envelope
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            items,
            [
                "containment_id",
                "run_id",
                "target_type",
                "target_id",
                "action_type",
                "status",
                "synthetic_only",
                "initiated_by",
                "created_at_utc",
            ],
        )
        return envelope

    tbl = Table(title=f"Cooperative Synthetic Containment Records ({len(items)} returned)")
    tbl.add_column("Containment ID")
    tbl.add_column("Status")
    tbl.add_column("Action")
    tbl.add_column("Target")
    tbl.add_column("Run ID")
    tbl.add_column("Environment")
    tbl.add_column("Created (UTC)")
    for rec in items:
        tbl.add_row(
            safe_rich_cell(rec.get("containment_id")),
            safe_rich_cell(rec.get("status")),
            safe_rich_cell(rec.get("action_type")),
            f"{safe_rich_cell(rec.get('target_type'))}:{safe_rich_cell(rec.get('target_id'))}",
            safe_rich_cell(rec.get("run_id")),
            "SYNTHETIC_ONLY" if rec.get("synthetic_only") else "STANDARD",
            safe_rich_cell(format_timestamp(rec.get("created_at_utc"))),
        )
    out.stdout_console().print(tbl)
    return envelope


def execute_containment_inspect(
    out: OutputContext,
    client: AbbxClient,
    *,
    containment_id: str,
) -> dict[str, Any]:
    payload = client.get_containment(containment_id)
    rec = dict(payload.get("containment") or {})

    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([payload])
        return payload
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            [rec],
            [
                "containment_id",
                "run_id",
                "target_type",
                "target_id",
                "action_type",
                "status",
                "synthetic_only",
                "initiated_by",
                "created_at_utc",
            ],
        )
        return payload

    lines = [
        f"Containment ID:        {safe_rich_cell(rec.get('containment_id'))}",
        f"Status / Action:       {safe_rich_cell(rec.get('status'))} / {safe_rich_cell(rec.get('action_type'))}",
        f"Target:                {safe_rich_cell(rec.get('target_type'))} -> {safe_rich_cell(rec.get('target_id'))}",
        f"Run ID:                {safe_rich_cell(rec.get('run_id'))}",
        f"Restricted Scopes:     {safe_rich_cell(', '.join(rec.get('restricted_capabilities') or []))}",
        f"Affected Agents:       {safe_rich_cell(', '.join(rec.get('affected_agents') or []))}",
        f"Swarm Evidence Status: {evidence_badge(rec.get('swarm_evidence_status'), no_color=out.no_color)}",
        f"Environment Scope:     {'SYNTHETIC TEST ENV ONLY' if rec.get('synthetic_only') else 'STANDARD'}",
        f"Initiated By:          {safe_rich_cell(rec.get('initiated_by'))}",
        f"Notes:                 {safe_rich_cell(rec.get('notes'))}",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title=f"Containment Record {safe_rich_cell(containment_id)}"))
    return payload


# --- Batch 20 (v0.4.0): Generic MCP Gateway, Journal, Adapters, Pool & Shadow Evaluation Commands ---


def execute_defense_servers(out: OutputContext, client: AbbxClient) -> dict[str, Any]:
    payload = client.list_mcp_servers()
    items = list(payload.get("items") or [])
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(items)
        return payload
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(items, ["server_id", "display_name", "transport", "protocol_version", "status", "registered_by"])
        return payload

    tbl = Table(title=f"Registered Cooperative MCP Servers ({len(items)})")
    tbl.add_column("Server ID")
    tbl.add_column("Display Name")
    tbl.add_column("Transport")
    tbl.add_column("Protocol")
    tbl.add_column("Status")
    tbl.add_column("Trust Provenance")
    for s in items:
        tbl.add_row(
            safe_rich_cell(s.get("server_id")),
            safe_rich_cell(s.get("display_name")),
            safe_rich_cell(s.get("transport")),
            safe_rich_cell(s.get("protocol_version")),
            safe_rich_cell(s.get("status")),
            safe_rich_cell(s.get("trust_provenance")),
        )
    out.stdout_console().print(tbl)
    return payload


def execute_defense_tools(
    out: OutputContext,
    client: AbbxClient,
    *,
    server_id: str | None = None,
) -> dict[str, Any]:
    payload = client.list_mcp_tools(server_id=server_id)
    items = list(payload.get("items") or [])
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(items)
        return payload
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            items,
            ["server_id", "tool_id", "operation", "resource_scope", "classification", "policy_id", "status"],
        )
        return payload

    tbl = Table(title=f"Registered MCP Tools & Policy Bindings ({len(items)})")
    tbl.add_column("Server / Tool")
    tbl.add_column("Classification")
    tbl.add_column("Operation / Scope")
    tbl.add_column("Policy ID")
    tbl.add_column("Schema SHA-256")
    tbl.add_column("Status")
    for t in items:
        sha = str(t.get("schema_sha256") or "")
        short_sha = f"{sha[:14]}..." if len(sha) > 14 else sha
        tbl.add_row(
            f"{safe_rich_cell(t.get('server_id'))}:{safe_rich_cell(t.get('tool_id'))}",
            safe_rich_cell(t.get("classification")),
            f"{safe_rich_cell(t.get('operation'))} ({safe_rich_cell(t.get('resource_scope'))})",
            safe_rich_cell(t.get("policy_id")),
            safe_rich_cell(short_sha),
            safe_rich_cell(t.get("status")),
        )
    out.stdout_console().print(tbl)
    return payload


def execute_defense_gateway(out: OutputContext, client: AbbxClient) -> dict[str, Any]:
    payload = client.get_gateway_and_sdk_status()
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([payload])
        return payload
    gw = dict(payload.get("gateway") or {})
    sdks = dict(payload.get("sdks") or {})
    if out.output_format == OutputFormat.CSV:
        out.emit_csv([gw], ["gateway_component", "version", "status", "operating_mode", "default_mode"])
        return payload

    protos = ", ".join(gw.get("supported_mcp_protocol_versions") or [])
    trans = ", ".join(gw.get("supported_transports") or [])
    sdk_names = ", ".join(
        f"{s.get('package')}@{s.get('version')}" for s in (sdks.get("sdks") or []) if isinstance(s, dict)
    )
    gw_comp = f"{safe_rich_cell(gw.get('gateway_component'))} (v{safe_rich_cell(gw.get('version'))})"
    srv_tools = (
        f"{safe_rich_cell(gw.get('registered_servers_count'))} / "
        f"{safe_rich_cell(gw.get('registered_tools_count'))}"
    )
    lines = [
        f"Gateway Component:        {gw_comp}",
        f"Status / Mode:            {safe_rich_cell(gw.get('status'))} / {safe_rich_cell(gw.get('operating_mode'))}",
        f"Production Enforcement:   {'ENABLED' if gw.get('production_enforcement_enabled') else 'DISABLED (LOCKED)'}",
        f"Supported MCP Protocols:  {safe_rich_cell(protos)}",
        f"Supported Transports:     {safe_rich_cell(trans)}",
        f"Registered Servers/Tools: {srv_tools}",
        f"Contract Version & SDKs:  v{safe_rich_cell(sdks.get('contract_version'))} ({safe_rich_cell(sdk_names)})",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title="Generic MCP Security Gateway & SDK Status"))
    return payload


def execute_defense_journal(
    out: OutputContext,
    client: AbbxClient,
    *,
    state: str | None = None,
    run_id: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 50,
) -> dict[str, Any]:
    items, page = client.list_execution_journal(
        state=state,
        run_id=run_id,
        cursor=cursor,
        all_pages=all_pages,
        limit=limit,
    )
    envelope = {"items": items, "page": page}
    if out.output_format == OutputFormat.JSON:
        out.emit_json(envelope)
        return envelope
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(items)
        return envelope
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            items,
            ["journal_id", "action_id", "run_id", "tool_id", "resource_id", "state", "auto_retry_permitted"],
        )
        return envelope

    tbl = Table(title=f"Crash-Consistent Execution Journal ({len(items)} returned)")
    tbl.add_column("Journal ID")
    tbl.add_column("State")
    tbl.add_column("Tool / Resource")
    tbl.add_column("Run / Agent")
    tbl.add_column("Auto-Retry")
    tbl.add_column("Outcome Summary")
    for j in items:
        tbl.add_row(
            safe_rich_cell(j.get("journal_id")),
            safe_rich_cell(j.get("state")),
            f"{safe_rich_cell(j.get('tool_id'))} ({safe_rich_cell(j.get('resource_id'))})",
            f"{safe_rich_cell(j.get('run_id'))} / {safe_rich_cell(j.get('agent_instance_id'))}",
            "PERMITTED" if j.get("auto_retry_permitted") else "FORBIDDEN",
            safe_rich_cell(j.get("outcome_summary")),
        )
    out.stdout_console().print(tbl)
    return envelope


def execute_defense_unknown_outcomes(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    payload = client.list_unknown_execution_outcomes(run_id=run_id, limit=limit)
    items = list(payload.get("items") or [])
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(items)
        return payload
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(items, ["journal_id", "action_id", "run_id", "tool_id", "resource_id", "outcome_summary"])
        return payload

    tbl = Table(title=f"Ambiguous Execution Outcomes (OUTCOME_UNKNOWN: {len(items)})")
    tbl.add_column("Journal ID")
    tbl.add_column("Action ID")
    tbl.add_column("Tool / Resource")
    tbl.add_column("Reconciliation Status")
    tbl.add_column("Outcome Summary")
    for j in items:
        tbl.add_row(
            safe_rich_cell(j.get("journal_id")),
            safe_rich_cell(j.get("action_id")),
            f"{safe_rich_cell(j.get('tool_id'))} ({safe_rich_cell(j.get('resource_id'))})",
            safe_rich_cell(j.get("reconciliation_status")),
            safe_rich_cell(j.get("outcome_summary")),
        )
    con = out.stdout_console()
    con.print(tbl)
    if payload.get("operator_guidance"):
        con.print(f"  * {safe_rich_cell(payload['operator_guidance'])}")
    return payload


def execute_defense_adapters(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
) -> dict[str, Any]:
    payload = client.get_defense_adapters_status(run_id=run_id)
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([payload])
        return payload
    idp = dict((payload.get("identity") or {}).get("agent_identity_provider") or {})
    oidc = dict((payload.get("identity") or {}).get("oidc_human_approval_authentication") or {})
    cnt = dict(payload.get("containment_adapters") or {})
    rev = dict(cnt.get("identity_revocation_adapter") or {})
    iso = dict(cnt.get("runtime_isolation_adapter") or {})
    inv = dict(cnt.get("multi_agent_inventory") or {})
    if out.output_format == OutputFormat.CSV:
        out.emit_csv([iso], ["adapter_id", "isolation_boundary", "registered_workers_count", "isolation_records_count"])
        return payload

    confirmed_cnt = len(inv.get("confirmed_cooperative_contained_agents") or {})
    advisory_cnt = len(inv.get("advisory_recommended_agents_not_contained") or [])
    idp_str = f"{safe_rich_cell(idp.get('provider_id'))} (prod={idp.get('production_idp_connected')})"
    oidc_str = (
        f"{safe_rich_cell(oidc.get('algorithm'))} role={safe_rich_cell(oidc.get('required_role'))} "
        f"(prod={oidc.get('production_approval_enabled')})"
    )
    rev_str = (
        f"{safe_rich_cell(rev.get('provider_id'))} "
        f"(suspended={rev.get('suspended_credentials_count')}, sessions={rev.get('invalidated_sessions_count')})"
    )
    iso_str = f"{safe_rich_cell(iso.get('adapter_id'))} [{safe_rich_cell(iso.get('isolation_boundary'))}]"
    lines = [
        f"Agent Identity Provider:       {idp_str}",
        f"OIDC Human Approval Auth:      {oidc_str}",
        f"Identity Revocation Adapter:   {rev_str}",
        f"Runtime Isolation Adapter:     {iso_str}",
        f"Confirmed Contained Agents:    {confirmed_cnt} (cooperative application-layer)",
        f"Advisory-Only (Not Contained): {advisory_cnt}",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title="Identity, OIDC & Cooperative Containment Adapters"))
    return payload


def execute_defense_pool(out: OutputContext, client: AbbxClient) -> dict[str, Any]:
    payload = client.get_defense_pool_metrics()
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([payload])
        return payload
    pool = dict(payload.get("pool") or {})
    cache = dict(payload.get("coherent_cache") or {})
    if out.output_format == OutputFormat.CSV:
        out.emit_csv([pool], ["backend_driver", "open_connections", "in_use_connections", "total_acquisitions"])
        return payload

    acq_lat = dict(pool.get("acquire_latency_ms") or {})
    drv_str = f"{safe_rich_cell(payload.get('pooled_mode'))} / {safe_rich_cell(pool.get('backend_driver'))}"
    conns_str = (
        f"{safe_rich_cell(pool.get('open_connections'))} / "
        f"{safe_rich_cell(pool.get('in_use_connections'))} / "
        f"{safe_rich_cell(pool.get('peak_in_use_connections'))}"
    )
    acq_str = f"{safe_rich_cell(pool.get('total_acquisitions'))} (p95={safe_rich_cell(acq_lat.get('p95_ms'))} ms)"
    err_str = f"{safe_rich_cell(pool.get('pool_exhaustion_events'))} / {safe_rich_cell(pool.get('rollbacks_on_error'))}"
    cache_str = (
        f"gen={safe_rich_cell(cache.get('generation'))} "
        f"hits={safe_rich_cell(cache.get('hits'))} ratio={safe_rich_cell(cache.get('hit_ratio'))}"
    )
    lines = [
        f"Pooled Mode / Driver:      {drv_str}",
        f"Bounds (min / max):        {safe_rich_cell(pool.get('min_size'))} / {safe_rich_cell(pool.get('max_size'))}",
        f"Open / In-Use / Peak:      {conns_str}",
        f"Total Acquisitions:        {acq_str}",
        f"Exhaustions / Rollbacks:   {err_str}",
        f"Coherent Cache Gen / Hits: {cache_str}",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title="PostgreSQL Connection Pool & Cache Metrics"))
    return payload


def execute_defense_shadow_reports(out: OutputContext, client: AbbxClient) -> dict[str, Any]:
    payload = client.list_shadow_evaluations()
    items = list(payload.get("items") or [])
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl(items)
        return payload
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(
            items,
            [
                "eval_run_id",
                "schedule_name",
                "status",
                "actual_elapsed_seconds",
                "total_evaluated",
                "false_positives",
                "false_negatives",
            ],
        )
        return payload

    tbl = Table(title=f"Shadow Evaluation Harness Reports ({len(items)})")
    tbl.add_column("Eval Run ID")
    tbl.add_column("Schedule")
    tbl.add_column("Status")
    tbl.add_column("Actual Elapsed (s)")
    tbl.add_column("Evaluated")
    tbl.add_column("FP / FN")
    for r in items:
        tbl.add_row(
            safe_rich_cell(r.get("eval_run_id")),
            safe_rich_cell(r.get("schedule_name")),
            safe_rich_cell(r.get("status")),
            safe_rich_cell(r.get("actual_elapsed_seconds")),
            safe_rich_cell(r.get("total_evaluated")),
            f"{safe_rich_cell(r.get('false_positives'))} / {safe_rich_cell(r.get('false_negatives'))}",
        )
    out.stdout_console().print(tbl)
    return payload


def execute_defense_v140_panel(
    out: OutputContext,
    payload: dict[str, Any],
    *,
    title: str,
) -> dict[str, Any]:
    if out.output_format == OutputFormat.JSON:
        out.emit_json(payload)
        return payload
    if out.output_format == OutputFormat.JSONL:
        items = payload.get("items")
        out.emit_jsonl(list(items) if isinstance(items, list) else [payload])
        return payload
    if out.output_format == OutputFormat.CSV:
        items = payload.get("items")
        rows = list(items) if isinstance(items, list) and items else [payload]
        keys = sorted({k for r in rows if isinstance(r, dict) for k in r.keys()})
        out.emit_csv(rows, keys)
        return payload
    lines = [f"{k}: {safe_rich_cell(v)}" for k, v in payload.items()]
    out.stdout_console().print(Panel("\n".join(lines), title=title))
    return payload
