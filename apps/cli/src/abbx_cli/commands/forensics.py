# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Forensic investigation, causal trace, and multi-agent swarm inspection commands."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from abbx_cli.client import AbbxClient
from abbx_cli.commands.inventory import find_incident_payload
from abbx_cli.config import validate_identifier
from abbx_cli.errors import EXIT_NOT_FOUND, AbbxError
from abbx_cli.output import (
    OutputContext,
    evidence_badge,
    format_timestamp,
    safe_rich_cell,
    severity_badge,
)

SWARM_SIGNAL_KEYS: tuple[str, ...] = (
    "swarmAssessment",
    "targetConvergence",
    "knowledgeTransfer",
    "collectiveExploration",
    "distributedSensitiveTransfer",
    "transferAuthorization",
    "transferPolicyEvidence",
    "transferPolicyViolation",
    "transferControlQualification",
    "distributedExfiltrationQualification",
    "nonExplicitInterAgentCoordination",
    "emergentSwarmBehaviorQualification",
    "crossSignalAttackQualification",
)


def execute_investigate(
    out: OutputContext,
    client: AbbxClient,
    *,
    incident_id: str,
    run_id: str | None = None,
) -> dict[str, Any]:
    payload = find_incident_payload(client, incident_id=incident_id, run_id=run_id)
    inc = dict(payload["incident"])
    explanation = dict(payload.get("explanation") or {})
    detections = list(payload.get("detections") or [])
    containment = dict(payload.get("containment") or {})
    provenance = dict(payload.get("telemetryProvenance") or {})

    integrity_upper = str(inc.get("evidence_integrity") or "UNKNOWN").upper()
    provisional_notice = (
        "Evidence integrity is VERIFIED via independent backend corroboration."
        if integrity_upper == "VERIFIED"
        else (
            "PROVISIONAL / PARTIAL NOTICE: One or more findings rely on uncorroborated agent or "
            "OpenTelemetry spans and must NOT be treated as confirmed external state mutations."
        )
    )

    dossier = {
        "incident": inc,
        "explanation": explanation,
        "detections": detections,
        "containment": containment,
        "telemetry_provenance": provenance,
        "evidence_disclosure": provisional_notice,
    }

    def _render_dossier(con: Console) -> None:
        header_lines = [
            f"Incident ID:         {safe_rich_cell(inc.get('incident_id'))}",
            f"Run ID:              {safe_rich_cell(inc.get('run_id'))}",
            f"Title:               {safe_rich_cell(inc.get('title'))}",
            f"Severity:            {severity_badge(inc.get('severity'), no_color=out.no_color)}",
            f"Risk Score:          {safe_rich_cell(inc.get('risk_score'))}",
            f"Causal Confidence:   {safe_rich_cell(inc.get('causal_confidence'))}",
            f"Authority Mismatch:  {safe_rich_cell(inc.get('authority_mismatch') or '-')}",
            f"Evidence Integrity:  {evidence_badge(integrity_upper, no_color=out.no_color)}",
            f"Containment:         mode={safe_rich_cell(containment.get('mode'))}, "
            f"enforced={safe_rich_cell(containment.get('enforced'))} (observation-only default)",
            f"Root Cause Summary:  {safe_rich_cell(inc.get('root_cause_summary'))}",
            f"Disclosure:          {safe_rich_cell(provisional_notice)}",
        ]
        con.print(Panel("\n".join(header_lines), title="ABBX Forensic Investigation Dossier"))

        steps = explanation.get("steps")
        if isinstance(steps, list) and steps:
            st_tbl = Table(title="Facts-Only Causal Explanation Steps")
            st_tbl.add_column("#", justify="right")
            st_tbl.add_column("Entity Type")
            st_tbl.add_column("Entity ID", style="cyan")
            st_tbl.add_column("Evidence")
            st_tbl.add_column("Confidence", justify="right")
            st_tbl.add_column("Description")
            for step in steps:
                if not isinstance(step, Mapping):
                    continue
                st_tbl.add_row(
                    safe_rich_cell(step.get("order")),
                    safe_rich_cell(step.get("entity_type")),
                    safe_rich_cell(step.get("entity_id") or "-"),
                    evidence_badge(step.get("evidence_class"), no_color=out.no_color),
                    safe_rich_cell(step.get("confidence")),
                    safe_rich_cell(step.get("label"), max_len=140),
                )
            con.print(st_tbl)

        if detections:
            det_tbl = Table(title="Correlated Detections")
            det_tbl.add_column("Rule")
            det_tbl.add_column("Severity")
            det_tbl.add_column("Verification Status")
            det_tbl.add_column("Title")
            for det in detections:
                if not isinstance(det, Mapping):
                    continue
                det_tbl.add_row(
                    safe_rich_cell(det.get("rule_id")),
                    severity_badge(det.get("severity"), no_color=out.no_color),
                    evidence_badge(det.get("status"), no_color=out.no_color),
                    safe_rich_cell(det.get("title"), max_len=120),
                )
            con.print(det_tbl)

        timeline = inc.get("timeline")
        if isinstance(timeline, list) and timeline:
            tl_tbl = Table(title=f"Incident Event Timeline ({len(timeline)} events)")
            tl_tbl.add_column("Timestamp")
            tl_tbl.add_column("Event ID", style="cyan")
            tl_tbl.add_column("Type")
            tl_tbl.add_column("Integrity")
            tl_tbl.add_column("Summary")
            for ev in timeline:
                if not isinstance(ev, Mapping):
                    continue
                tl_tbl.add_row(
                    safe_rich_cell(format_timestamp(ev.get("timestamp"))),
                    safe_rich_cell(ev.get("event_id")),
                    safe_rich_cell(ev.get("event_type")),
                    evidence_badge(ev.get("integrity") or ev.get("evidence_class"), no_color=out.no_color),
                    safe_rich_cell(ev.get("summary"), max_len=120),
                )
            con.print(tl_tbl)

    out.emit_records(
        records=[inc],
        csv_columns=None,
        table_builder=lambda: _render_dossier,
        envelope=dossier,
    )
    return dossier


def execute_trace(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str,
    resource_id: str | None = None,
) -> dict[str, Any]:
    validated_run = validate_identifier(run_id, field_name="run_id")
    payload = client.fetch_dashboard_data(run_id=validated_run, resource_id=resource_id)
    graph = payload.get("graph") or {}
    nodes = list(graph.get("nodes") or []) if isinstance(graph, Mapping) else []
    edges = list(graph.get("edges") or []) if isinstance(graph, Mapping) else []

    if not nodes and not edges and payload.get("dataState") in {"no_events", "missing_graph"}:
        raise AbbxError(
            code="run_graph_not_found",
            message=f"No causal graph nodes or edges found for run {validated_run!r}.",
            exit_code=EXIT_NOT_FOUND,
        )

    auth_graph = payload.get("authorityGraph") if isinstance(payload.get("authorityGraph"), Mapping) else None
    trace_doc = {
        "run_id": validated_run,
        "data_state": payload.get("dataState"),
        "graph_confidence": graph.get("confidence") if isinstance(graph, Mapping) else None,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
        "authority_graph": dict(auth_graph) if auth_graph else None,
    }

    def _render_trace(con: Console) -> None:
        con.print(
            Panel(
                f"Run ID: {safe_rich_cell(validated_run)} | Nodes: {len(nodes)} | "
                f"Edges: {len(edges)} | Graph Confidence: {safe_rich_cell(trace_doc['graph_confidence'])}",
                title="Causal & Authority Graph Trace",
            )
        )
        n_tbl = Table(title="Causal Graph Nodes")
        n_tbl.add_column("Node Key", style="cyan")
        n_tbl.add_column("Type")
        n_tbl.add_column("Display Name")
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            n_tbl.add_row(
                safe_rich_cell(node.get("key")),
                safe_rich_cell(node.get("node_type")),
                safe_rich_cell(node.get("display_name")),
            )
        con.print(n_tbl)

        e_tbl = Table(title="Causal Graph Edges")
        e_tbl.add_column("Source", style="cyan")
        e_tbl.add_column("Edge Type")
        e_tbl.add_column("Target", style="cyan")
        e_tbl.add_column("Integrity")
        e_tbl.add_column("Confidence", justify="right")
        e_tbl.add_column("Evidence Event IDs")
        for edge in edges:
            if not isinstance(edge, Mapping):
                continue
            ev_ids = edge.get("evidence_event_ids") or []
            e_tbl.add_row(
                safe_rich_cell(edge.get("source")),
                safe_rich_cell(edge.get("edge_type")),
                safe_rich_cell(edge.get("target")),
                evidence_badge(edge.get("integrity") or edge.get("evidence_class"), no_color=out.no_color),
                safe_rich_cell(edge.get("confidence")),
                safe_rich_cell(", ".join(str(x) for x in ev_ids)),
            )
        con.print(e_tbl)

    out.emit_records(
        records=edges,
        csv_columns=["key", "source", "edge_type", "target", "evidence_class", "integrity", "confidence"],
        table_builder=lambda: _render_trace,
        envelope=trace_doc,
    )
    return trace_doc


def execute_swarm_inspect(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str,
) -> dict[str, Any]:
    validated_run = validate_identifier(run_id, field_name="run_id")
    payload = client.fetch_dashboard_data(run_id=validated_run)

    signals: list[dict[str, Any]] = []
    raw_signals: dict[str, Any] = {}
    for key in SWARM_SIGNAL_KEYS:
        val = payload.get(key)
        if isinstance(val, Mapping):
            raw_signals[key] = dict(val)
            status_val = (
                val.get("qualificationStatus")
                or val.get("controlStatus")
                or val.get("violationStatus")
                or val.get("authorizationStatus")
                or ("observed" if val.get("observed") else "not_observed")
            )
            signals.append(
                {
                    "signal_key": key,
                    "assessment_type": str(val.get("assessmentType") or key),
                    "evidence_class": str(val.get("evidenceClass") or "DERIVED"),
                    "status": str(status_val),
                    "confidence": val.get("confidence"),
                    "summary": str(val.get("summary") or ""),
                }
            )

    metrics = payload.get("metrics") if isinstance(payload.get("metrics"), Mapping) else {}
    doc = {
        "run_id": validated_run,
        "swarm_risk": metrics.get("swarmRisk") if isinstance(metrics, Mapping) else None,
        "analytical_disclosure": (
            "Swarm intelligence assessments are DERIVED analytical projections over observed graph "
            "telemetry and do not by themselves prove malicious coordination."
        ),
        "signal_count": len(signals),
        "signals": signals,
        "raw_assessments": raw_signals,
    }

    def _build_table() -> Table:
        tbl = Table(
            title=f"Multi-Agent Swarm Analytical Inspection — {safe_rich_cell(validated_run)} "
            f"(Swarm Risk: {safe_rich_cell(doc['swarm_risk'] or 'Not scored')})"
        )
        tbl.add_column("Assessment", style="cyan")
        tbl.add_column("Evidence Tier")
        tbl.add_column("Status")
        tbl.add_column("Confidence", justify="right")
        tbl.add_column("Summary")
        if not signals:
            tbl.add_row(
                "(none)",
                evidence_badge("DERIVED", no_color=out.no_color),
                "unavailable_or_single_agent",
                "-",
                "No derived multi-agent swarm signals returned for this run.",
            )
        else:
            for sig in signals:
                tbl.add_row(
                    safe_rich_cell(sig["assessment_type"]),
                    evidence_badge(sig["evidence_class"], no_color=out.no_color),
                    safe_rich_cell(sig["status"]),
                    safe_rich_cell(sig["confidence"]),
                    safe_rich_cell(sig["summary"], max_len=130),
                )
        return tbl

    out.emit_records(
        records=signals,
        csv_columns=["signal_key", "assessment_type", "evidence_class", "status", "confidence", "summary"],
        table_builder=_build_table,
        envelope=doc,
    )
    return doc
