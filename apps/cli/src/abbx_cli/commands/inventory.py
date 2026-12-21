# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Inventory & record query commands (`runs`, `agents`, `events`, `detections`, `incidents`)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from rich.table import Table

from abbx_cli.client import AbbxClient, is_real_incident
from abbx_cli.config import validate_identifier
from abbx_cli.errors import EXIT_NOT_FOUND, EXIT_USAGE_OR_VALIDATION, AbbxError
from abbx_cli.output import (
    OutputContext,
    evidence_badge,
    format_timestamp,
    safe_rich_cell,
    severity_badge,
)


def _paginate(items: Sequence[dict[str, Any]], *, limit: int, offset: int) -> list[dict[str, Any]]:
    if limit < 1 or limit > 500:
        raise AbbxError(
            code="invalid_pagination",
            message="--limit must be between 1 and 500.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    if offset < 0:
        raise AbbxError(
            code="invalid_pagination",
            message="--offset must be >= 0.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    return list(items[offset : offset + limit])


def _require_operator_for_v11_flags(
    client: AbbxClient,
    *,
    cursor: str | None = None,
    all_pages: bool = False,
    agent_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    event_type: str | None = None,
    rule_id: str | None = None,
    status: str | None = None,
) -> None:
    if any([cursor, all_pages, agent_id, since, until, event_type, rule_id, status]):
        client.require_operator_api("Cursor pagination and server-side historical filters")


def execute_runs_list(
    out: OutputContext,
    client: AbbxClient,
    *,
    agent_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if client.supports_operator_api():
        items, page_meta = client.list_operator_runs(
            agent_id=agent_id,
            since=since,
            until=until,
            cursor=cursor,
            limit=limit,
            all_pages=all_pages,
        )
        page = items[offset:] if offset > 0 else items

        def _build_op_table() -> Table:
            tbl = Table(title=f"Discovered Agent Runs ({len(page)} returned via /operator/v1/runs)")
            tbl.add_column("Run ID", style="cyan")
            tbl.add_column("Events", justify="right")
            tbl.add_column("First Seen")
            tbl.add_column("Last Seen")
            tbl.add_column("Agents")
            tbl.add_column("Target Resources")
            for row in page:
                tbl.add_row(
                    safe_rich_cell(row.get("run_id")),
                    str(row.get("event_count", 0)),
                    safe_rich_cell(format_timestamp(row.get("first_seen"))),
                    safe_rich_cell(format_timestamp(row.get("last_seen"))),
                    safe_rich_cell(", ".join(str(x) for x in (row.get("agent_ids") or [])) or "-"),
                    safe_rich_cell(", ".join(str(x) for x in (row.get("resource_ids") or [])) or "-"),
                )
            return tbl

        out.emit_records(
            records=page,
            csv_columns=["run_id", "event_count", "first_seen", "last_seen", "agent_ids", "resource_ids"],
            table_builder=_build_op_table,
            envelope={
                "items": page,
                "count": len(page),
                "page": page_meta,
                "api_contract": "operator.v1",
            },
        )
        return page

    _require_operator_for_v11_flags(
        client,
        cursor=cursor,
        all_pages=all_pages,
        agent_id=agent_id,
        since=since,
        until=until,
    )
    runs, notice, _initial = client.discover_runs()
    normalized = [
        {
            "run_id": str(r.get("runId") or ""),
            "event_count": int(r.get("eventCount") or 0),
            "last_seen": str(r.get("lastSeen") or ""),
            "resource_ids": list(r.get("resourceIds") or []),
        }
        for r in runs
    ]
    page = _paginate(normalized, limit=limit, offset=offset)
    if notice:
        out.emit_notice(f"Note: {notice}")

    def _build_table() -> Table:
        tbl = Table(title=f"Discovered Agent Runs ({len(page)} of {len(normalized)})")
        tbl.add_column("Run ID", style="cyan")
        tbl.add_column("Events", justify="right")
        tbl.add_column("Last Seen")
        tbl.add_column("Target Resources")
        for row in page:
            tbl.add_row(
                safe_rich_cell(row["run_id"]),
                str(row["event_count"]),
                safe_rich_cell(format_timestamp(row["last_seen"])),
                safe_rich_cell(", ".join(str(x) for x in row["resource_ids"]) or "-"),
            )
        return tbl

    out.emit_records(
        records=page,
        csv_columns=["run_id", "event_count", "last_seen", "resource_ids"],
        table_builder=_build_table,
        envelope={
            "items": page,
            "count": len(page),
            "total_discovered": len(normalized),
            "offset": offset,
            "limit": limit,
            "discovery_notice": notice,
        },
    )
    return page


def execute_agents_list(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if client.supports_operator_api():
        items, page_meta = client.list_operator_agents(
            run_id=run_id,
            since=since,
            until=until,
            cursor=cursor,
            limit=limit,
            all_pages=all_pages,
        )
        normalized = [
            {
                "agent_key": f"agent:{row.get('agent_id')}",
                "agent_id": row.get("agent_id"),
                "display_name": row.get("agent_id"),
                "agent_definition_id": row.get("agent_definition_id"),
                "event_count": row.get("event_count", 0),
                "run_count": row.get("run_count", 0),
                "observed_in_runs": list(row.get("observed_in_runs") or []),
                "parent_agent_ids": list(row.get("parent_agent_ids") or []),
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
                "derivation": "operator_v1_telemetry",
            }
            for row in items
        ]
        page = normalized[offset:] if offset > 0 else normalized

        def _build_op_agents_table() -> Table:
            tbl = Table(title=f"Observed Agents ({len(page)} returned via /operator/v1/agents)")
            tbl.add_column("Agent ID", style="cyan")
            tbl.add_column("Definition")
            tbl.add_column("Events", justify="right")
            tbl.add_column("Runs", justify="right")
            tbl.add_column("Last Seen")
            tbl.add_column("Observed Runs")
            for row in page:
                tbl.add_row(
                    safe_rich_cell(row["agent_id"]),
                    safe_rich_cell(row["agent_definition_id"] or "-"),
                    str(row["event_count"]),
                    str(row["run_count"]),
                    safe_rich_cell(format_timestamp(row["last_seen"])),
                    safe_rich_cell(", ".join(str(x) for x in row["observed_in_runs"])),
                )
            return tbl

        out.emit_records(
            records=page,
            csv_columns=[
                "agent_id",
                "agent_definition_id",
                "event_count",
                "run_count",
                "first_seen",
                "last_seen",
                "observed_in_runs",
            ],
            table_builder=_build_op_agents_table,
            envelope={
                "items": page,
                "count": len(page),
                "page": page_meta,
                "api_contract": "operator.v1",
            },
        )
        return page

    _require_operator_for_v11_flags(client, cursor=cursor, all_pages=all_pages, since=since, until=until)
    payloads = client.iter_target_run_payloads(run_id=run_id)
    by_agent: dict[str, dict[str, Any]] = {}

    for payload in payloads:
        rid = str(payload.get("runId") or "")
        graph = payload.get("graph") or {}
        nodes = graph.get("nodes") if isinstance(graph, Mapping) else []
        if isinstance(nodes, list):
            for node in nodes:
                if not isinstance(node, Mapping) or node.get("node_type") not in {"Agent", "AgentInstance"}:
                    continue
                key = str(node.get("key") or "")
                display = str(node.get("display_name") or key)
                props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
                rec = by_agent.setdefault(
                    key,
                    {
                        "agent_key": key,
                        "display_name": display,
                        "agent_definition_id": props.get("agent_definition_id") if isinstance(props, Mapping) else None,
                        "observed_in_runs": [],
                        "derivation": "graph_projection",
                    },
                )
                if rid and rid not in rec["observed_in_runs"]:
                    rec["observed_in_runs"].append(rid)

        inc = payload.get("incident")
        timeline = inc.get("timeline") if isinstance(inc, Mapping) else []
        if isinstance(timeline, list):
            for ev in timeline:
                if not isinstance(ev, Mapping):
                    continue
                actor = str(ev.get("actor") or "").strip()
                if not actor:
                    continue
                actor_key = actor if actor.startswith("agent:") else f"agent:{actor}"
                rec = by_agent.setdefault(
                    actor_key,
                    {
                        "agent_key": actor_key,
                        "display_name": actor,
                        "agent_definition_id": actor,
                        "observed_in_runs": [],
                        "derivation": "timeline_actor",
                    },
                )
                if rid and rid not in rec["observed_in_runs"]:
                    rec["observed_in_runs"].append(rid)

    all_agents = sorted(by_agent.values(), key=lambda a: str(a["agent_key"]))
    page = _paginate(all_agents, limit=limit, offset=offset)
    out.emit_notice(
        "Capability note: Connected gateway is v1.0.0; deriving agents from observed causal graphs "
        "and timelines via /api/dashboard."
    )

    def _build_table() -> Table:
        tbl = Table(title=f"Observed Agents ({len(page)} of {len(all_agents)})")
        tbl.add_column("Agent Key", style="cyan")
        tbl.add_column("Display Name")
        tbl.add_column("Observed Runs")
        tbl.add_column("Source")
        for row in page:
            tbl.add_row(
                safe_rich_cell(row["agent_key"]),
                safe_rich_cell(row["display_name"]),
                safe_rich_cell(", ".join(row["observed_in_runs"])),
                safe_rich_cell(row["derivation"]),
            )
        return tbl

    out.emit_records(
        records=page,
        csv_columns=["agent_key", "display_name", "agent_definition_id", "observed_in_runs", "derivation"],
        table_builder=_build_table,
        envelope={
            "items": page,
            "count": len(page),
            "total": len(all_agents),
            "offset": offset,
            "limit": limit,
            "capability_note": "Derived from observed causal graphs and timelines via /api/dashboard.",
        },
    )
    return page


def collect_timeline_events(payloads: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    events: list[dict[str, Any]] = []
    for payload in payloads:
        rid = str(payload.get("runId") or "")
        inc = payload.get("incident")
        timeline = inc.get("timeline") if isinstance(inc, Mapping) else []
        if not isinstance(timeline, list):
            continue
        for item in timeline:
            if not isinstance(item, Mapping):
                continue
            eid = str(item.get("event_id") or "").strip()
            if not eid or eid in seen:
                continue
            seen.add(eid)
            events.append(
                {
                    "event_id": eid,
                    "run_id": rid,
                    "timestamp": str(item.get("timestamp") or ""),
                    "event_type": str(item.get("event_type") or ""),
                    "actor": item.get("actor"),
                    "summary": str(item.get("summary") or ""),
                    "evidence_class": str(item.get("evidence_class") or ""),
                    "integrity": str(item.get("integrity") or "unknown"),
                    "confidence": item.get("confidence"),
                    "evidence_source": item.get("evidence_source"),
                    "trace_id": item.get("trace_id"),
                    "span_id": item.get("span_id"),
                    "source_format": item.get("source_format"),
                }
            )
    events.sort(key=lambda e: (e["timestamp"], e["event_id"]))
    return events


def execute_events_list(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    agent_id: str | None = None,
    event_type: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if client.supports_operator_api():
        items, page_meta = client.list_operator_events(
            run_id=run_id,
            agent_id=agent_id,
            event_type=event_type,
            since=since,
            until=until,
            cursor=cursor,
            limit=limit,
            all_pages=all_pages,
        )
        page = items[offset:] if offset > 0 else items
        envelope: dict[str, Any] = {
            "items": page,
            "count": len(page),
            "page": page_meta,
            "api_contract": "operator.v1",
        }
    else:
        _require_operator_for_v11_flags(
            client,
            cursor=cursor,
            all_pages=all_pages,
            agent_id=agent_id,
            event_type=event_type,
            since=since,
            until=until,
        )
        payloads = client.iter_target_run_payloads(run_id=run_id)
        all_events = collect_timeline_events(payloads)
        page = _paginate(all_events, limit=limit, offset=offset)
        envelope = {"items": page, "count": len(page), "total": len(all_events), "offset": offset, "limit": limit}

    def _build_table() -> Table:
        tbl = Table(title=f"Observed Security Events ({len(page)} returned)")
        tbl.add_column("Timestamp")
        tbl.add_column("Event ID", style="cyan")
        tbl.add_column("Run ID")
        tbl.add_column("Type")
        tbl.add_column("Actor")
        tbl.add_column("Evidence / Integrity")
        tbl.add_column("Summary")
        for ev in page:
            ev_status = ev["integrity"] if ev["integrity"] != "unknown" else ev["evidence_class"]
            tbl.add_row(
                safe_rich_cell(format_timestamp(ev["timestamp"])),
                safe_rich_cell(ev["event_id"]),
                safe_rich_cell(ev["run_id"]),
                safe_rich_cell(ev["event_type"]),
                safe_rich_cell(ev["actor"] or "-"),
                evidence_badge(ev_status, no_color=out.no_color),
                safe_rich_cell(ev["summary"], max_len=140),
            )
        return tbl

    out.emit_records(
        records=page,
        csv_columns=[
            "event_id",
            "run_id",
            "timestamp",
            "event_type",
            "actor",
            "evidence_class",
            "integrity",
            "confidence",
            "trace_id",
            "span_id",
            "summary",
        ],
        table_builder=_build_table,
        envelope=envelope,
    )
    return page


def execute_events_get(
    out: OutputContext,
    client: AbbxClient,
    *,
    event_id: str,
    run_id: str | None = None,
) -> dict[str, Any]:
    target_id = validate_identifier(event_id, field_name="event_id")
    if client.supports_operator_api():
        record = client.get_operator_event(target_id)
        if run_id and record.get("run_id") != validate_identifier(run_id, field_name="run_id"):
            raise AbbxError(
                code="event_not_found",
                message=f"Event {target_id!r} does not belong to run {run_id!r}.",
                exit_code=EXIT_NOT_FOUND,
            )
        display_rec = {k: v for k, v in record.items() if k != "canonical_event"}
        out.emit_records(
            records=[display_rec],
            csv_columns=list(display_rec.keys()),
            table_builder=lambda rec=display_rec: _key_value_table(f"Security Event: {target_id}", rec),
            envelope=record,
        )
        return record

    payloads = client.iter_target_run_payloads(run_id=run_id)
    for ev in collect_timeline_events(payloads):
        if ev["event_id"] == target_id:
            record = {
                **ev,
                "contract_source": "/api/dashboard (incident.timeline projection)",
                "raw_store_note": (
                    "Connected to v1.0.0 legacy gateway; returning verified dashboard timeline projection."
                ),
            }
            out.emit_records(
                records=[record],
                csv_columns=list(record.keys()),
                table_builder=lambda rec=record: _key_value_table(f"Security Event: {target_id}", rec),
                envelope=record,
            )
            return record

    raise AbbxError(
        code="event_not_found",
        message=f"Event {target_id!r} was not found in observed run timelines.",
        exit_code=EXIT_NOT_FOUND,
        hint="Pass --run-id <RUN_ID> on v1.0.0 gateways, or upgrade backend to v1.1.0 Operator API.",
    )


def execute_detections_list(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    severity: str | None = None,
    rule_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if client.supports_operator_api():
        items, page_meta = client.list_operator_detections(
            run_id=run_id,
            severity=severity,
            rule_id=rule_id,
            since=since,
            until=until,
            cursor=cursor,
            limit=limit,
            all_pages=all_pages,
        )
        page = items[offset:] if offset > 0 else items
        envelope: dict[str, Any] = {
            "items": page,
            "count": len(page),
            "page": page_meta,
            "api_contract": "operator.v1",
        }
    else:
        _require_operator_for_v11_flags(
            client,
            cursor=cursor,
            all_pages=all_pages,
            rule_id=rule_id,
            since=since,
            until=until,
        )
        payloads = client.iter_target_run_payloads(run_id=run_id)
        seen: set[str] = set()
        detections: list[dict[str, Any]] = []
        sev_filter = severity.strip().upper() if severity else None

        for payload in payloads:
            raw_dets = payload.get("detections")
            if not isinstance(raw_dets, list):
                continue
            for det in raw_dets:
                if not isinstance(det, Mapping):
                    continue
                did = str(det.get("detection_id") or "").strip()
                if not did or did in seen:
                    continue
                sev = str(det.get("severity") or "").upper()
                if sev_filter and sev != sev_filter:
                    continue
                seen.add(did)
                detections.append(dict(det))

        page = _paginate(detections, limit=limit, offset=offset)
        envelope = {"items": page, "count": len(page), "total": len(detections), "offset": offset, "limit": limit}

    def _build_table() -> Table:
        tbl = Table(title=f"Security Detections ({len(page)} returned)")
        tbl.add_column("Detection ID", style="cyan")
        tbl.add_column("Rule")
        tbl.add_column("Run ID")
        tbl.add_column("Severity")
        tbl.add_column("Verification Status")
        tbl.add_column("Confidence", justify="right")
        tbl.add_column("Title")
        for det in page:
            tbl.add_row(
                safe_rich_cell(det.get("detection_id")),
                safe_rich_cell(det.get("rule_id")),
                safe_rich_cell(det.get("run_id")),
                severity_badge(det.get("severity"), no_color=out.no_color),
                evidence_badge(det.get("status"), no_color=out.no_color),
                safe_rich_cell(det.get("confidence")),
                safe_rich_cell(det.get("title"), max_len=120),
            )
        return tbl

    out.emit_records(
        records=page,
        csv_columns=[
            "detection_id",
            "rule_id",
            "run_id",
            "severity",
            "status",
            "confidence",
            "subject_key",
            "title",
            "first_seen",
            "last_seen",
        ],
        table_builder=_build_table,
        envelope=envelope,
    )
    return page


def collect_real_incidents(payloads: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    incidents: list[dict[str, Any]] = []
    for payload in payloads:
        if not is_real_incident(payload):
            continue
        inc = payload.get("incident")
        if not isinstance(inc, Mapping):
            continue
        iid = str(inc.get("incident_id") or "").strip()
        if not iid or iid in seen:
            continue
        seen.add(iid)
        incidents.append(dict(inc))
    return incidents


def execute_incidents_list(
    out: OutputContext,
    client: AbbxClient,
    *,
    run_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    cursor: str | None = None,
    all_pages: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if client.supports_operator_api():
        items, page_meta = client.list_operator_incidents(
            run_id=run_id,
            severity=severity,
            status=status,
            since=since,
            until=until,
            cursor=cursor,
            limit=limit,
            all_pages=all_pages,
        )
        page = items[offset:] if offset > 0 else items
        envelope: dict[str, Any] = {
            "items": page,
            "count": len(page),
            "page": page_meta,
            "api_contract": "operator.v1",
        }
    else:
        _require_operator_for_v11_flags(
            client,
            cursor=cursor,
            all_pages=all_pages,
            status=status,
            since=since,
            until=until,
        )
        payloads = client.iter_target_run_payloads(run_id=run_id)
        incidents = collect_real_incidents(payloads)
        if severity:
            sev_upper = severity.strip().upper()
            incidents = [inc for inc in incidents if str(inc.get("severity") or "").upper() == sev_upper]

        page = _paginate(incidents, limit=limit, offset=offset)
        envelope = {"items": page, "count": len(page), "total": len(incidents), "offset": offset, "limit": limit}

    def _build_table() -> Table:
        tbl = Table(title=f"Correlated Security Incidents ({len(page)} returned)")
        tbl.add_column("Incident ID", style="cyan")
        tbl.add_column("Run ID")
        tbl.add_column("Severity")
        tbl.add_column("Status")
        tbl.add_column("Risk", justify="right")
        tbl.add_column("Evidence Integrity")
        tbl.add_column("Title")
        for inc in page:
            tbl.add_row(
                safe_rich_cell(inc.get("incident_id")),
                safe_rich_cell(inc.get("run_id")),
                severity_badge(inc.get("severity"), no_color=out.no_color),
                safe_rich_cell(inc.get("status")),
                safe_rich_cell(inc.get("risk_score")),
                evidence_badge(inc.get("evidence_integrity"), no_color=out.no_color),
                safe_rich_cell(inc.get("title"), max_len=120),
            )
        return tbl

    out.emit_records(
        records=page,
        csv_columns=[
            "incident_id",
            "run_id",
            "severity",
            "status",
            "risk_score",
            "causal_confidence",
            "authority_mismatch",
            "evidence_integrity",
            "title",
            "first_seen",
            "last_seen",
        ],
        table_builder=_build_table,
        envelope=envelope,
    )
    return page


def find_incident_payload(
    client: AbbxClient,
    *,
    incident_id: str,
    run_id: str | None = None,
) -> dict[str, Any]:
    target_id = validate_identifier(incident_id, field_name="incident_id")
    if client.supports_operator_api():
        inc, explanation = client.get_operator_incident(target_id, include_explanation=True)
        inc_run = str(inc.get("run_id") or "")
        if run_id and inc_run != validate_identifier(run_id, field_name="run_id"):
            raise AbbxError(
                code="incident_not_found",
                message=f"Incident {target_id!r} does not belong to run {run_id!r}.",
                exit_code=EXIT_NOT_FOUND,
            )
        detections, _ = client.list_operator_detections(run_id=inc_run, limit=200) if inc_run else ([], {})
        provenance = client.get_operator_provenance(inc_run) if inc_run else {}
        causal_graph = client.get_operator_causal_graph(inc_run) if inc_run else {"nodes": [], "edges": []}
        containment_events = provenance.get("containment_events") or []
        latest_cont = containment_events[-1] if isinstance(containment_events, list) and containment_events else {}
        return {
            "runId": inc_run,
            "dataState": "ok",
            "contractEndpoint": "/operator/v1",
            "incident": inc,
            "explanation": explanation or {},
            "detections": detections,
            "graph": {
                "nodes": causal_graph.get("nodes") or [],
                "edges": causal_graph.get("edges") or [],
            },
            "containment": {
                "mode": latest_cont.get("mode") or "observe",
                "decision": latest_cont.get("decision") or "unknown",
                "enforced": bool(latest_cont.get("enforced", False)),
            },
            "telemetryProvenance": provenance,
        }

    payloads = client.iter_target_run_payloads(run_id=run_id)
    for payload in payloads:
        if not is_real_incident(payload):
            continue
        inc = payload.get("incident")
        if isinstance(inc, Mapping) and str(inc.get("incident_id") or "") == target_id:
            return payload

    raise AbbxError(
        code="incident_not_found",
        message=f"Correlated incident {target_id!r} was not found.",
        exit_code=EXIT_NOT_FOUND,
        hint="Pass --run-id <RUN_ID> on v1.0.0 gateways, or connect to a v1.1.0 Operator API gateway.",
    )


def execute_incidents_get(
    out: OutputContext,
    client: AbbxClient,
    *,
    incident_id: str,
    run_id: str | None = None,
) -> dict[str, Any]:
    if client.supports_operator_api():
        target_id = validate_identifier(incident_id, field_name="incident_id")
        inc, _exp = client.get_operator_incident(target_id, include_explanation=False)
        if run_id and str(inc.get("run_id") or "") != validate_identifier(run_id, field_name="run_id"):
            raise AbbxError(
                code="incident_not_found",
                message=f"Incident {target_id!r} does not belong to run {run_id!r}.",
                exit_code=EXIT_NOT_FOUND,
            )
        summary_fields = {k: v for k, v in inc.items() if k not in {"timeline", "details"}}
        out.emit_records(
            records=[summary_fields],
            csv_columns=list(summary_fields.keys()),
            table_builder=lambda: _key_value_table(f"Incident: {inc.get('incident_id')}", summary_fields),
            envelope=inc,
        )
        return inc

    payload = find_incident_payload(client, incident_id=incident_id, run_id=run_id)
    inc = dict(payload["incident"])
    summary_fields = {k: v for k, v in inc.items() if k not in {"timeline", "details"}}
    out.emit_records(
        records=[summary_fields],
        csv_columns=list(summary_fields.keys()),
        table_builder=lambda: _key_value_table(f"Incident: {inc.get('incident_id')}", summary_fields),
        envelope=inc,
    )
    return inc


def _key_value_table(title: str, data: Mapping[str, Any]) -> Table:
    tbl = Table(title=safe_rich_cell(title))
    tbl.add_column("Field", style="cyan")
    tbl.add_column("Value")
    for k, v in data.items():
        tbl.add_row(safe_rich_cell(k), safe_rich_cell(v, max_len=300))
    return tbl
