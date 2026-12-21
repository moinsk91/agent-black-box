# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Forensic evidence export (`abbx export incident`, `abbx export run`) with SHA-256 manifest.

Security & Integrity Controls:
- Strict identifier and destination path validation blocking path traversal (`..`), NUL bytes,
  reserved Windows device names, and symlink directory escapes.
- Refuses to overwrite existing export directories or files unless `--overwrite` is explicitly set.
- Recursively redacts any sensitive credential/header fields and strips ANSI terminal escape codes.
- Restrictive POSIX permissions (`0700` directory, `0600` files) where supported.
- Explicit disclosure that SHA-256 checksums verify file integrity at export time only and do NOT
  by themselves establish legal chain of custody or corroborate unverified telemetry.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import stat
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.panel import Panel

from abbx_cli import __version__
from abbx_cli.client import AbbxClient, is_real_incident
from abbx_cli.commands.inventory import collect_timeline_events, find_incident_payload
from abbx_cli.config import CliConfig, validate_identifier
from abbx_cli.errors import (
    EXIT_EXPORT_CONFLICT,
    EXIT_USAGE_OR_VALIDATION,
    AbbxError,
)
from abbx_cli.output import OutputContext, OutputFormat, redact_record, safe_rich_cell

CHAIN_OF_CUSTODY_DISCLAIMER = (
    "INTEGRITY NOTICE: The SHA-256 checksums in this manifest verify exported file integrity "
    "at the time of CLI export only. A generated checksum alone does NOT establish legal chain "
    "of custody, cryptographic non-repudiation, or independent corroboration of PROVISIONAL_UNVERIFIED "
    "or PARTIAL telemetry."
)

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _resolve_safe_export_dir(
    base_output_dir: Path,
    bundle_folder_name: str,
    *,
    overwrite: bool,
) -> Path:
    raw_str = str(base_output_dir)
    if "\x00" in raw_str:
        raise AbbxError(
            code="unsafe_export_path",
            message="Output directory contains NUL bytes.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    # Reject explicit `..` traversal components in caller-provided path
    if ".." in Path(raw_str).parts:
        raise AbbxError(
            code="path_traversal_rejected",
            message=f"Output path {raw_str!r} contains forbidden '..' parent traversal segment.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )

    for part in (*Path(raw_str).parts, bundle_folder_name):
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise AbbxError(
                code="unsafe_export_path",
                message=f"Output path component {part!r} uses a reserved device name.",
                exit_code=EXIT_USAGE_OR_VALIDATION,
            )

    if base_output_dir.exists() and base_output_dir.is_symlink():
        raise AbbxError(
            code="symlink_export_rejected",
            message=f"Refusing to write forensic export through symlink directory {base_output_dir}.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )

    resolved_parent = base_output_dir.expanduser().resolve()
    target_dir = (resolved_parent / bundle_folder_name).resolve()
    if target_dir.parent != resolved_parent:
        raise AbbxError(
            code="path_traversal_rejected",
            message="Resolved export bundle path escaped parent output directory.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )

    if target_dir.exists():
        if target_dir.is_symlink() or not target_dir.is_dir():
            raise AbbxError(
                code="unsafe_export_target",
                message=f"Export target {target_dir} exists and is not a regular directory.",
                exit_code=EXIT_EXPORT_CONFLICT,
            )
        if any(target_dir.iterdir()) and not overwrite:
            raise AbbxError(
                code="export_already_exists",
                message=f"Export directory {target_dir} already exists and is non-empty.",
                exit_code=EXIT_EXPORT_CONFLICT,
                hint="Choose a new --output-dir or pass --overwrite explicitly.",
            )

    target_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            target_dir.chmod(0o700)
        except OSError:
            pass
    return target_dir


def _write_secure_bytes(path: Path, data: bytes, *, overwrite: bool) -> str:
    if path.exists() and path.is_symlink():
        raise AbbxError(
            code="symlink_export_rejected",
            message=f"Refusing to overwrite symlink file {path}.",
            exit_code=EXIT_EXPORT_CONFLICT,
        )
    if path.exists() and not overwrite:
        raise AbbxError(
            code="export_file_exists",
            message=f"Refusing to overwrite existing file {path}.",
            exit_code=EXIT_EXPORT_CONFLICT,
            hint="Pass --overwrite to replace existing export files.",
        )
    path.write_bytes(data)
    if os.name != "nt":
        try:
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    return hashlib.sha256(data).hexdigest()


def _serialize_csv_bytes(rows: Sequence[Mapping[str, Any]], columns: Sequence[str]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(columns), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        clean = redact_record(dict(row))
        out_row: dict[str, str] = {}
        for col in columns:
            v = clean.get(col, "")
            if isinstance(v, (dict, list)):
                s = json.dumps(v, sort_keys=True)
            elif v is None:
                s = ""
            else:
                s = str(v)
            if s[:1] in {"=", "+", "-", "@"} and not s.lstrip("-").replace(".", "", 1).isdigit():
                s = "'" + s
            out_row[col] = s
        writer.writerow(out_row)
    return buf.getvalue().encode("utf-8")


def _serialize_jsonl_bytes(rows: Sequence[Mapping[str, Any]]) -> bytes:
    lines = [json.dumps(redact_record(dict(r)), sort_keys=False) for r in rows]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")


def _write_forensic_bundle(
    *,
    target_dir: Path,
    subject_kind: str,
    subject_id: str,
    run_id: str,
    config: CliConfig,
    payload: Mapping[str, Any],
    overwrite: bool,
) -> dict[str, Any]:
    exported_at = datetime.now(UTC).isoformat()
    redacted_payload = redact_record(dict(payload))

    events = collect_timeline_events([redacted_payload])
    raw_dets = redacted_payload.get("detections")
    detections = [dict(d) for d in raw_dets if isinstance(d, Mapping)] if isinstance(raw_dets, list) else []
    real_inc = is_real_incident(redacted_payload)
    inc = (
        dict(redacted_payload["incident"])
        if real_inc and isinstance(redacted_payload.get("incident"), Mapping)
        else None
    )

    evidence_status = (
        str(inc.get("evidence_integrity") or "UNKNOWN")
        if inc is not None
        else ("PROVISIONAL_UNVERIFIED" if detections else str(redacted_payload.get("dataState") or "NO_INCIDENT"))
    )

    file_hashes: list[tuple[str, str, int]] = []

    def _record_file(filename: str, content: bytes) -> None:
        digest = _write_secure_bytes(target_dir / filename, content, overwrite=overwrite)
        file_hashes.append((filename, digest, len(content)))

    primary_json_name = f"{subject_kind}.json"
    _record_file(
        primary_json_name,
        (json.dumps(redacted_payload, indent=2, sort_keys=False) + "\n").encode("utf-8"),
    )
    _record_file("events.jsonl", _serialize_jsonl_bytes(events))
    _record_file(
        "events.csv",
        _serialize_csv_bytes(
            events,
            [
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
        ),
    )
    _record_file("detections.jsonl", _serialize_jsonl_bytes(detections))
    _record_file(
        "detections.csv",
        _serialize_csv_bytes(
            detections,
            [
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
        ),
    )

    raw_defense = redacted_payload.get("runtimeDefense")
    defense_bundle = dict(raw_defense) if isinstance(raw_defense, Mapping) else None
    defense_decisions = (
        [dict(d) for d in (defense_bundle.get("decisions") or []) if isinstance(d, Mapping)]
        if defense_bundle
        else []
    )
    if defense_bundle is not None:
        _record_file(
            "runtime-defense.json",
            (json.dumps(defense_bundle, indent=2, sort_keys=False) + "\n").encode("utf-8"),
        )
        _record_file("defense-decisions.jsonl", _serialize_jsonl_bytes(defense_decisions))

    metadata = {
        "schema": "abbx_forensic_export_v1",
        "cli_version": __version__,
        "exported_at_utc": exported_at,
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "run_id": run_id,
        "gateway_base_url": config.base_url,
        "contract_endpoint": str(redacted_payload.get("contractEndpoint") or "/api/dashboard"),
        "data_state": redacted_payload.get("dataState"),
        "has_correlated_incident": real_inc,
        "incident_id": inc.get("incident_id") if inc else None,
        "evidence_verification_status": evidence_status,
        "counts": {
            "timeline_events": len(events),
            "detections": len(detections),
            "graph_nodes": len((redacted_payload.get("graph") or {}).get("nodes") or []),
            "graph_edges": len((redacted_payload.get("graph") or {}).get("edges") or []),
            "runtime_defense_decisions": len(defense_decisions),
        },
        "telemetry_provenance": redacted_payload.get("telemetryProvenance"),
        "integrity_and_custody_disclaimer": CHAIN_OF_CUSTODY_DISCLAIMER,
    }
    _record_file(
        "export-metadata.json",
        (json.dumps(metadata, indent=2, sort_keys=False) + "\n").encode("utf-8"),
    )

    manifest_lines = [
        f"# Agent Black Box (ABBX AI) Forensic Evidence Manifest ({subject_kind}: {subject_id})",
        f"# Exported At (UTC): {exported_at}",
        f"# ABBX CLI Version: {__version__}",
        f"# Run ID: {run_id}",
        f"# Evidence Verification Status: {evidence_status}",
        f"# {CHAIN_OF_CUSTODY_DISCLAIMER}",
        "",
    ]
    for fname, digest, _size in file_hashes:
        manifest_lines.append(f"{digest}  {fname}")
    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
    manifest_sha = _write_secure_bytes(target_dir / "MANIFEST.sha256", manifest_bytes, overwrite=overwrite)

    return {
        "export_dir": str(target_dir),
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "run_id": run_id,
        "evidence_verification_status": evidence_status,
        "manifest_file": str(target_dir / "MANIFEST.sha256"),
        "manifest_sha256": manifest_sha,
        "files": [{"filename": fname, "sha256": digest, "size_bytes": size} for fname, digest, size in file_hashes],
        "disclaimer": CHAIN_OF_CUSTODY_DISCLAIMER,
    }


def _attach_optional_runtime_defense(client: AbbxClient, payload: dict[str, Any], run_id: str) -> None:
    if not run_id or not client.supports_runtime_defense_api():
        return
    status = client.get_defense_status()
    decisions, _ = client.list_defense_decisions(run_id=run_id, limit=200, all_pages=True)
    approvals, _ = client.list_approvals(run_id=run_id, limit=200, all_pages=True)
    containment, _ = client.list_containment(run_id=run_id, limit=200, all_pages=True)
    payload["runtimeDefense"] = {
        "status": status,
        "decisions": decisions,
        "approvals": approvals,
        "containment": containment,
        "prevention_accounting_notice": (
            "Blocked pre-execution actions retain backend_mutated=false and are never "
            "recorded as executed destructive mutations."
        ),
    }


def execute_export_incident(
    out: OutputContext,
    client: AbbxClient,
    config: CliConfig,
    *,
    incident_id: str,
    output_dir: Path,
    run_id: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    validated_inc = validate_identifier(incident_id, field_name="incident_id")
    payload = dict(find_incident_payload(client, incident_id=validated_inc, run_id=run_id))
    rid = str(payload.get("runId") or "")
    _attach_optional_runtime_defense(client, payload, rid)
    bundle_dir = _resolve_safe_export_dir(output_dir, f"incident-{validated_inc}", overwrite=overwrite)
    summary = _write_forensic_bundle(
        target_dir=bundle_dir,
        subject_kind="incident",
        subject_id=validated_inc,
        run_id=rid,
        config=config,
        payload=payload,
        overwrite=overwrite,
    )
    _emit_export_summary(out, summary)
    return summary


def execute_export_run(
    out: OutputContext,
    client: AbbxClient,
    config: CliConfig,
    *,
    run_id: str,
    output_dir: Path,
    resource_id: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    validated_run = validate_identifier(run_id, field_name="run_id")
    if client.supports_operator_api():
        events, _ = client.list_operator_events(run_id=validated_run, limit=200, all_pages=True)
        detections, _ = client.list_operator_detections(run_id=validated_run, limit=200, all_pages=True)
        incidents, _ = client.list_operator_incidents(run_id=validated_run, limit=50)
        cgraph = client.get_operator_causal_graph(validated_run, resource_id=resource_id)
        provenance = client.get_operator_provenance(validated_run)
        first_inc = dict(incidents[0]) if incidents else None
        if first_inc is not None and "timeline" not in first_inc:
            first_inc["timeline"] = events
        payload: dict[str, Any] = {
            "runId": validated_run,
            "dataState": "ok",
            "contractEndpoint": "/operator/v1",
            "incident": first_inc
            or {
                "incident_id": f"inc_none_{validated_run}",
                "isSynthesized": True,
                "timeline": events,
            },
            "isSynthesizedIncident": first_inc is None,
            "detections": detections,
            "graph": {
                "nodes": cgraph.get("nodes") or [],
                "edges": cgraph.get("edges") or [],
            },
            "telemetryProvenance": provenance,
        }
    else:
        payload = client.fetch_dashboard_data(run_id=validated_run, resource_id=resource_id)
    _attach_optional_runtime_defense(client, payload, validated_run)
    bundle_dir = _resolve_safe_export_dir(output_dir, f"run-{validated_run}", overwrite=overwrite)
    summary = _write_forensic_bundle(
        target_dir=bundle_dir,
        subject_kind="run",
        subject_id=validated_run,
        run_id=validated_run,
        config=config,
        payload=payload,
        overwrite=overwrite,
    )
    _emit_export_summary(out, summary)
    return summary


def _emit_export_summary(out: OutputContext, summary: Mapping[str, Any]) -> None:
    if out.output_format == OutputFormat.JSON:
        out.emit_json(summary)
        return
    if out.output_format == OutputFormat.JSONL:
        out.emit_jsonl([summary])
        return
    if out.output_format == OutputFormat.CSV:
        out.emit_csv(list(summary.get("files") or []), ["filename", "size_bytes", "sha256"])
        return

    lines = [
        f"Export Directory:     {safe_rich_cell(summary['export_dir'])}",
        f"Subject:              {safe_rich_cell(summary['subject_kind'])} ({safe_rich_cell(summary['subject_id'])})",
        f"Run ID:               {safe_rich_cell(summary['run_id'])}",
        f"Evidence Status:      {safe_rich_cell(summary['evidence_verification_status'])}",
        f"Manifest SHA-256:     {safe_rich_cell(summary['manifest_sha256'])}",
        f"Exported Files:       {len(summary.get('files') or [])} + MANIFEST.sha256",
        f"Custody Notice:       {safe_rich_cell(summary['disclaimer'])}",
    ]
    out.stdout_console().print(Panel("\n".join(lines), title="Forensic Evidence Bundle Exported"))
