# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Bounded live polling monitors (`abbx events watch`, `abbx incidents watch`)."""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from abbx_cli.client import AbbxClient
from abbx_cli.commands.inventory import collect_real_incidents, collect_timeline_events
from abbx_cli.config import MAX_POLL_INTERVAL_SECONDS, MIN_POLL_INTERVAL_SECONDS
from abbx_cli.errors import (
    EXIT_AUTH_ERROR,
    EXIT_USAGE_OR_VALIDATION,
    AbbxError,
)
from abbx_cli.output import (
    OutputContext,
    OutputFormat,
    evidence_badge,
    format_timestamp,
    safe_rich_cell,
    severity_badge,
)

MAX_SEEN_CACHE_IDS = 10_000
MAX_BACKOFF_SECONDS = 60.0


def _validate_watch_params(interval: float, limit: int, max_failures: int) -> None:
    if not (MIN_POLL_INTERVAL_SECONDS <= interval <= MAX_POLL_INTERVAL_SECONDS):
        raise AbbxError(
            code="invalid_poll_interval",
            message=(
                f"--interval must be between {MIN_POLL_INTERVAL_SECONDS}s and "
                f"{MAX_POLL_INTERVAL_SECONDS}s to prevent aggressive polling."
            ),
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    if not (1 <= limit <= 500):
        raise AbbxError(
            code="invalid_pagination",
            message="--limit must be between 1 and 500.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )
    if not (1 <= max_failures <= 20):
        raise AbbxError(
            code="invalid_max_failures",
            message="--max-failures must be between 1 and 20.",
            exit_code=EXIT_USAGE_OR_VALIDATION,
        )


def _remember_id(cache: OrderedDict[str, None], record_id: str) -> bool:
    """Return True if record_id is newly observed; evict oldest beyond cap."""
    if record_id in cache:
        return False
    cache[record_id] = None
    while len(cache) > MAX_SEEN_CACHE_IDS:
        cache.popitem(last=False)
    return True


def run_bounded_watch(
    out: OutputContext,
    client: AbbxClient,
    *,
    kind: str,
    run_id: str | None = None,
    interval: float = 3.0,
    limit: int = 100,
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

    out.emit_notice(
        f"Watching {kind} via bounded HTTP polling (interval={interval:.1f}s, max_failures={max_failures}). "
        "SSE/WebSocket streaming is not exposed by Agent Black Box. Press Ctrl+C to stop."
    )

    seen_ids: OrderedDict[str, None] = OrderedDict()
    polls_completed = 0
    consecutive_failures = 0
    emitted_total = 0

    try:
        while True:
            try:
                if client.supports_operator_api():
                    if kind == "events":
                        records, _ = client.list_operator_events(run_id=run_id, limit=min(limit, 200))
                        records = list(reversed(records))
                        id_field = "event_id"
                    else:
                        records, _ = client.list_operator_incidents(run_id=run_id, limit=min(limit, 200))
                        id_field = "incident_id"
                else:
                    payloads = client.iter_target_run_payloads(run_id=run_id)
                    if kind == "events":
                        records = collect_timeline_events(payloads)[-limit:]
                        id_field = "event_id"
                    else:
                        records = collect_real_incidents(payloads)[:limit]
                        id_field = "incident_id"

                consecutive_failures = 0
                polls_completed += 1

                fresh: list[dict[str, Any]] = []
                for rec in records:
                    rid = str(rec.get(id_field) or "").strip()
                    if rid and _remember_id(seen_ids, rid):
                        fresh.append(rec)

                if fresh:
                    emitted_total += len(fresh)
                    _emit_watch_batch(out, kind=kind, records=fresh)

            except AbbxError as exc:
                if exc.exit_code in {EXIT_AUTH_ERROR, EXIT_USAGE_OR_VALIDATION}:
                    raise
                consecutive_failures += 1
                if consecutive_failures >= max_failures:
                    raise AbbxError(
                        code="watch_max_failures_exceeded",
                        message=(
                            f"Stopping {kind} watch after {consecutive_failures} consecutive errors "
                            f"(last error [{exc.code}]: {exc.message})."
                        ),
                        exit_code=exc.exit_code,
                        hint=exc.hint,
                    ) from exc
                backoff = min(MAX_BACKOFF_SECONDS, interval * (2 ** (consecutive_failures - 1)))
                out.emit_notice(
                    f"Transient error [{exc.code}] ({consecutive_failures}/{max_failures}); "
                    f"backing off for {backoff:.1f}s..."
                )
                sleep_fn(backoff)
                continue

            if max_polls is not None and polls_completed >= max_polls:
                break
            sleep_fn(interval)

    except KeyboardInterrupt:
        out.emit_notice(f"Stopped {kind} watch cleanly (polls={polls_completed}, unique_records={emitted_total}).")

    return {
        "kind": kind,
        "polls_completed": polls_completed,
        "unique_records_emitted": emitted_total,
    }


def _emit_watch_batch(out: OutputContext, *, kind: str, records: list[dict[str, Any]]) -> None:
    if out.output_format in {OutputFormat.JSON, OutputFormat.JSONL}:
        out.emit_jsonl(records)
        return
    if out.output_format == OutputFormat.CSV:
        cols = (
            ["timestamp", "event_id", "run_id", "event_type", "integrity", "summary"]
            if kind == "events"
            else ["incident_id", "run_id", "severity", "evidence_integrity", "risk_score", "title"]
        )
        out.emit_csv(records, cols)
        return

    con = out.stdout_console()
    for rec in records:
        if kind == "events":
            ev_stat = rec.get("integrity") if rec.get("integrity") != "unknown" else rec.get("evidence_class")
            con.print(
                f"{safe_rich_cell(format_timestamp(rec.get('timestamp')))} | "
                f"{safe_rich_cell(rec.get('event_id'))} | "
                f"run={safe_rich_cell(rec.get('run_id'))} | "
                f"{safe_rich_cell(rec.get('event_type'))} | "
                f"{evidence_badge(ev_stat, no_color=out.no_color)} | "
                f"{safe_rich_cell(rec.get('summary'), max_len=120)}"
            )
        else:
            con.print(
                f"{safe_rich_cell(rec.get('incident_id'))} | "
                f"run={safe_rich_cell(rec.get('run_id'))} | "
                f"{severity_badge(rec.get('severity'), no_color=out.no_color)} | "
                f"{evidence_badge(rec.get('evidence_integrity'), no_color=out.no_color)} | "
                f"risk={safe_rich_cell(rec.get('risk_score'))} | "
                f"{safe_rich_cell(rec.get('title'), max_len=120)}"
            )
