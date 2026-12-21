# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Safe terminal rendering, Rich tables, JSON/JSONL/CSV formatters, and stdout/stderr separation."""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table

from abbx_cli.errors import EXIT_USAGE_OR_VALIDATION, AbbxError


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    JSONL = "jsonl"
    CSV = "csv"


# Strip ANSI CSI/OSC/DCS escape sequences and C0/C1 control characters from untrusted strings
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

_EXACT_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "x-authorization",
    }
)
_NON_SECRET_BOOLEAN_KEYS = frozenset({"raw_secret_present", "secrets_stored"})
_SENSITIVE_KEY_MARKERS = (
    "bearer",
    "cf-access-jwt",
    "cf_access_jwt",
    "operator-token",
    "operator_token",
    "service-token",
    "service_token",
    "collector-token",
    "collector_token",
    "admin-token",
    "admin_token",
    "lease_raw_token",
    "lease_token",
    "password",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "private_key",
)


def _is_sensitive_credential_key(lowered_key: str) -> bool:
    if lowered_key in _NON_SECRET_BOOLEAN_KEYS:
        return False
    if lowered_key in _EXACT_SENSITIVE_KEYS:
        return True
    return any(marker in lowered_key for marker in _SENSITIVE_KEY_MARKERS)


def sanitize_terminal_text(value: Any, *, max_len: int = 2000) -> str:
    """Strip ANSI escape sequences and dangerous control chars from untrusted data."""
    if value is None:
        return ""
    raw = str(value)
    cleaned = _ANSI_ESCAPE_RE.sub("", raw)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\t", " ")
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def safe_rich_cell(value: Any, *, max_len: int = 400) -> str:
    """Sanitize terminal escapes AND escape Rich `[markup]` brackets."""
    return rich_escape(sanitize_terminal_text(value, max_len=max_len))


def redact_record(obj: Any) -> Any:
    """Recursively redact sensitive keys and strip terminal escape injections from exported/JSON data."""
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = sanitize_terminal_text(k, max_len=256)
            low = key_str.strip().lower()
            if _is_sensitive_credential_key(low):
                if isinstance(v, str) and v in {"[SET (redacted)]", "[NOT SET]", "[REDACTED]"}:
                    out[key_str] = v
                else:
                    out[key_str] = "[REDACTED]"
            else:
                out[key_str] = redact_record(v)
        return out
    if isinstance(obj, list):
        return [redact_record(item) for item in obj]
    if isinstance(obj, tuple):
        return [redact_record(item) for item in obj]
    if isinstance(obj, str):
        # Strip raw ANSI escape injections even in machine output to protect downstream log viewers
        return _CONTROL_CHARS_RE.sub("", _ANSI_ESCAPE_RE.sub("", obj))
    return obj


def format_timestamp(value: Any) -> str:
    """Render ISO-8601 timestamps cleanly in UTC (`YYYY-MM-DD HH:MM:SS UTC`)."""
    raw = sanitize_terminal_text(value, max_len=64).strip()
    if not raw:
        return "-"
    try:
        normalized = raw.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return raw


def severity_badge(severity: Any, *, no_color: bool = False) -> str:
    sev = sanitize_terminal_text(severity, max_len=32).upper() or "UNKNOWN"
    escaped = rich_escape(sev)
    if no_color:
        return escaped
    styles = {
        "CRITICAL": "bold white on red",
        "HIGH": "bold red",
        "MEDIUM": "bold yellow",
        "LOW": "cyan",
        "INFO": "dim",
    }
    style = styles.get(sev)
    return f"[{style}]{escaped}[/{style}]" if style else escaped


def evidence_badge(status_or_integrity: Any, *, no_color: bool = False) -> str:
    """Render VERIFIED, PARTIAL, UNVERIFIED, PROVISIONAL_UNVERIFIED, and DERIVED honestly."""
    raw = sanitize_terminal_text(status_or_integrity, max_len=48).upper() or "UNKNOWN"
    canonical_map = {
        "VERIFIED": "VERIFIED",
        "CORROBORATED": "VERIFIED (CORROBORATED)",
        "PARTIAL": "PARTIAL (UNCORROBORATED SPANS)",
        "UNVERIFIED": "UNVERIFIED",
        "PROVISIONAL_UNVERIFIED": "PROVISIONAL_UNVERIFIED",
        "DIRECT": "DIRECT (UNVERIFIED)",
        "DERIVED": "DERIVED (ANALYTICAL)",
    }
    label = rich_escape(canonical_map.get(raw, raw))
    if no_color:
        return label
    if raw in {"VERIFIED", "CORROBORATED"}:
        return f"[bold green]{label}[/bold green]"
    if raw in {"PARTIAL", "PROVISIONAL_UNVERIFIED", "DIRECT", "UNVERIFIED"}:
        return f"[yellow]{label}[/yellow]"
    if raw == "DERIVED":
        return f"[cyan]{label}[/cyan]"
    return label


@dataclass
class OutputContext:
    """Controls stdout/stderr consoles, color policy, and output serialization."""

    output_format: OutputFormat = OutputFormat.TABLE
    no_color: bool = False
    non_interactive: bool = False

    def stdout_console(self) -> Console:
        width = None if sys.stdout.isatty() else 140
        return Console(
            file=sys.stdout,
            no_color=self.no_color,
            force_terminal=False if self.no_color or self.non_interactive else None,
            highlight=False,
            soft_wrap=False,
            width=width,
        )

    def stderr_console(self) -> Console:
        return Console(
            file=sys.stderr,
            no_color=self.no_color,
            force_terminal=False if self.no_color or self.non_interactive else None,
            highlight=False,
        )

    def emit_notice(self, message: str) -> None:
        """Write operational/status notices strictly to stderr so stdout stays parseable."""
        self.stderr_console().print(safe_rich_cell(message, max_len=1000))

    def emit_error(self, err: AbbxError) -> None:
        """Write structured JSON or human-readable error strictly to stderr."""
        if self.output_format in {OutputFormat.JSON, OutputFormat.JSONL}:
            sys.stderr.write(json.dumps(redact_record(err.to_dict()), sort_keys=False) + "\n")
            sys.stderr.flush()
            return
        con = self.stderr_console()
        title = f"Error [{safe_rich_cell(err.code, max_len=80)}] (exit {err.exit_code})"
        body = safe_rich_cell(err.message, max_len=1200)
        if err.hint:
            body += f"\nHint: {safe_rich_cell(err.hint, max_len=600)}"
        if self.no_color:
            sys.stderr.write(f"{title}: {sanitize_terminal_text(err.message)}\n")
            if err.hint:
                sys.stderr.write(f"Hint: {sanitize_terminal_text(err.hint)}\n")
            sys.stderr.flush()
        else:
            con.print(Panel(body, title=title, border_style="red"))

    def emit_json(self, data: Any) -> None:
        sys.stdout.write(json.dumps(redact_record(data), indent=2, sort_keys=False) + "\n")
        sys.stdout.flush()

    def emit_jsonl(self, records: Iterable[Any]) -> None:
        for item in records:
            sys.stdout.write(json.dumps(redact_record(item), sort_keys=False) + "\n")
        sys.stdout.flush()

    def emit_csv(self, rows: Sequence[Mapping[str, Any]], fieldnames: Sequence[str]) -> None:
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(fieldnames), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            redacted = redact_record(dict(row))
            clean_row: dict[str, Any] = {}
            for col in fieldnames:
                val = redacted.get(col, "")
                if isinstance(val, (list, dict)):
                    val_str = json.dumps(val, sort_keys=True)
                elif val is None:
                    val_str = ""
                else:
                    val_str = sanitize_terminal_text(val, max_len=2000)
                # Guard against CSV formula injection in spreadsheet tools
                if isinstance(val_str, str) and val_str[:1] in {"=", "+", "-", "@"}:
                    if not re.fullmatch(r"-[0-9]+(?:\.[0-9]+)?", val_str):
                        val_str = "'" + val_str
                clean_row[col] = val_str
            writer.writerow(clean_row)
        sys.stdout.write(buf.getvalue())
        sys.stdout.flush()

    def emit_records(
        self,
        *,
        records: Sequence[Mapping[str, Any]],
        csv_columns: Sequence[str] | None,
        table_builder: Any,
        envelope: Mapping[str, Any] | None = None,
    ) -> None:
        """Dispatch output cleanly across table, json, jsonl, and csv modes."""
        if self.output_format == OutputFormat.JSON:
            payload = dict(envelope) if envelope is not None else {"items": list(records), "count": len(records)}
            self.emit_json(payload)
            return
        if self.output_format == OutputFormat.JSONL:
            self.emit_jsonl(records)
            return
        if self.output_format == OutputFormat.CSV:
            if not csv_columns:
                raise AbbxError(
                    code="csv_unsupported_for_command",
                    message="CSV output is only supported for tabular record commands; use --format json or table.",
                    exit_code=EXIT_USAGE_OR_VALIDATION,
                )
            self.emit_csv(records, csv_columns)
            return
        table = table_builder()
        if isinstance(table, Table):
            self.stdout_console().print(table)
        else:
            table(self.stdout_console())
