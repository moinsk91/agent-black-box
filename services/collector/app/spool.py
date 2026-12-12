from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from uuid import uuid4

from packages.schemas import SecurityEvent
from packages.source_events import SourceEventEnvelope


@dataclass(frozen=True)
class SpoolRecord:
    event_id: str
    receipt_id: str
    payload_kind: str
    payload: str
    status: str
    attempts: int
    last_error: str | None
    created_at: datetime
    updated_at: datetime
    delivered_at: datetime | None

    def item(self) -> SecurityEvent | SourceEventEnvelope:
        if self.payload_kind == "canonical":
            return SecurityEvent.model_validate_json(self.payload)
        if self.payload_kind == "source":
            return SourceEventEnvelope.model_validate_json(self.payload)
        raise ValueError(f"unsupported spool payload_kind: {self.payload_kind}")


@dataclass(frozen=True)
class EnqueueResult:
    record: SpoolRecord
    created: bool


class SpoolFullError(RuntimeError):
    pass


class _AutoClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            return super().__exit__(exc_type, exc_val, exc_tb)
        finally:
            self.close()


class SqliteSpool:
    """Small durable write-ahead spool for telemetry ingress.

    The collector stores either canonical SecurityEvent objects or generic
    SourceEventEnvelope objects. It does not contain source-specific parsing.
    The normalizer owns that responsibility.
    """

    _DDL = """
    CREATE TABLE IF NOT EXISTS telemetry_spool (
        event_id TEXT PRIMARY KEY,
        receipt_id TEXT NOT NULL UNIQUE,
        payload_kind TEXT NOT NULL DEFAULT 'canonical',
        payload TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending', 'delivered', 'dead_letter')),
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        delivered_at TEXT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_telemetry_spool_status_created
        ON telemetry_spool(status, created_at);
    """

    SCHEMA_VERSION = 1

    def __init__(self, path: str, *, max_pending_events: int = 10000) -> None:
        self._path = path
        self._max_pending_events = max_pending_events
        self._lock = Lock()
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=5.0, factory=_AutoClosingConnection)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            current_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if current_version > self.SCHEMA_VERSION:
                raise RuntimeError(
                    f"collector sqlite schema version {current_version} "
                    f"is newer than supported version {self.SCHEMA_VERSION}"
                )

            conn.executescript(self._DDL)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(telemetry_spool)").fetchall()}
            if "payload_kind" not in columns:
                conn.execute(
                    "ALTER TABLE telemetry_spool ADD COLUMN payload_kind TEXT NOT NULL DEFAULT 'canonical'"
                )
            conn.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")
            conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> SpoolRecord:
        return SpoolRecord(
            event_id=row["event_id"],
            receipt_id=row["receipt_id"],
            payload_kind=row["payload_kind"],
            payload=row["payload"],
            status=row["status"],
            attempts=int(row["attempts"]),
            last_error=row["last_error"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            delivered_at=datetime.fromisoformat(row["delivered_at"]) if row["delivered_at"] else None,
        )

    def enqueue(self, item: SecurityEvent | SourceEventEnvelope) -> EnqueueResult:
        if isinstance(item, SecurityEvent):
            event_id = item.event_id
            payload_kind = "canonical"
        elif isinstance(item, SourceEventEnvelope):
            event_id = item.source_event_id
            payload_kind = "source"
        else:  # defensive boundary for future producer mistakes
            raise TypeError("collector accepts SecurityEvent or SourceEventEnvelope")

        payload = item.model_dump_json()
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM telemetry_spool WHERE event_id = ?", (event_id,)
            ).fetchone()
            if existing is not None:
                return EnqueueResult(self._row_to_record(existing), created=False)

            pending_count = conn.execute(
                "SELECT COUNT(*) AS count FROM telemetry_spool WHERE status = 'pending'"
            ).fetchone()["count"]
            if int(pending_count) >= self._max_pending_events:
                raise SpoolFullError("collector spool pending-event limit reached")

            receipt_id = f"rcpt_{uuid4().hex}"
            conn.execute(
                """
                INSERT INTO telemetry_spool (
                    event_id, receipt_id, payload_kind, payload, status, attempts,
                    last_error, created_at, updated_at, delivered_at
                ) VALUES (?, ?, ?, ?, 'pending', 0, NULL, ?, ?, NULL)
                """,
                (event_id, receipt_id, payload_kind, payload, now, now),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM telemetry_spool WHERE event_id = ?", (event_id,)
            ).fetchone()
            return EnqueueResult(self._row_to_record(row), created=True)

    def get(self, event_id: str) -> SpoolRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM telemetry_spool WHERE event_id = ?", (event_id,)
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def pending(self, *, limit: int = 100) -> list[SpoolRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM telemetry_spool
                WHERE status = 'pending'
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (max(1, min(limit, 1000)),),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def mark_delivered(self, event_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE telemetry_spool
                SET status = 'delivered', updated_at = ?, delivered_at = ?, last_error = NULL
                WHERE event_id = ?
                """,
                (now, now, event_id),
            )
            conn.commit()

    def mark_failure(self, event_id: str, error: str, *, max_attempts: int) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT attempts FROM telemetry_spool WHERE event_id = ?", (event_id,)
            ).fetchone()
            if row is None:
                return
            attempts = int(row["attempts"]) + 1
            status = "dead_letter" if attempts >= max_attempts else "pending"
            conn.execute(
                """
                UPDATE telemetry_spool
                SET status = ?, attempts = ?, last_error = ?, updated_at = ?
                WHERE event_id = ?
                """,
                (status, attempts, error[:500], now, event_id),
            )
            conn.commit()

    def stats(self) -> dict[str, object]:
        with self._connect() as conn:
            counts = {
                row["status"]: int(row["count"])
                for row in conn.execute(
                    "SELECT status, COUNT(*) AS count FROM telemetry_spool GROUP BY status"
                ).fetchall()
            }
            total = conn.execute("SELECT COUNT(*) AS count FROM telemetry_spool").fetchone()["count"]
            oldest = conn.execute(
                "SELECT MIN(created_at) AS value FROM telemetry_spool WHERE status = 'pending'"
            ).fetchone()["value"]
        return {
            "total": int(total),
            "pending": counts.get("pending", 0),
            "delivered": counts.get("delivered", 0),
            "dead_letter": counts.get("dead_letter", 0),
            "oldest_pending_at": datetime.fromisoformat(oldest) if oldest else None,
        }
