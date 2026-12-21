from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import RLock

from packages.schemas import SecurityEvent
from packages.security_models import Detection


class _AutoClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            return super().__exit__(exc_type, exc_val, exc_tb)
        finally:
            self.close()


class DetectionStore:
    """Durable idempotent event + detection store.

    Canonical events are retained locally so rules can be recomputed after a
    restart and tolerate out-of-order delivery. This is intentionally small for
    the prototype; PostgreSQL becomes the shared enterprise store later.
    """

    SCHEMA_VERSION = 1

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._lock = RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=5.0, factory=_AutoClosingConnection)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            current_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if current_version > self.SCHEMA_VERSION:
                raise RuntimeError(
                    f"detection sqlite schema version {current_version} "
                    f"is newer than supported version {self.SCHEMA_VERSION}"
                )

            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS canonical_events (
                    event_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_detection_events_run_time
                    ON canonical_events(run_id, timestamp, event_id);

                CREATE TABLE IF NOT EXISTS detections (
                    detection_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_detections_run
                    ON detections(run_id, severity, rule_id);
                """
            )
            conn.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")
            conn.commit()

    def put_event(self, event: SecurityEvent) -> bool:
        payload = event.model_dump_json()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO canonical_events(event_id, run_id, event_type, timestamp, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.execution.run_id,
                    event.event_type.value,
                    event.timestamp.isoformat(),
                    payload,
                ),
            )
            return cur.rowcount == 1

    def run_events(self, run_id: str) -> list[SecurityEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM canonical_events
                WHERE run_id = ?
                ORDER BY timestamp, event_id
                """,
                (run_id,),
            ).fetchall()
        return [SecurityEvent.model_validate_json(row["payload_json"]) for row in rows]

    def upsert_detection(self, detection: Detection) -> None:
        payload = detection.model_dump_json()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO detections(
                    detection_id, run_id, rule_id, severity, kind, status,
                    first_seen, last_seen, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(detection_id) DO UPDATE SET
                    severity = excluded.severity,
                    kind = excluded.kind,
                    status = excluded.status,
                    last_seen = excluded.last_seen,
                    payload_json = excluded.payload_json
                """,
                (
                    detection.detection_id,
                    detection.run_id,
                    detection.rule_id,
                    detection.severity.value,
                    detection.kind.value,
                    detection.status,
                    detection.first_seen.isoformat(),
                    detection.last_seen.isoformat(),
                    payload,
                ),
            )

    def run_detections(self, run_id: str) -> list[Detection]:
        severity_order = "CASE severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END"
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT payload_json FROM detections
                WHERE run_id = ?
                ORDER BY {severity_order} DESC, first_seen, rule_id
                """,
                (run_id,),
            ).fetchall()
        return [Detection.model_validate_json(row["payload_json"]) for row in rows]

    def get_detection(self, detection_id: str) -> Detection | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM detections WHERE detection_id = ?",
                (detection_id,),
            ).fetchone()
        return Detection.model_validate_json(row["payload_json"]) if row else None

    def query_detections(
        self,
        *,
        run_id: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor_last_seen: str | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[Detection], bool]:
        limit = max(1, min(limit, 200))
        clauses: list[str] = []
        params: list[object] = []
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        if severity:
            clauses.append("UPPER(severity) = ?")
            params.append(severity.upper())
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if since:
            clauses.append("last_seen >= ?")
            params.append(since)
        if until:
            clauses.append("last_seen <= ?")
            params.append(until)
        if cursor_last_seen is not None and cursor_id is not None:
            clauses.append("(last_seen < ? OR (last_seen = ? AND detection_id < ?))")
            params.extend([cursor_last_seen, cursor_last_seen, cursor_id])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT payload_json FROM detections
            {where_sql}
            ORDER BY last_seen DESC, detection_id DESC
            LIMIT ?
        """
        params.append(limit + 1)
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        has_more = len(rows) > limit
        items = [Detection.model_validate_json(row["payload_json"]) for row in rows[:limit]]
        return items, has_more

    def stats(self) -> dict[str, int]:
        with self._connect() as conn:
            event_count = int(conn.execute("SELECT COUNT(*) FROM canonical_events").fetchone()[0])
            detection_count = int(conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0])
        return {"events": event_count, "detections": detection_count}

    def clear(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM detections")
            conn.execute("DELETE FROM canonical_events")
