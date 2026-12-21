from __future__ import annotations

import sqlite3
from pathlib import Path
from threading import RLock

from packages.schemas import SecurityEvent
from packages.security_models import Incident


class _AutoClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            return super().__exit__(exc_type, exc_val, exc_tb)
        finally:
            self.close()


class IncidentStore:
    """Durable prototype store for canonical events and correlated incidents."""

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
                    f"incident sqlite schema version {current_version} "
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
                CREATE INDEX IF NOT EXISTS idx_incident_events_run_time
                    ON canonical_events(run_id, timestamp, event_id);

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    subject_key TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_run
                    ON incidents(run_id, severity, risk_score);
                """
            )
            conn.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")
            conn.commit()

    def put_event(self, event: SecurityEvent) -> bool:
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
                    event.model_dump_json(),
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

    def upsert_incident(self, incident: Incident) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents(
                    incident_id, run_id, subject_key, severity, status,
                    risk_score, first_seen, last_seen, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    severity = excluded.severity,
                    status = excluded.status,
                    risk_score = excluded.risk_score,
                    first_seen = excluded.first_seen,
                    last_seen = excluded.last_seen,
                    payload_json = excluded.payload_json
                """,
                (
                    incident.incident_id,
                    incident.run_id,
                    incident.subject_key,
                    incident.severity.value,
                    incident.status,
                    incident.risk_score,
                    incident.first_seen.isoformat(),
                    incident.last_seen.isoformat(),
                    incident.model_dump_json(),
                ),
            )

    def run_incidents(self, run_id: str) -> list[Incident]:
        severity_order = "CASE severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END"
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT payload_json FROM incidents
                WHERE run_id = ?
                ORDER BY {severity_order} DESC, risk_score DESC, first_seen
                """,
                (run_id,),
            ).fetchall()
        return [Incident.model_validate_json(row["payload_json"]) for row in rows]

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return Incident.model_validate_json(row["payload_json"]) if row else None

    def query_incidents(
        self,
        *,
        run_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor_last_seen: str | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[Incident], bool]:
        limit = max(1, min(limit, 200))
        clauses: list[str] = []
        params: list[object] = []
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        if severity:
            clauses.append("UPPER(severity) = ?")
            params.append(severity.upper())
        if status:
            clauses.append("UPPER(status) = ?")
            params.append(status.upper())
        if since:
            clauses.append("last_seen >= ?")
            params.append(since)
        if until:
            clauses.append("last_seen <= ?")
            params.append(until)
        if cursor_last_seen is not None and cursor_id is not None:
            clauses.append("(last_seen < ? OR (last_seen = ? AND incident_id < ?))")
            params.extend([cursor_last_seen, cursor_last_seen, cursor_id])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT payload_json FROM incidents
            {where_sql}
            ORDER BY last_seen DESC, incident_id DESC
            LIMIT ?
        """
        params.append(limit + 1)
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        has_more = len(rows) > limit
        items = [Incident.model_validate_json(row["payload_json"]) for row in rows[:limit]]
        return items, has_more

    def stats(self) -> dict[str, int]:
        with self._connect() as conn:
            event_count = int(conn.execute("SELECT COUNT(*) FROM canonical_events").fetchone()[0])
            incident_count = int(conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0])
        return {"events": event_count, "incidents": incident_count}

    def clear(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM canonical_events")
