from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from threading import Lock
from typing import Any, Protocol

from packages.schemas import SecurityEvent


@dataclass(frozen=True)
class AcceptedEvent:
    event_id: str
    event_type: str


class DuplicateEventError(ValueError):
    pass


class EventNotFoundError(LookupError):
    pass


class EventStore(Protocol):
    def save(self, event: SecurityEvent) -> AcceptedEvent: ...

    def get(self, event_id: str) -> SecurityEvent | None: ...

    def list(self, *, run_id: str | None = None, limit: int = 100) -> list[SecurityEvent]: ...

    def query_events(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[SecurityEvent], bool]: ...

    def query_runs(
        self,
        *,
        agent_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]: ...

    def query_agents(
        self,
        *,
        run_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]: ...


class InMemoryEventStore:
    """Deterministic test/development store.

    Production uses PostgresEventStore. Keeping this implementation allows the
    API contract to be tested without requiring PostgreSQL on the host machine.
    """

    def __init__(self) -> None:
        self._events: dict[str, SecurityEvent] = {}
        self._order: list[str] = []
        self._lock = Lock()

    def save(self, event: SecurityEvent) -> AcceptedEvent:
        with self._lock:
            if event.event_id in self._events:
                raise DuplicateEventError(event.event_id)
            self._events[event.event_id] = event
            self._order.append(event.event_id)
        return AcceptedEvent(event_id=event.event_id, event_type=event.event_type.value)

    def get(self, event_id: str) -> SecurityEvent | None:
        with self._lock:
            return self._events.get(event_id)

    def list(self, *, run_id: str | None = None, limit: int = 100) -> list[SecurityEvent]:
        with self._lock:
            events = [self._events[event_id] for event_id in reversed(self._order)]
            if run_id is not None:
                events = [event for event in events if event.execution.run_id == run_id]
            return events[:limit]

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._order.clear()

    def query_events(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[SecurityEvent], bool]:
        limit = max(1, min(limit, 200))
        with self._lock:
            all_ev = list(self._events.values())
        filtered: list[SecurityEvent] = []
        for ev in all_ev:
            if run_id and ev.execution.run_id != run_id:
                continue
            if agent_id and agent_id not in {
                ev.actor.agent_instance_id,
                ev.actor.agent_definition_id,
            }:
                continue
            if event_type and ev.event_type.value != event_type:
                continue
            if since and ev.timestamp < since:
                continue
            if until and ev.timestamp > until:
                continue
            if cursor_ts is not None and cursor_id is not None:
                if (ev.timestamp, ev.event_id) >= (cursor_ts, cursor_id):
                    continue
            filtered.append(ev)
        filtered.sort(key=lambda e: (e.timestamp, e.event_id), reverse=True)
        has_more = len(filtered) > limit
        return filtered[:limit], has_more

    def query_runs(
        self,
        *,
        agent_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]:
        limit = max(1, min(limit, 200))
        with self._lock:
            all_ev = list(self._events.values())
        by_run: dict[str, dict[str, Any]] = {}
        for ev in all_ev:
            rid = ev.execution.run_id
            rec = by_run.setdefault(
                rid,
                {
                    "run_id": rid,
                    "event_count": 0,
                    "first_seen_dt": ev.timestamp,
                    "last_seen_dt": ev.timestamp,
                    "agent_ids": set(),
                    "resource_ids": set(),
                },
            )
            rec["event_count"] += 1
            if ev.timestamp < rec["first_seen_dt"]:
                rec["first_seen_dt"] = ev.timestamp
            if ev.timestamp > rec["last_seen_dt"]:
                rec["last_seen_dt"] = ev.timestamp
            ag = ev.actor.agent_instance_id or ev.actor.agent_definition_id
            if ag:
                rec["agent_ids"].add(ag)
            if ev.action and ev.action.resource_id:
                rec["resource_ids"].add(ev.action.resource_id)

        rows: list[dict[str, Any]] = []
        for rid, rec in by_run.items():
            if agent_id and agent_id not in rec["agent_ids"]:
                continue
            last_dt: datetime = rec["last_seen_dt"]
            if since and last_dt < since:
                continue
            if until and last_dt > until:
                continue
            if cursor_ts is not None and cursor_id is not None:
                if (last_dt, rid) >= (cursor_ts, cursor_id):
                    continue
            rows.append(
                {
                    "run_id": rid,
                    "event_count": rec["event_count"],
                    "first_seen": rec["first_seen_dt"].isoformat(),
                    "last_seen": last_dt.isoformat(),
                    "_sort_dt": last_dt,
                    "agent_ids": sorted(rec["agent_ids"]),
                    "resource_ids": sorted(rec["resource_ids"]),
                }
            )
        rows.sort(key=lambda r: (r["_sort_dt"], r["run_id"]), reverse=True)
        has_more = len(rows) > limit
        page = []
        for r in rows[:limit]:
            r_clean = {k: v for k, v in r.items() if k != "_sort_dt"}
            page.append(r_clean)
        return page, has_more

    def query_agents(
        self,
        *,
        run_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]:
        limit = max(1, min(limit, 200))
        with self._lock:
            all_ev = list(self._events.values())
        by_agent: dict[str, dict[str, Any]] = {}
        for ev in all_ev:
            if run_id and ev.execution.run_id != run_id:
                continue
            if since and ev.timestamp < since:
                continue
            if until and ev.timestamp > until:
                continue
            aid = ev.actor.agent_instance_id or ev.actor.agent_definition_id
            if not aid:
                continue
            rec = by_agent.setdefault(
                aid,
                {
                    "agent_id": aid,
                    "agent_definition_id": ev.actor.agent_definition_id,
                    "event_count": 0,
                    "first_seen_dt": ev.timestamp,
                    "last_seen_dt": ev.timestamp,
                    "run_ids": set(),
                    "parent_agent_ids": set(),
                },
            )
            rec["event_count"] += 1
            if not rec["agent_definition_id"] and ev.actor.agent_definition_id:
                rec["agent_definition_id"] = ev.actor.agent_definition_id
            if ev.timestamp < rec["first_seen_dt"]:
                rec["first_seen_dt"] = ev.timestamp
            if ev.timestamp > rec["last_seen_dt"]:
                rec["last_seen_dt"] = ev.timestamp
            rec["run_ids"].add(ev.execution.run_id)
            if ev.actor.parent_agent_id:
                rec["parent_agent_ids"].add(ev.actor.parent_agent_id)

        rows: list[dict[str, Any]] = []
        for aid, rec in by_agent.items():
            last_dt: datetime = rec["last_seen_dt"]
            if cursor_ts is not None and cursor_id is not None:
                if (last_dt, aid) >= (cursor_ts, cursor_id):
                    continue
            rows.append(
                {
                    "agent_id": aid,
                    "agent_definition_id": rec["agent_definition_id"],
                    "event_count": rec["event_count"],
                    "run_count": len(rec["run_ids"]),
                    "observed_in_runs": sorted(rec["run_ids"])[:25],
                    "parent_agent_ids": sorted(rec["parent_agent_ids"]),
                    "first_seen": rec["first_seen_dt"].isoformat(),
                    "last_seen": last_dt.isoformat(),
                    "_sort_dt": last_dt,
                }
            )
        rows.sort(key=lambda r: (r["_sort_dt"], r["agent_id"]), reverse=True)
        has_more = len(rows) > limit
        page = [{k: v for k, v in r.items() if k != "_sort_dt"} for r in rows[:limit]]
        return page, has_more


class PostgresEventStore:
    """Durable PostgreSQL implementation for canonical SecurityEvent v0.1."""

    _DDL = """
    CREATE TABLE IF NOT EXISTS security_events (
        id BIGSERIAL PRIMARY KEY,
        event_id TEXT NOT NULL UNIQUE,
        schema_version TEXT NOT NULL,
        event_type TEXT NOT NULL,
        event_timestamp TIMESTAMPTZ NOT NULL,
        run_id TEXT NOT NULL,
        task_id TEXT NULL,
        agent_instance_id TEXT NULL,
        parent_agent_id TEXT NULL,
        human_principal_id TEXT NULL,
        evidence_source TEXT NOT NULL,
        evidence_class TEXT NOT NULL,
        payload JSONB NOT NULL,
        ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_security_events_run_time
        ON security_events (run_id, event_timestamp DESC);

    CREATE INDEX IF NOT EXISTS idx_security_events_agent_time
        ON security_events (agent_instance_id, event_timestamp DESC)
        WHERE agent_instance_id IS NOT NULL;

    CREATE INDEX IF NOT EXISTS idx_security_events_type_time
        ON security_events (event_type, event_timestamp DESC);
    """

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._schema_ready = False
        self._schema_lock = Lock()

    def _connect(self):
        import psycopg

        return psycopg.connect(self._dsn, connect_timeout=5)

    def _ensure_schema(self) -> None:
        if self._schema_ready:
            return
        with self._schema_lock:
            if self._schema_ready:
                return
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(self._DDL)
                conn.commit()
            self._schema_ready = True

    def save(self, event: SecurityEvent) -> AcceptedEvent:
        import psycopg
        from psycopg.errors import UniqueViolation
        from psycopg.types.json import Jsonb

        self._ensure_schema()
        payload = event.model_dump(mode="json")

        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO security_events (
                            event_id,
                            schema_version,
                            event_type,
                            event_timestamp,
                            run_id,
                            task_id,
                            agent_instance_id,
                            parent_agent_id,
                            human_principal_id,
                            evidence_source,
                            evidence_class,
                            payload
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s
                        )
                        """,
                        (
                            event.event_id,
                            event.schema_version,
                            event.event_type.value,
                            event.timestamp,
                            event.execution.run_id,
                            event.execution.task_id,
                            event.actor.agent_instance_id,
                            event.actor.parent_agent_id,
                            event.actor.human_principal_id,
                            event.evidence.source,
                            event.evidence.evidence_class.value,
                            Jsonb(payload),
                        ),
                    )
                conn.commit()
        except UniqueViolation as exc:
            raise DuplicateEventError(event.event_id) from exc

        return AcceptedEvent(event_id=event.event_id, event_type=event.event_type.value)

    def get(self, event_id: str) -> SecurityEvent | None:
        import psycopg
        from psycopg.rows import dict_row

        self._ensure_schema()
        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    "SELECT payload FROM security_events WHERE event_id = %s",
                    (event_id,),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return SecurityEvent.model_validate(row["payload"])

    def list(self, *, run_id: str | None = None, limit: int = 100) -> list[SecurityEvent]:
        import psycopg
        from psycopg.rows import dict_row

        self._ensure_schema()
        limit = max(1, min(limit, 500))

        if run_id is None:
            query = """
                SELECT payload
                FROM security_events
                ORDER BY event_timestamp DESC, id DESC
                LIMIT %s
            """
            params = (limit,)
        else:
            query = """
                SELECT payload
                FROM security_events
                WHERE run_id = %s
                ORDER BY event_timestamp DESC, id DESC
                LIMIT %s
            """
            params = (run_id, limit)

        with self._connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(query, params)
                rows = cur.fetchall()

        return [SecurityEvent.model_validate(row["payload"]) for row in rows]

    def query_events(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[SecurityEvent], bool]:
        from psycopg.rows import dict_row

        self._ensure_schema()
        limit = max(1, min(limit, 200))
        clauses: list[str] = []
        params: list[Any] = []
        if run_id:
            clauses.append("run_id = %s")
            params.append(run_id)
        if agent_id:
            clauses.append("(agent_instance_id = %s OR payload->'actor'->>'agent_definition_id' = %s)")
            params.extend([agent_id, agent_id])
        if event_type:
            clauses.append("event_type = %s")
            params.append(event_type)
        if since is not None:
            clauses.append("event_timestamp >= %s")
            params.append(since)
        if until is not None:
            clauses.append("event_timestamp <= %s")
            params.append(until)
        if cursor_ts is not None and cursor_id is not None:
            clauses.append("(event_timestamp < %s OR (event_timestamp = %s AND event_id < %s))")
            params.extend([cursor_ts, cursor_ts, cursor_id])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT payload
            FROM security_events
            {where_sql}
            ORDER BY event_timestamp DESC, event_id DESC
            LIMIT %s
        """
        params.append(limit + 1)
        with self._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
        has_more = len(rows) > limit
        return [SecurityEvent.model_validate(r["payload"]) for r in rows[:limit]], has_more

    def query_runs(
        self,
        *,
        agent_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]:
        from psycopg.rows import dict_row

        self._ensure_schema()
        limit = max(1, min(limit, 200))
        having_clauses: list[str] = []
        params: list[Any] = []
        if agent_id:
            having_clauses.append(
                "BOOL_OR(agent_instance_id = %s OR payload->'actor'->>'agent_definition_id' = %s)"
            )
            params.extend([agent_id, agent_id])
        if since is not None:
            having_clauses.append("MAX(event_timestamp) >= %s")
            params.append(since)
        if until is not None:
            having_clauses.append("MAX(event_timestamp) <= %s")
            params.append(until)
        if cursor_ts is not None and cursor_id is not None:
            having_clauses.append(
                "(MAX(event_timestamp) < %s OR (MAX(event_timestamp) = %s AND run_id < %s))"
            )
            params.extend([cursor_ts, cursor_ts, cursor_id])

        having_sql = ("HAVING " + " AND ".join(having_clauses)) if having_clauses else ""
        sql = f"""
            SELECT
                run_id,
                COUNT(*)::int AS event_count,
                MIN(event_timestamp) AS first_seen,
                MAX(event_timestamp) AS last_seen,
                ARRAY_REMOVE(ARRAY_AGG(DISTINCT COALESCE(agent_instance_id, payload->'actor'->>'agent_definition_id')), NULL) AS agent_ids,
                ARRAY_REMOVE(ARRAY_AGG(DISTINCT payload->'action'->>'resource_id'), NULL) AS resource_ids
            FROM security_events
            GROUP BY run_id
            {having_sql}
            ORDER BY MAX(event_timestamp) DESC, run_id DESC
            LIMIT %s
        """
        params.append(limit + 1)
        with self._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
        has_more = len(rows) > limit
        items = [
            {
                "run_id": r["run_id"],
                "event_count": int(r["event_count"]),
                "first_seen": r["first_seen"].isoformat(),
                "last_seen": r["last_seen"].isoformat(),
                "agent_ids": sorted(r["agent_ids"] or []),
                "resource_ids": sorted(r["resource_ids"] or []),
            }
            for r in rows[:limit]
        ]
        return items, has_more

    def query_agents(
        self,
        *,
        run_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor_ts: datetime | None = None,
        cursor_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]:
        from psycopg.rows import dict_row

        self._ensure_schema()
        limit = max(1, min(limit, 200))
        where_clauses = ["COALESCE(agent_instance_id, payload->'actor'->>'agent_definition_id') IS NOT NULL"]
        params: list[Any] = []
        if run_id:
            where_clauses.append("run_id = %s")
            params.append(run_id)
        if since is not None:
            where_clauses.append("event_timestamp >= %s")
            params.append(since)
        if until is not None:
            where_clauses.append("event_timestamp <= %s")
            params.append(until)

        having_clauses: list[str] = []
        if cursor_ts is not None and cursor_id is not None:
            having_clauses.append(
                "(MAX(event_timestamp) < %s OR (MAX(event_timestamp) = %s AND COALESCE(agent_instance_id, payload->'actor'->>'agent_definition_id') < %s))"
            )
            params.extend([cursor_ts, cursor_ts, cursor_id])

        where_sql = "WHERE " + " AND ".join(where_clauses)
        having_sql = ("HAVING " + " AND ".join(having_clauses)) if having_clauses else ""
        sql = f"""
            SELECT
                COALESCE(agent_instance_id, payload->'actor'->>'agent_definition_id') AS agent_id,
                MAX(payload->'actor'->>'agent_definition_id') AS agent_definition_id,
                COUNT(*)::int AS event_count,
                COUNT(DISTINCT run_id)::int AS run_count,
                ARRAY_AGG(DISTINCT run_id) AS observed_in_runs,
                ARRAY_REMOVE(ARRAY_AGG(DISTINCT parent_agent_id), NULL) AS parent_agent_ids,
                MIN(event_timestamp) AS first_seen,
                MAX(event_timestamp) AS last_seen
            FROM security_events
            {where_sql}
            GROUP BY COALESCE(agent_instance_id, payload->'actor'->>'agent_definition_id')
            {having_sql}
            ORDER BY MAX(event_timestamp) DESC, COALESCE(agent_instance_id, payload->'actor'->>'agent_definition_id') DESC
            LIMIT %s
        """
        params.append(limit + 1)
        with self._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
        has_more = len(rows) > limit
        items = [
            {
                "agent_id": r["agent_id"],
                "agent_definition_id": r["agent_definition_id"],
                "event_count": int(r["event_count"]),
                "run_count": int(r["run_count"]),
                "observed_in_runs": sorted(r["observed_in_runs"] or [])[:25],
                "parent_agent_ids": sorted(r["parent_agent_ids"] or []),
                "first_seen": r["first_seen"].isoformat(),
                "last_seen": r["last_seen"].isoformat(),
            }
            for r in rows[:limit]
        ]
        return items, has_more

