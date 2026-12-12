from __future__ import annotations

from dataclasses import dataclass
from threading import Lock
from typing import Protocol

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

