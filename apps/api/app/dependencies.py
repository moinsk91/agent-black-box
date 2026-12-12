from functools import lru_cache

from .event_store import EventStore, PostgresEventStore
from .settings import get_settings


@lru_cache
def _postgres_event_store() -> PostgresEventStore:
    settings = get_settings()
    return PostgresEventStore(settings.postgres_dsn)


def get_event_store() -> EventStore:
    return _postgres_event_store()


def check_postgres() -> bool:
    # Lazy imports keep API unit tests runnable without infrastructure drivers
    # installed in the host interpreter. The Docker image installs them.
    import psycopg

    settings = get_settings()
    with psycopg.connect(settings.postgres_dsn, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            return cur.fetchone() == (1,)


def check_neo4j() -> bool:
    from neo4j import GraphDatabase

    settings = get_settings()
    driver = GraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password),
    )
    try:
        driver.verify_connectivity()
        with driver.session() as session:
            return session.run("RETURN 1 AS ok").single()["ok"] == 1
    finally:
        driver.close()
