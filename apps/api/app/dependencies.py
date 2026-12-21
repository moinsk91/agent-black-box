import os
from functools import lru_cache

from packages.runtime_defense import (
    InMemoryRuntimeDefenseStore,
    OperatingMode,
    PostgresRuntimeDefenseStore,
    RuntimeDefenseCoordinator,
)

from .event_store import EventStore, PostgresEventStore
from .settings import get_settings


@lru_cache
def _postgres_event_store() -> PostgresEventStore:
    settings = get_settings()
    return PostgresEventStore(settings.postgres_dsn)


def get_event_store() -> EventStore:
    return _postgres_event_store()


@lru_cache
def _default_defense_coordinator() -> RuntimeDefenseCoordinator:
    backend = os.getenv("ABB_DEFENSE_STORE_BACKEND", "postgres").strip().lower()
    raw_mode = os.getenv("ABB_RUNTIME_DEFENSE_DEFAULT_MODE", "observe").strip().upper()
    mode = OperatingMode(raw_mode)
    enable_synth = os.getenv("ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if backend == "memory":
        return RuntimeDefenseCoordinator(
            InMemoryRuntimeDefenseStore(),
            mode=mode,
            enable_synthetic_active_enforcement=enable_synth,
            auto_bootstrap=True,
        )
    settings = get_settings()
    coord = RuntimeDefenseCoordinator(
        PostgresRuntimeDefenseStore(settings.postgres_dsn),
        mode=mode,
        enable_synthetic_active_enforcement=enable_synth,
        auto_bootstrap=False,
    )
    return coord


def get_defense_coordinator() -> RuntimeDefenseCoordinator:
    coord = _default_defense_coordinator()
    try:
        coord.bootstrap_defaults()
    except Exception:
        # Defer if DB is not yet reachable during cold unit test probing; storage calls will surface real errors.
        pass
    return coord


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
