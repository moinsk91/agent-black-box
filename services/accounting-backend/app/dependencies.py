from functools import lru_cache
import os

from packages.runtime_security import is_production, require_production_secret

from .store import AccountingStore, PostgresAccountingStore


def _postgres_dsn() -> str:
    db = os.getenv("POSTGRES_DB", "agent_black_box")
    user = os.getenv("POSTGRES_USER", "agentbb")
    password = os.getenv("POSTGRES_PASSWORD", "agentbb_dev")
    require_production_secret("POSTGRES_PASSWORD", password)
    host = os.getenv("POSTGRES_HOST", "postgres")
    port = os.getenv("POSTGRES_PORT", "5432")
    return f"postgresql://{user}:{password}@{host}:{port}/{db}"


def _audit_retention_mode() -> str:
    mode = os.getenv("ACCOUNTING_AUDIT_RETENTION_MODE", "preserve").strip().lower()

    if is_production() and mode != "preserve":
        raise RuntimeError(
            "ACCOUNTING_AUDIT_RETENTION_MODE must be 'preserve' in production"
        )

    return mode


@lru_cache
def _postgres_store() -> PostgresAccountingStore:
    _audit_retention_mode()
    return PostgresAccountingStore(_postgres_dsn())


def get_accounting_store() -> AccountingStore:
    return _postgres_store()


def check_postgres() -> bool:
    import psycopg
    with psycopg.connect(_postgres_dsn(), connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            return cur.fetchone() == (1,)
