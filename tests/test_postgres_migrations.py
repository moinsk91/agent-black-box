from pathlib import Path
import importlib.util


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "postgres_migrate.py"
MIGRATIONS = ROOT / "infrastructure" / "postgres" / "migrations"


def load_module():
    spec = importlib.util.spec_from_file_location("postgres_migrate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_migration_files_are_ordered_and_versioned():
    module = load_module()
    files = module.migration_files(MIGRATIONS)
    assert [path.name for path in files] == [
        "001_security_events.sql",
        "002_accounting_backend.sql",
        "003_edge_rate_limit_buckets.sql",
        "004_runtime_defense.sql",
        "005_runtime_defense_v130.sql",
        "006_distributed_enterprise_v140.sql",
        "007_swarm_containment_v150.sql",
        "008_production_hardening_v160.sql",
    ]


def test_migration_hash_is_stable_sha256():
    module = load_module()
    digest = module.file_sha256(MIGRATIONS / "001_security_events.sql")
    assert len(digest) == 64
    assert digest == digest.upper()


def test_migrations_are_idempotent_sql():
    for path in MIGRATIONS.glob("*.sql"):
        text = path.read_text(encoding="utf-8")
        assert "CREATE TABLE IF NOT EXISTS" in text
        assert "DROP TABLE" not in text.upper()
        assert "DROP DATABASE" not in text.upper()


def test_ledger_is_append_only_metadata_shape():
    module = load_module()
    ddl = module.LEDGER_DDL
    assert "agentbb_schema_migrations" in ddl
    assert "version TEXT PRIMARY KEY" in ddl
    assert "sha256 TEXT NOT NULL" in ddl
    assert "applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()" in ddl
