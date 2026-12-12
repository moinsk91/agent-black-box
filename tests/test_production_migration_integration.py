from __future__ import annotations

from pathlib import Path

from scripts.postgres_migrate import default_dsn


ROOT = Path(__file__).resolve().parents[1]


def test_default_dsn_uses_postgres_environment(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("POSTGRES_DB", "p5_db")
    monkeypatch.setenv("POSTGRES_USER", "p5_user")
    monkeypatch.setenv("POSTGRES_PASSWORD", "p5_password")
    monkeypatch.setenv("POSTGRES_HOST", "p5_postgres")
    monkeypatch.setenv("POSTGRES_PORT", "5439")

    dsn = default_dsn()

    assert "dbname=p5_db" in dsn
    assert "user=p5_user" in dsn
    assert "password=p5_password" in dsn
    assert "host=p5_postgres" in dsn
    assert "port=5439" in dsn


def test_database_url_override_wins(monkeypatch):
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://example:example@example-db:5432/example",
    )

    assert default_dsn() == (
        "postgresql://example:example@example-db:5432/example"
    )


def test_accounting_image_contains_migration_assets():
    text = (
        ROOT
        / "services"
        / "accounting-backend"
        / "Dockerfile"
    ).read_text(encoding="utf-8")

    assert "COPY scripts/postgres_migrate.py ./scripts/postgres_migrate.py" in text
    assert (
        "COPY infrastructure/postgres/migrations "
        "./infrastructure/postgres/migrations"
    ) in text


def test_production_compose_has_migration_gate():
    text = (
        ROOT / "docker-compose.production.yml"
    ).read_text(encoding="utf-8")

    assert "  postgres-migrate:" in text
    assert "condition: service_completed_successfully" in text
    assert "/workspace/scripts/postgres_migrate.py" in text

    api_block = text.split("  api:\n", 1)[1].split(
        "\n  graph-builder:\n", 1
    )[0]

    accounting_block = text.split(
        "  accounting-backend:\n", 1
    )[1].split("\n  accounting-mcp:\n", 1)[0]

    assert "postgres-migrate:" in api_block
    assert "postgres-migrate:" in accounting_block
