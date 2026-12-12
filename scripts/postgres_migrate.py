from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path

import psycopg
from psycopg.conninfo import make_conninfo


LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS agentbb_schema_migrations (
    version TEXT PRIMARY KEY,
    filename TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


def default_dsn() -> str:
    configured = os.getenv("DATABASE_URL")

    if configured:
        return configured

    return make_conninfo(
        dbname=os.getenv("POSTGRES_DB", "agent_black_box"),
        user=os.getenv("POSTGRES_USER", "agentbb"),
        password=os.getenv("POSTGRES_PASSWORD", "agentbb_dev"),
        host=os.getenv("POSTGRES_HOST", "postgres"),
        port=os.getenv("POSTGRES_PORT", "5432"),
    )


def migration_files(directory: Path) -> list[Path]:
    return sorted(
        path
        for path in directory.glob("*.sql")
        if path.is_file() and path.name[:3].isdigit()
    )


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def apply_migrations(*, dsn: str, directory: Path) -> list[str]:
    applied_now: list[str] = []

    with psycopg.connect(dsn, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute(LEDGER_DDL)
        conn.commit()

        for path in migration_files(directory):
            version = path.name.split("_", 1)[0]
            digest = file_sha256(path)

            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT filename, sha256
                    FROM agentbb_schema_migrations
                    WHERE version = %s
                    """,
                    (version,),
                )
                existing = cur.fetchone()

            if existing is not None:
                existing_filename, existing_digest = existing
                if existing_filename != path.name or existing_digest != digest:
                    raise RuntimeError(
                        f"migration checksum mismatch for version {version}: "
                        f"database={existing_filename}:{existing_digest} "
                        f"filesystem={path.name}:{digest}"
                    )
                continue

            sql = path.read_text(encoding="utf-8")

            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(sql)
                    cur.execute(
                        """
                        INSERT INTO agentbb_schema_migrations(version, filename, sha256)
                        VALUES (%s, %s, %s)
                        """,
                        (version, path.name, digest),
                    )

            applied_now.append(version)

    return applied_now


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Apply ordered Agent Black Box PostgreSQL migrations."
    )
    parser.add_argument(
        "--dsn",
        default=default_dsn(),
    )
    parser.add_argument(
        "--directory",
        type=Path,
        default=Path("/workspace/infrastructure/postgres/migrations"),
    )
    args = parser.parse_args()

    applied = apply_migrations(dsn=args.dsn, directory=args.directory)

    if applied:
        print("Applied=" + ",".join(applied))
    else:
        print("Applied=none")

    print("POSTGRES_MIGRATIONS_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
