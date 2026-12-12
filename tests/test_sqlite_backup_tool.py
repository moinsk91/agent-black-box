from __future__ import annotations

from contextlib import closing
import sqlite3
from pathlib import Path

import pytest

from scripts.sqlite_backup import backup_database


def create_database(path: Path) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA user_version = 1")
        conn.execute(
            "CREATE TABLE evidence (id INTEGER PRIMARY KEY, value TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO evidence(value) VALUES ('preserve-me')"
        )
        conn.commit()


def test_backup_preserves_data_and_schema_version(tmp_path: Path) -> None:
    source = tmp_path / "source.db"
    backup = tmp_path / "backup.db"

    create_database(source)

    result = backup_database(source, backup)

    assert result["integrity"] == "ok"
    assert result["user_version"] == 1
    assert len(result["sha256"]) == 64
    assert result["size_bytes"] > 0

    with closing(sqlite3.connect(backup)) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        assert (
            conn.execute("SELECT value FROM evidence").fetchone()[0]
            == "preserve-me"
        )


def test_backup_does_not_modify_source(tmp_path: Path) -> None:
    source = tmp_path / "source.db"
    backup = tmp_path / "backup.db"

    create_database(source)

    with closing(sqlite3.connect(source)) as conn:
        before = conn.execute(
            "SELECT id, value FROM evidence ORDER BY id"
        ).fetchall()

    backup_database(source, backup)

    with closing(sqlite3.connect(source)) as conn:
        after = conn.execute(
            "SELECT id, value FROM evidence ORDER BY id"
        ).fetchall()

    assert before == after


def test_missing_source_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        backup_database(
            tmp_path / "missing.db",
            tmp_path / "backup.db",
        )


def test_source_cannot_equal_destination(tmp_path: Path) -> None:
    source = tmp_path / "source.db"
    create_database(source)

    with pytest.raises(ValueError):
        backup_database(source, source)
