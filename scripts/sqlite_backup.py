from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
import sqlite3
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest().upper()


def inspect_database(path: Path) -> dict[str, object]:
    with closing(sqlite3.connect(path)) as conn:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        user_version = conn.execute("PRAGMA user_version").fetchone()[0]

    return {
        "integrity": integrity,
        "user_version": user_version,
    }


def backup_database(source: Path, destination: Path) -> dict[str, object]:
    source = source.resolve()
    destination = destination.resolve()

    if not source.is_file():
        raise FileNotFoundError(f"SQLite source database not found: {source}")

    if source == destination:
        raise ValueError("source and destination must be different files")

    destination.parent.mkdir(parents=True, exist_ok=True)

    temporary = destination.with_name(destination.name + ".partial")

    if temporary.exists():
        temporary.unlink()

    try:
        source_conn = sqlite3.connect(
            f"file:{source.as_posix()}?mode=ro",
            uri=True,
        )
        destination_conn = sqlite3.connect(temporary)

        try:
            source_conn.backup(destination_conn)
        finally:
            destination_conn.close()
            source_conn.close()

        metadata = inspect_database(temporary)

        if metadata["integrity"] != "ok":
            raise RuntimeError(
                f"backup integrity check failed: {metadata['integrity']}"
            )

        os.replace(temporary, destination)

        return {
            "source": str(source),
            "destination": str(destination),
            "sha256": sha256_file(destination),
            "integrity": metadata["integrity"],
            "user_version": metadata["user_version"],
            "size_bytes": destination.stat().st_size,
        }
    finally:
        if temporary.exists():
            temporary.unlink()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a consistent online backup of an Agent Black Box SQLite database."
    )
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    args = parser.parse_args()

    result = backup_database(args.source, args.destination)

    print(json.dumps(result, sort_keys=True))
    print("SQLITE_BACKUP_OK")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
