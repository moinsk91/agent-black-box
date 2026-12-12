#!/usr/bin/env python3
"""Agent Black Box - PostgreSQL logical backup / verify / restore helper.

Wraps `docker compose exec -T postgres pg_dump|pg_restore|createdb` so an operator gets a repeatable,
checksummed backup and a SAFE restore. It is a tool only: nothing here runs unless an operator invokes
it, and importing it has no side effects.

Safety properties
- backup is read-only for the database (pg_dump); output is written 0600 with a SHA-256 sidecar.
- restore NEVER touches the live database by default: it creates a NEW scratch database
  (default `<live>_restore_<UTC timestamp>`) and restores into it.
- Restoring into an existing/live database requires BOTH `--allow-overwrite` and
  `--confirm-database <exact name>`; even then the target is dropped only with `--drop-existing`.
- Database names are validated (`^[a-z_][a-z0-9_]{0,62}$`) and passed as positional shell arguments, never
  interpolated into a shell string. Dump contents and credentials are never printed.
- Dumps contain security telemetry: store them encrypted off-host (encryption is the operator's step).

Neo4j is not covered here; see scripts/neo4j_offline_backup.sh / neo4j_offline_restore.sh.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path

DB_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
DEFAULT_DB = "agent_black_box"
DEFAULT_SERVICE = "postgres"

Runner = Callable[..., "subprocess.CompletedProcess"]


class BackupError(RuntimeError):
    pass


def validate_db_name(name: str) -> str:
    if not DB_NAME_RE.fullmatch(name or ""):
        raise BackupError(f"invalid database name {name!r} (allowed: lowercase letters, digits, underscore)")
    return name


def compose_base(compose_files: Sequence[str], service: str, env_file: Path | None = None) -> list[str]:
    cmd = ["docker", "compose"]
    if env_file is not None:
        cmd += ["--env-file", str(env_file)]
    for compose_file in compose_files:
        cmd += ["-f", compose_file]
    return cmd + ["exec", "-T", service]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _utc_stamp(now: datetime | None = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")


def backup(
    output_dir: Path,
    *,
    compose_files: Sequence[str],
    env_file: Path | None = None,
    db: str = DEFAULT_DB,
    service: str = DEFAULT_SERVICE,
    runner: Runner = subprocess.run,
    now: datetime | None = None,
) -> Path:
    validate_db_name(db)
    output_dir.mkdir(parents=True, exist_ok=True)
    dump_path = output_dir / f"{db}-{_utc_stamp(now)}.dump"
    if dump_path.exists():
        raise BackupError(f"refusing to overwrite existing backup {dump_path}")

    cmd = compose_base(compose_files, service, env_file=env_file) + [
        "sh", "-c", 'pg_dump -U "$POSTGRES_USER" -d "$1" --format=custom --no-owner --no-privileges', "sh", db,
    ]
    fd = os.open(dump_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            result = runner(cmd, stdout=handle, stderr=subprocess.PIPE, check=False)
    except BaseException:
        dump_path.unlink(missing_ok=True)
        raise
    if result.returncode != 0 or dump_path.stat().st_size == 0:
        dump_path.unlink(missing_ok=True)
        raise BackupError("pg_dump failed or produced an empty file (backup discarded)")

    digest = _sha256_file(dump_path)
    sidecar = dump_path.with_name(dump_path.name + ".sha256")
    sidecar.write_text(f"{digest}  {dump_path.name}\n", encoding="utf-8")
    try:
        os.chmod(sidecar, 0o600)
    except OSError:
        pass
    return dump_path


def verify(
    dump_path: Path,
    *,
    compose_files: Sequence[str],
    env_file: Path | None = None,
    service: str = DEFAULT_SERVICE,
    runner: Runner = subprocess.run,
) -> str:
    """Check the SHA-256 sidecar and that pg_restore can list the archive. Returns the digest."""
    sidecar = dump_path.with_name(dump_path.name + ".sha256")
    if not dump_path.is_file() or not sidecar.is_file():
        raise BackupError("dump or .sha256 sidecar missing")
    expected = sidecar.read_text(encoding="utf-8").split()[0]
    actual = _sha256_file(dump_path)
    if expected != actual:
        raise BackupError("SHA-256 mismatch: backup is corrupt or was modified")

    cmd = compose_base(compose_files, service, env_file=env_file) + ["pg_restore", "--list"]
    with dump_path.open("rb") as handle:
        result = runner(cmd, stdin=handle, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    if result.returncode != 0:
        raise BackupError("pg_restore could not read the archive")
    return actual


def default_restore_target(live_db: str, now: datetime | None = None) -> str:
    return validate_db_name(f"{live_db}_restore_{_utc_stamp(now).lower().replace('t', '_').replace('z', '')}")


def restore(
    dump_path: Path,
    *,
    compose_files: Sequence[str],
    env_file: Path | None = None,
    live_db: str = DEFAULT_DB,
    target_db: str | None = None,
    allow_overwrite: bool = False,
    confirm_database: str | None = None,
    drop_existing: bool = False,
    service: str = DEFAULT_SERVICE,
    runner: Runner = subprocess.run,
    now: datetime | None = None,
) -> str:
    validate_db_name(live_db)
    verify(dump_path, compose_files=compose_files, env_file=env_file, service=service, runner=runner)
    target = validate_db_name(target_db) if target_db else default_restore_target(live_db, now)

    if target == live_db:
        if not (allow_overwrite and confirm_database == live_db):
            raise BackupError(
                f"refusing to restore into the live database '{live_db}'. Restore to a new scratch database, or pass "
                f"--allow-overwrite --confirm-database {live_db} (and --drop-existing) deliberately."
            )
        if not drop_existing:
            raise BackupError("overwriting the live database also requires --drop-existing")

    base = compose_base(compose_files, service, env_file=env_file)
    if target == live_db:
        step = runner(base + ["sh", "-c", 'dropdb -U "$POSTGRES_USER" --if-exists "$1"', "sh", target], check=False,
                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if step.returncode != 0:
            raise BackupError("dropdb failed")
    create = runner(base + ["sh", "-c", 'createdb -U "$POSTGRES_USER" "$1"', "sh", target], check=False,
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if create.returncode != 0:
        raise BackupError(f"createdb '{target}' failed (does it already exist?)")

    with dump_path.open("rb") as handle:
        result = runner(
            base + ["sh", "-c", 'pg_restore -U "$POSTGRES_USER" -d "$1" --no-owner --no-privileges --exit-on-error', "sh", target],
            stdin=handle, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False,
        )
    if result.returncode != 0:
        raise BackupError(f"pg_restore into '{target}' failed; the scratch database was left for inspection")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PostgreSQL backup/verify/restore via docker compose exec.")
    parser.add_argument("-f", "--compose-file", action="append", dest="compose_files", default=None,
                        help="compose file (repeatable). Default: docker-compose.yml")
    parser.add_argument("--env-file", type=Path, default=None,
                        help="optional env file passed to `docker compose --env-file`")
    parser.add_argument("--service", default=DEFAULT_SERVICE)
    sub = parser.add_subparsers(dest="command", required=True)

    p_backup = sub.add_parser("backup")
    p_backup.add_argument("--output-dir", type=Path, default=Path("backups-local"))
    p_backup.add_argument("--db", default=DEFAULT_DB)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("dump", type=Path)

    p_restore = sub.add_parser("restore")
    p_restore.add_argument("dump", type=Path)
    p_restore.add_argument("--live-db", default=DEFAULT_DB)
    p_restore.add_argument("--target-db", default=None)
    p_restore.add_argument("--allow-overwrite", action="store_true")
    p_restore.add_argument("--confirm-database", default=None)
    p_restore.add_argument("--drop-existing", action="store_true")

    args = parser.parse_args(argv)
    compose_files = args.compose_files or ["docker-compose.yml"]
    try:
        if args.command == "backup":
            path = backup(args.output_dir, compose_files=compose_files, env_file=args.env_file, db=args.db, service=args.service)
            print(f"[+] Backup written: {path} (0600) with SHA-256 sidecar. Encrypt and copy it off-host.")
        elif args.command == "verify":
            digest = verify(args.dump, compose_files=compose_files, env_file=args.env_file, service=args.service)
            print(f"[+] Verified. SHA-256 {digest}; pg_restore can read the archive.")
        else:
            target = restore(
                args.dump, compose_files=compose_files, env_file=args.env_file, live_db=args.live_db, target_db=args.target_db,
                allow_overwrite=args.allow_overwrite, confirm_database=args.confirm_database,
                drop_existing=args.drop_existing, service=args.service,
            )
            print(f"[+] Restored into database '{target}'. Inspect it, then switch services deliberately (not automated).")
    except BackupError as exc:
        print(f"[!] {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
