"""Targeted tests for hosted-ingress hardening and the Postgres backup/restore helper.

No Docker, network or database is used: subprocess calls are replaced by a recording fake runner and
compose/nginx inputs are read from the repository (or mutated copies of it).
"""

from __future__ import annotations

import copy
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import postgres_backup_restore as pbr  # noqa: E402

try:
    import yaml  # noqa: F401
except ImportError:  # pragma: no cover
    yaml = None

import check_production_exposure as cpe  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ["docker-compose.yml", "docker-compose.production.yml"]
NOW = datetime(2026, 11, 11, 16, 0, 0, tzinfo=timezone.utc)


class FakeRunner:
    def __init__(self, fail_on: str | None = None, dump_bytes: bytes = b"PGDMP-synthetic") -> None:
        self.calls: list[list[str]] = []
        self.fail_on = fail_on
        self.dump_bytes = dump_bytes

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        joined = " ".join(cmd)
        stdout = kwargs.get("stdout")
        if "pg_dump" in joined and stdout not in (None, subprocess.DEVNULL, subprocess.PIPE):
            stdout.write(self.dump_bytes)
        if self.fail_on and self.fail_on in joined:
            return subprocess.CompletedProcess(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0)


def _needs_yaml(test):
    def wrapper(self):
        if yaml is None:
            raise unittest.SkipTest("PyYAML not installed")
        return test(self)

    wrapper.__name__ = test.__name__
    return wrapper


def _load(path: str) -> dict:
    return cpe._load_yaml((ROOT / path).read_text(encoding="utf-8"))


class IngressAndExposureTests(unittest.TestCase):
    @_needs_yaml
    def test_real_compose_publishes_only_ingress_80_443(self) -> None:
        base, overlay = _load("docker-compose.yml"), _load("docker-compose.production.yml")
        self.assertEqual(cpe.check_compose(base, overlay), [])
        ports = cpe.effective_ports(base, overlay)
        self.assertEqual({(p[1], p[2]) for p in ports["ingress"]}, {("80", "8080"), ("443", "8443")})
        self.assertTrue(all(not v for k, v in ports.items() if k != "ingress"))

    @_needs_yaml
    def test_base_compose_alone_is_flagged_as_exposed(self) -> None:
        base = _load("docker-compose.yml")
        errors = cpe.check_compose(base, {"services": {}})
        self.assertTrue(any("publishes host ports" in e for e in errors))

    @_needs_yaml
    def test_backend_port_published_in_overlay_is_detected(self) -> None:
        base, overlay = _load("docker-compose.yml"), copy.deepcopy(_load("docker-compose.production.yml"))
        overlay["services"]["postgres"]["ports"] = ["5432:5432"]
        errors = cpe.check_compose(base, overlay)
        self.assertTrue(any("service 'postgres'" in e for e in errors))

    @_needs_yaml
    def test_host_network_privileged_and_docker_socket_are_detected(self) -> None:
        base, overlay = _load("docker-compose.yml"), copy.deepcopy(_load("docker-compose.production.yml"))
        overlay["services"]["api"]["network_mode"] = "host"
        overlay["services"]["graph-builder"]["privileged"] = True
        overlay["services"]["normalizer"]["volumes"] = ["/var/run/docker.sock:/var/run/docker.sock"]
        text = " | ".join(cpe.check_compose(base, overlay))
        self.assertIn("host networking", text)
        self.assertIn("privileged", text)
        self.assertIn("Docker socket", text)

    def _nginx(self) -> tuple[str, str]:
        return (
            (ROOT / "infrastructure/ingress/nginx.conf").read_text(encoding="utf-8"),
            (ROOT / "infrastructure/ingress/abb-auth/auth.conf").read_text(encoding="utf-8"),
        )

    def test_ingress_config_passes_invariants(self) -> None:
        nginx, auth = self._nginx()
        self.assertEqual(cpe.check_ingress(nginx, auth), [])

    def test_default_auth_snippet_denies_everyone(self) -> None:
        _nginx, auth = self._nginx()
        effective = "\n".join(l for l in auth.splitlines() if not l.strip().startswith("#")).strip()
        self.assertEqual(effective, "return 401;")

    def test_removing_auth_request_is_detected(self) -> None:
        nginx, auth = self._nginx()
        errors = cpe.check_ingress(nginx.replace("auth_request /_abb_auth;", ""), auth)
        self.assertTrue(any("auth_request" in e for e in errors))

    def test_permissive_auth_default_is_detected(self) -> None:
        nginx, _auth = self._nginx()
        self.assertTrue(cpe.check_ingress(nginx, "return 204;"))

    def test_exposing_collector_flush_or_open_v1_is_detected(self) -> None:
        nginx, auth = self._nginx()
        errors = cpe.check_ingress(nginx.replace("location /v1/ {\n            return 404;", "location /v1/ {\n            proxy_pass https://collector:8400;"), auth)
        self.assertTrue(errors)
        errors2 = cpe.check_ingress(nginx + "\n# x\nlocation = /v1/collector/flush { }", auth)
        self.assertTrue(any("flush" in e for e in errors2))

    def test_extra_backend_proxy_is_detected(self) -> None:
        nginx, auth = self._nginx()
        errors = cpe.check_ingress(nginx.replace("proxy_pass http://dashboard:3000;", "proxy_pass http://api:8000;"), auth)
        self.assertTrue(errors)

    def test_ingress_dockerfile_ships_default_deny_snippet(self) -> None:
        text = (ROOT / "infrastructure/ingress/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("abb-auth/auth.conf /etc/nginx/abb-auth/auth.conf", text)


class PostgresBackupRestoreTests(unittest.TestCase):
    def test_db_name_validation_blocks_injection(self) -> None:
        for bad in ("", "Agent", "a;drop", "a b", "a" * 64, "1abc", "a-b"):
            with self.assertRaises(pbr.BackupError):
                pbr.validate_db_name(bad)
        self.assertEqual(pbr.validate_db_name("agent_black_box"), "agent_black_box")

    def test_backup_writes_checksummed_private_file_with_safe_command(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as d:
            path = pbr.backup(Path(d), compose_files=COMPOSE, runner=runner, now=NOW)
            self.assertTrue(path.name.startswith("agent_black_box-20261111T160000Z"))
            self.assertEqual(path.read_bytes(), b"PGDMP-synthetic")
            sidecar = path.with_name(path.name + ".sha256")
            self.assertTrue(sidecar.read_text().strip().endswith(path.name))
            if sys.platform != "win32":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        cmd = runner.calls[0]
        self.assertEqual(cmd[:6], ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.production.yml"])
        self.assertIn("exec", cmd)
        self.assertIn("-T", cmd)
        self.assertEqual(cmd[-2:], ["sh", "agent_black_box"])  # name passed positionally, not interpolated
        self.assertIn("pg_dump", " ".join(cmd))
        self.assertNotIn("PGPASSWORD", " ".join(cmd))

    def test_failed_or_empty_backup_is_discarded(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(pbr.BackupError):
                pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(fail_on="pg_dump"), now=NOW)
            with self.assertRaises(pbr.BackupError):
                pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(dump_bytes=b""), now=NOW)
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_backup_never_overwrites_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(), now=NOW)
            with self.assertRaises(pbr.BackupError):
                pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(), now=NOW)

    def test_verify_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(), now=NOW)
            self.assertEqual(len(pbr.verify(path, compose_files=COMPOSE, runner=FakeRunner())), 64)
            path.write_bytes(b"tampered")
            with self.assertRaises(pbr.BackupError):
                pbr.verify(path, compose_files=COMPOSE, runner=FakeRunner())

    def test_restore_defaults_to_new_scratch_database_and_never_drops(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(), now=NOW)
            runner = FakeRunner()
            target = pbr.restore(path, compose_files=COMPOSE, runner=runner, now=NOW)
        self.assertEqual(target, "agent_black_box_restore_20261111_160000")
        joined = [" ".join(c) for c in runner.calls]
        self.assertTrue(any("createdb" in c for c in joined))
        self.assertTrue(any("pg_restore -U" in c and "--exit-on-error" in c for c in joined))
        self.assertFalse(any("dropdb" in c for c in joined))

    def test_restore_into_live_database_requires_all_explicit_flags(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(), now=NOW)
            for kwargs in (
                {},
                {"allow_overwrite": True},
                {"confirm_database": "agent_black_box"},
                {"allow_overwrite": True, "confirm_database": "wrong"},
                {"allow_overwrite": True, "confirm_database": "agent_black_box"},  # missing drop_existing
            ):
                runner = FakeRunner()
                with self.assertRaises(pbr.BackupError, msg=str(kwargs)):
                    pbr.restore(path, compose_files=COMPOSE, target_db="agent_black_box", runner=runner, **kwargs)
                self.assertFalse(any("dropdb" in " ".join(c) for c in runner.calls))
            runner = FakeRunner()
            pbr.restore(path, compose_files=COMPOSE, target_db="agent_black_box", allow_overwrite=True,
                        confirm_database="agent_black_box", drop_existing=True, runner=runner)
            self.assertTrue(any("dropdb" in " ".join(c) for c in runner.calls))

    def test_restore_stops_when_archive_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = pbr.backup(Path(d), compose_files=COMPOSE, runner=FakeRunner(), now=NOW)
            runner = FakeRunner(fail_on="pg_restore --list")
            with self.assertRaises(pbr.BackupError):
                pbr.restore(path, compose_files=COMPOSE, runner=runner, now=NOW)
            self.assertFalse(any("createdb" in " ".join(c) for c in runner.calls))


if __name__ == "__main__":
    unittest.main()
