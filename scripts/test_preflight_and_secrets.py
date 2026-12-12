"""Targeted tests for preflight hardening and the local secret generator (no network/Docker)."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from generate_local_secrets import generate_env_text, main as generate_main  # noqa: E402
from preflight_config import is_weak_secret, run_preflight  # noqa: E402

_ROOT = Path(__file__).resolve().parent.parent


def _write_env(directory: str, body: str) -> Path:
    path = Path(directory) / ".env"
    path.write_text(body, encoding="utf-8")
    return path


STRONG = "a" * 8 + "b" * 8 + "c" * 8 + "d" * 8
_STRONG_BASE = (
    f"POSTGRES_PASSWORD={STRONG}\nNEO4J_PASSWORD={STRONG}\nABB_COLLECTOR_SHARED_TOKEN={STRONG}\n"
    f"ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD={STRONG}\nABB_INTERNAL_SERVICE_TOKEN_NORMALIZER={STRONG}\n"
)


def test_is_weak_secret_flags_defaults_placeholders_and_short_values() -> None:
    for weak in (None, "", "agentbb_dev", "collector_dev", "service_dev_dashboard", "CHANGE_ME_x" * 3, "short"):
        assert is_weak_secret(weak), weak
    assert not is_weak_secret(STRONG)


def test_preflight_loopback_dev_defaults_are_not_high() -> None:
    with tempfile.TemporaryDirectory() as d:
        env = _write_env(d, "HOST_BIND_ADDRESS=127.0.0.1\nAPP_ENV=development\nPOSTGRES_PASSWORD=agentbb_dev\n"
                            "NEO4J_PASSWORD=agentbb_dev\nABB_COLLECTOR_SHARED_TOKEN=service_dev_collector\n"
                            "ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD=service_dev_dashboard\n"
                            "ABB_INTERNAL_SERVICE_TOKEN_NORMALIZER=service_dev_normalizer\n")
        assert run_preflight(env, strict=True) == 0


def test_preflight_exposed_bind_with_dev_defaults_fails_strict() -> None:
    with tempfile.TemporaryDirectory() as d:
        env = _write_env(d, "HOST_BIND_ADDRESS=0.0.0.0\nAPP_ENV=development\nPOSTGRES_PASSWORD=agentbb_dev\n"
                            "NEO4J_PASSWORD=agentbb_dev\nABB_COLLECTOR_SHARED_TOKEN=service_dev_collector\n"
                            "ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD=service_dev_dashboard\n"
                            "ABB_INTERNAL_SERVICE_TOKEN_NORMALIZER=service_dev_normalizer\n")
        assert run_preflight(env, strict=True) == 1


def test_preflight_non_dev_env_flags_weak_per_service_token() -> None:
    with tempfile.TemporaryDirectory() as d:
        env = _write_env(d, "HOST_BIND_ADDRESS=127.0.0.1\nAPP_ENV=production\n" + _STRONG_BASE
                         + "ABB_INTERNAL_SERVICE_TOKEN_SWARM_ENGINE=service_dev_swarm_engine\n")
        assert run_preflight(env, strict=True) == 1


def test_preflight_strong_secrets_pass_even_when_exposed_in_production() -> None:
    with tempfile.TemporaryDirectory() as d:
        env = _write_env(d, "HOST_BIND_ADDRESS=10.0.0.5\nAPP_ENV=production\n" + _STRONG_BASE)
        assert run_preflight(env, strict=True) == 0


def test_generator_replaces_all_weak_values_and_keeps_secrets_unique() -> None:
    template = (_ROOT / ".env.example").read_text(encoding="utf-8")
    text, replaced = generate_env_text(template)
    values = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, val = line.partition("=")
            values[key] = val
    assert "POSTGRES_PASSWORD" in replaced and "ABB_COLLECTOR_SHARED_TOKEN" in replaced
    secret_values = [v for k, v in values.items() if ("TOKEN" in k or "PASSWORD" in k)]
    assert secret_values and all(not is_weak_secret(v) for v in secret_values)
    assert len(secret_values) - 1 <= len(set(secret_values))  # only COLLECTOR_SHARED_TOKEN mirrors the ingest token
    assert values["COLLECTOR_SHARED_TOKEN"] == values["ABB_COLLECTOR_SHARED_TOKEN"]
    assert values["APP_ENV"] == "development" and values["HOST_BIND_ADDRESS"] == "127.0.0.1"
    assert values["ABB_CONTAINMENT_DEFAULT_MODE"] == "observe"


def test_generator_refuses_to_overwrite_and_output_passes_strict_preflight() -> None:
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "new.env"
        assert generate_main(["--template", str(_ROOT / ".env.example"), "--output", str(out)]) == 0
        assert run_preflight(out, strict=True) == 0
        before = out.read_text(encoding="utf-8")
        assert generate_main(["--template", str(_ROOT / ".env.example"), "--output", str(out)]) == 3
        assert out.read_text(encoding="utf-8") == before

