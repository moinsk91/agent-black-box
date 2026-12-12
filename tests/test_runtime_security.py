from pathlib import Path

import pytest

from packages.runtime_security import (
    internal_httpx_verify,
    require_production_ca_file,
    require_production_https_url,
    require_production_secret,
)


ROOT = Path(__file__).resolve().parents[1]


def test_development_mode_keeps_existing_demo_defaults(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    assert require_production_secret("TEST_SECRET", "collector_dev") == "collector_dev"


def test_production_rejects_known_development_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        require_production_secret("TEST_SECRET", "collector_dev")


def test_production_rejects_short_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        require_production_secret("TEST_SECRET", "short-secret")


def test_production_rejects_identity_specific_development_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        require_production_secret(
            "TEST_SECRET",
            "service_dev_incident_engine",
        )


def test_production_rejects_change_me_placeholder(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        require_production_secret(
            "TEST_SECRET",
            "CHANGE_ME_THIS_IS_NOT_A_REAL_SECRET",
        )


def test_production_accepts_explicit_long_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    value = "A9-production-secret-value-which-is-long"
    assert require_production_secret("TEST_SECRET", value) == value


def test_compose_defaults_all_host_ports_to_loopback():
    compose = (ROOT / "docker-compose.yml").read_text()
    assert '"5432:5432"' not in compose
    assert '"8000:8000"' not in compose
    assert '"3000:3000"' not in compose
    assert compose.count("${HOST_BIND_ADDRESS:-127.0.0.1}") >= 14


def test_production_override_disables_demo_reset_and_dashboard_fallback():
    compose = (ROOT / "docker-compose.production.yml").read_text()
    assert 'APP_ENV: production' in compose
    assert 'DEMO_RESET_ENABLED: "false"' in compose
    assert 'DASHBOARD_ALLOW_DEMO_FALLBACK: "false"' in compose
    assert "POSTGRES_PASSWORD must be set for production" in compose
    assert "COLLECTOR_SHARED_TOKEN must be set for production" in compose


def test_development_allows_plain_http_internal_url(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    value = "http://normalizer:8500"
    assert require_production_https_url("ABB_NORMALIZER_URL", value) == value


def test_production_rejects_plain_http_internal_url(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        require_production_https_url(
            "ABB_NORMALIZER_URL",
            "http://normalizer:8500",
        )


def test_production_accepts_https_internal_url(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    value = "https://normalizer:8500"
    assert require_production_https_url("ABB_NORMALIZER_URL", value) == value


def test_production_rejects_missing_transport_ca_file(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        require_production_ca_file("ABB_INTERNAL_CA_FILE", "")


def test_production_rejects_placeholder_transport_ca_file(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError):
        require_production_ca_file(
            "ABB_INTERNAL_CA_FILE",
            "CHANGE_ME_CA_FILE",
        )


def test_production_accepts_explicit_transport_ca_file(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    value = "/run/secrets/agentbb-internal-ca.pem"
    assert require_production_ca_file("ABB_INTERNAL_CA_FILE", value) == value


def test_internal_httpx_verify_uses_system_trust_in_development(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    assert internal_httpx_verify() is True


def test_internal_httpx_verify_uses_configured_ca_in_production(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv(
        "ABB_INTERNAL_CA_FILE",
        "/run/secrets/agentbb-internal-ca.pem",
    )

    sentinel = object()
    called = {}

    def fake_create_default_context(*, cafile=None, **kwargs):
        called["cafile"] = cafile
        return sentinel

    monkeypatch.setattr(
        "packages.runtime_security.ssl.create_default_context",
        fake_create_default_context,
    )

    assert internal_httpx_verify() is sentinel
    assert called["cafile"] == "/run/secrets/agentbb-internal-ca.pem"


def test_production_override_isolates_internal_service_ports():
    compose = (ROOT / "docker-compose.production.yml").read_text()

    # P7 resets inherited host-published ports for all sixteen base-port
    # services, including collector and dashboard, so production exposes
    # zero inherited host bindings.
    assert compose.count("ports: !reset []") == 16

    assert "P4 production network isolation" in compose
    assert "internal: true" in compose


def test_production_override_segments_edge_core_and_data_networks():
    compose = (ROOT / "docker-compose.production.yml").read_text()

    assert "  edge:" in compose
    assert "  core:" in compose
    assert "  data:" in compose

    # Data stores remain on the data plane while only controlled edge
    # services join both edge and core.
    assert "postgres:" in compose
    assert "neo4j:" in compose
    assert "collector:" in compose
    assert "dashboard:" in compose


def test_production_override_uses_https_for_internal_http_routes():
    compose = (ROOT / "docker-compose.production.yml").read_text()

    required = (
        "https://api:8000",
        "https://graph-builder:8600",
        "https://detection-engine:8700",
        "https://incident-engine:8800",
        "https://normalizer:8500",
        "https://collector:8400",
        "https://accounting-backend:8100",
        "https://accounting-mcp:8200",
        "https://swarm-engine:8900",
    )

    for url in required:
        assert url in compose


def test_production_python_services_enable_uvicorn_tls():
    compose = (ROOT / "docker-compose.production.yml").read_text()

    assert compose.count("--ssl-certfile") == 10
    assert compose.count("--ssl-keyfile") == 10
    assert compose.count("/run/agentbb-tls/tls.crt") >= 20
    assert compose.count("/run/agentbb-tls/tls.key") >= 20


def test_production_tls_uses_service_specific_certificates():
    compose = (ROOT / "docker-compose.production.yml").read_text()
    env = (ROOT / ".env.production.example").read_text()

    assert "ABB_TLS_ROOT_HOST_PATH=" in env

    for service in (
        "api",
        "graph-builder",
        "detection-engine",
        "incident-engine",
        "normalizer",
        "collector",
        "accounting-backend",
        "accounting-mcp",
        "demo-finance",
        "swarm-engine",
    ):
        assert f"/{service}.crt:/run/agentbb-tls/tls.crt:ro" in compose
        assert f"/{service}.key:/run/agentbb-tls/tls.key:ro" in compose


def test_production_dashboard_trusts_internal_ca():
    compose = (ROOT / "docker-compose.production.yml").read_text()

    assert "NODE_EXTRA_CA_CERTS: /run/agentbb-tls/ca.pem" in compose
    assert "ABB_INTERNAL_CA_FILE: /run/agentbb-tls/ca.pem" in compose
    assert "/ca.pem:/run/agentbb-tls/ca.pem:ro" in compose


def test_production_healthchecks_use_https_with_ca_validation():
    compose = (ROOT / "docker-compose.production.yml").read_text()

    health_services = {
        "graph-builder": 8600,
        "detection-engine": 8700,
        "incident-engine": 8800,
        "normalizer": 8500,
        "collector": 8400,
        "accounting-backend": 8100,
        "accounting-mcp": 8200,
        "demo-finance": 8300,
        "swarm-engine": 8900,
    }

    for service, port in health_services.items():
        assert (
            f"https://{service}:{port}/health/live"
            in compose
        )

    assert compose.count(
        "ssl.create_default_context("
        "cafile='/run/agentbb-tls/ca.pem')"
    ) == 9


def test_production_ca_is_mounted_for_all_tls_python_servers_and_dashboard():
    compose = (ROOT / "docker-compose.production.yml").read_text()

    # P6 adds private-CA trust mounts for Prometheus and Grafana in addition
    # to the existing TLS application/dashboard trust mounts.
    assert compose.count(
        ":/run/agentbb-tls/ca.pem:ro"
    ) == 13
