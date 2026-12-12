import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


PYTHON_SERVICE_MAIN_FILES = [
    ROOT / "apps" / "api" / "app" / "main.py",
    ROOT / "apps" / "demo-finance" / "app" / "main.py",
    ROOT / "services" / "accounting-backend" / "app" / "main.py",
    ROOT / "services" / "accounting-mcp" / "app" / "main.py",
    ROOT / "services" / "collector" / "app" / "main.py",
    ROOT / "services" / "detection-engine" / "app" / "main.py",
    ROOT / "services" / "graph-builder" / "app" / "main.py",
    ROOT / "services" / "incident-engine" / "app" / "main.py",
    ROOT / "services" / "normalizer" / "app" / "main.py",
    ROOT / "services" / "swarm-engine" / "app" / "main.py",
]


DOCKERFILES = [
    ROOT / "apps" / "api" / "Dockerfile",
    ROOT / "apps" / "demo-finance" / "Dockerfile",
    ROOT / "services" / "accounting-backend" / "Dockerfile",
    ROOT / "services" / "accounting-mcp" / "Dockerfile",
    ROOT / "services" / "collector" / "Dockerfile",
    ROOT / "services" / "detection-engine" / "Dockerfile",
    ROOT / "services" / "graph-builder" / "Dockerfile",
    ROOT / "services" / "incident-engine" / "Dockerfile",
    ROOT / "services" / "normalizer" / "Dockerfile",
    ROOT / "services" / "swarm-engine" / "Dockerfile",
]


def test_all_ten_python_services_install_observability() -> None:
    assert len(PYTHON_SERVICE_MAIN_FILES) == 10

    for path in PYTHON_SERVICE_MAIN_FILES:
        text = path.read_text(encoding="utf-8")
        assert "from packages.observability import install_observability" in text
        assert "install_observability(app, service_name=" in text


def test_shared_observability_excludes_metrics_and_health_traffic() -> None:
    text = (ROOT / "packages" / "observability.py").read_text(encoding="utf-8")

    assert 'METRICS_PATH = "/metrics"' in text
    assert '"/health",' in text
    assert '"/health/live",' in text
    assert "request.url.path in OBSERVABILITY_EXCLUDED_PATHS" in text


def test_structured_request_logger_uses_safe_fixed_fields() -> None:
    text = (ROOT / "packages" / "observability.py").read_text(encoding="utf-8")

    required_fields = [
        '"timestamp"',
        '"level"',
        '"event"',
        '"service"',
        '"method"',
        '"route"',
        '"status"',
        '"duration_ms"',
    ]

    for field in required_fields:
        assert field in text

    for forbidden in [
        '"authorization"',
        '"token"',
        '"tenant_id"',
        '"request_id"',
        '"query_string"',
        '"client_ip"',
        '"body"',
    ]:
        assert forbidden not in text

    assert 'return "unmatched"' in text


def test_production_prometheus_has_ten_tls_authenticated_jobs() -> None:
    text = (
        ROOT / "infrastructure" / "observability" / "prometheus-production.yml"
    ).read_text(encoding="utf-8")

    assert len(re.findall(r"(?m)^  - job_name:", text)) == 10
    assert len(re.findall(r"(?m)^\s+scheme:\s+https\s*$", text)) == 10
    scrape_text = text.split("scrape_configs:", 1)[1]

    assert len(
        re.findall(
            r"(?m)^\s+ca_file:\s+/run/agentbb-tls/ca\.pem\s*$",
            scrape_text,
        )
    ) == 10
    assert len(
        re.findall(
            r"(?m)^\s+server_name:\s+\S+\s*$",
            scrape_text,
        )
    ) == 10

    assert text.count("/run/secrets/prometheus_internal_service_token") == 10
    assert text.count("/run/secrets/prometheus_tenant_id") == 10

    assert "service_dev_prometheus" not in text
    assert "replace-with-strong-random-secret" not in text
    assert "CHANGE_ME_TENANT_ID" not in text


def test_alert_and_recording_rules_are_pinned() -> None:
    text = (
        ROOT / "infrastructure" / "observability" / "agentbb-rules.yml"
    ).read_text(encoding="utf-8")

    recording_rules = re.findall(r"(?m)^\s+- record:\s+(.+)$", text)
    alert_rules = re.findall(r"(?m)^\s+- alert:\s+(.+)$", text)

    assert len(recording_rules) == 7
    assert len(alert_rules) == 3

    assert "agentbb:http_request_rate_5m" in recording_rules
    assert "agentbb:http_5xx_error_ratio_5m" in recording_rules
    assert "agentbb:http_availability_ratio_5m" in recording_rules
    assert "agentbb:http_request_duration_p95_seconds_5m" in recording_rules
    assert "agentbb:slo_http_availability_ratio_30d" in recording_rules
    assert "agentbb:slo_http_request_duration_p95_seconds_30d" in recording_rules
    assert "agentbb:slo_target_availability_ratio_30d" in recording_rules

    assert "AgentBBServiceDown" in alert_rules
    assert "AgentBBHigh5xxErrorRatio" in alert_rules
    assert "AgentBBHighP95Latency" in alert_rules

    assert "or on (service)" in text


def test_grafana_provisioning_and_dashboard_are_pinned() -> None:
    datasource = (
        ROOT
        / "infrastructure"
        / "observability"
        / "grafana"
        / "provisioning"
        / "datasources"
        / "agentbb.yml"
    ).read_text(encoding="utf-8")

    assert "name: AgentBB Prometheus" in datasource
    assert "uid: agentbb-prometheus" in datasource
    assert "url: ${ABB_GRAFANA_PROMETHEUS_URL}" in datasource
    assert "isDefault: true" in datasource
    assert "editable: false" in datasource

    dashboard_path = (
        ROOT
        / "infrastructure"
        / "observability"
        / "grafana"
        / "dashboards"
        / "agentbb-observability.json"
    )

    dashboard = json.loads(dashboard_path.read_text(encoding="utf-8"))

    assert dashboard["uid"] == "agentbb-observability"
    assert dashboard["title"] == "Agent Black Box Observability"
    assert len(dashboard["panels"]) == 6

    serialized = json.dumps(dashboard)

    for metric in [
        "agentbb:http_request_rate_5m",
        "agentbb:http_5xx_error_ratio_5m",
        "agentbb:http_availability_ratio_5m",
        "agentbb:http_request_duration_p95_seconds_5m",
        "agentbb_http_inflight_requests",
    ]:
        assert metric in serialized


def test_alertmanager_and_observability_compose_security_boundary() -> None:
    dev = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    prod = (ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")

    assert '"127.0.0.1:9090:9090"' in dev
    assert '"127.0.0.1:9093:9093"' in dev
    assert '"127.0.0.1:3001:3000"' in dev

    assert "prom/alertmanager:v0.28.1" in dev
    assert "grafana/grafana:11.6.0" in dev

    assert (
        "GF_SECURITY_ADMIN_PASSWORD: "
        "${ABB_GRAFANA_ADMIN_PASSWORD:?ABB_GRAFANA_ADMIN_PASSWORD must be set for production}"
        in prod
    )

    for service in ("prometheus", "alertmanager", "grafana"):
        pattern = (
            rf"(?ms)^  {re.escape(service)}:\n"
            rf"(.*?)(?=^  [A-Za-z0-9_-]+:\n|^networks:\n|^secrets:\n|\Z)"
        )
        match = re.search(pattern, prod)
        assert match is not None

        block = match.group(1)

        assert "ports: !reset []" in block
        assert "networks: !override" in block
        assert re.search(r"(?m)^\s+- core\s*$", block)
        assert not re.search(r"(?m)^\s+- edge\s*$", block)
        assert not re.search(r"(?m)^\s+- data\s*$", block)


def test_prometheus_production_uses_compose_secret_files() -> None:
    prod = (ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")

    assert "prometheus_internal_service_token:" in prod
    assert 'file: "${ABB_SECRET_ROOT_HOST_PATH:?ABB_SECRET_ROOT_HOST_PATH must be set for production}/prometheus_internal_service_token"' in prod
    assert "prometheus_tenant_id:" in prod
    assert 'file: "${ABB_SECRET_ROOT_HOST_PATH:?ABB_SECRET_ROOT_HOST_PATH must be set for production}/prometheus_tenant_id"' in prod

    assert "target: prometheus_internal_service_token" in prod
    assert "target: prometheus_tenant_id" in prod


def test_all_ten_uvicorn_services_disable_raw_access_logs() -> None:
    assert len(DOCKERFILES) == 10

    for path in DOCKERFILES:
        text = path.read_text(encoding="utf-8")
        assert "--no-access-log" in text

    prod = (ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")

    assert len(
        re.findall(r"(?m)^\s+- --no-access-log\s*$", prod)
    ) == 10

def test_production_observability_internal_links_use_tls() -> None:
    prom = (
        ROOT / "infrastructure" / "observability" / "prometheus-production.yml"
    ).read_text(encoding="utf-8")
    prod = (ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")

    assert "scheme: https" in prom
    assert "server_name: alertmanager" in prom
    assert "alertmanager:9093" in prom

    assert "--web.config.file=/etc/prometheus/web.yml" in prod
    assert "--web.config.file=/etc/alertmanager/web.yml" in prod

    assert "/prometheus.crt:/run/agentbb-tls/tls.crt:ro" in prod
    assert "/prometheus.key:/run/agentbb-tls/tls.key:ro" in prod
    assert "/alertmanager.crt:/run/agentbb-tls/tls.crt:ro" in prod
    assert "/alertmanager.key:/run/agentbb-tls/tls.key:ro" in prod

    assert "ABB_GRAFANA_PROMETHEUS_URL: https://prometheus:9090" in prod
    assert "SSL_CERT_FILE: /run/agentbb-tls/ca.pem" in prod
    assert "GF_SERVER_PROTOCOL: https" in prod
    assert "GF_SERVER_CERT_FILE: /run/agentbb-tls/tls.crt" in prod
    assert "GF_SERVER_CERT_KEY: /run/agentbb-tls/tls.key" in prod
    assert "/grafana.crt:/run/agentbb-tls/tls.crt:ro" in prod
    assert "/grafana.key:/run/agentbb-tls/tls.key:ro" in prod


def test_production_observability_web_tls_configs_are_pinned() -> None:
    for name in (
        "prometheus-web-production.yml",
        "alertmanager-web-production.yml",
    ):
        text = (
            ROOT / "infrastructure" / "observability" / name
        ).read_text(encoding="utf-8")

        assert "tls_server_config:" in text
        assert "cert_file: /run/agentbb-tls/tls.crt" in text
        assert "key_file: /run/agentbb-tls/tls.key" in text

def test_production_slo_objectives_and_retention_are_pinned() -> None:
    rules = (
        ROOT / "infrastructure" / "observability" / "agentbb-rules.yml"
    ).read_text(encoding="utf-8")
    prod = (ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")
    dev = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    report = (
        ROOT / "docs" / "production-hardening-p6.md"
    ).read_text(encoding="utf-8")

    assert "agentbb:slo_http_availability_ratio_30d" in rules
    assert "agentbb:slo_http_request_duration_p95_seconds_30d" in rules
    assert "agentbb:slo_target_availability_ratio_30d" in rules
    assert rules.count("[30d]") >= 5

    assert "--storage.tsdb.retention.time=35d" in prod
    assert "--storage.tsdb.retention.time=15d" in dev

    assert "99.9%" in report
    assert "2.5 seconds" in report
    assert "rolling 30 days" in report
    assert "not a contractual uptime guarantee" in report

