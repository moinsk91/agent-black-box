from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PROD = ROOT / "docker-compose.production.yml"
ENV_PROD = ROOT / ".env.production.example"
DOCKERIGNORE = ROOT / ".dockerignore"
PREFLIGHT = ROOT / "scripts" / "production_preflight.py"


PYTHON_DOCKERFILES = [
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

APP_SERVICES = [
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
    "dashboard",
]

ALL_PRODUCTION_SERVICES = [
    "postgres",
    "postgres-migrate",
    "neo4j",
    *APP_SERVICES,
    "prometheus",
    "alertmanager",
    "grafana",
]


def _service_block(text: str, service: str) -> str:
    marker = f"  {service}:"
    start = text.index(marker)
    tail = text[start + len(marker):]

    next_indexes = [
        tail.index(f"\n  {candidate}:")
        for candidate in ALL_PRODUCTION_SERVICES
        if candidate != service and f"\n  {candidate}:" in tail
    ]

    end = min(next_indexes) if next_indexes else len(tail)
    return marker + tail[:end]


def test_custom_images_are_non_root():
    for dockerfile in PYTHON_DOCKERFILES:
        text = dockerfile.read_text(encoding="utf-8")
        assert "USER 10001:10001" in text
        assert "useradd --uid 10001 --gid 10001" in text

    dashboard = (ROOT / "apps" / "dashboard" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "USER node" in dashboard
    assert "COPY --chown=node:node" in dashboard


def test_dockerignore_excludes_runtime_secrets_and_backups():
    text = DOCKERIGNORE.read_text(encoding="utf-8")

    for required in [
        "artifacts/",
        "backups/",
        "*.db",
        "*.pem",
        "*.key",
        "*.crt",
        ".env",
        ".env.*",
        "*.zip",
        "Agent_Black_Box_FINAL_CANONICAL_SOURCE_V*.md",
        "agent-black-box-*-hardening-locked-*.zip",
    ]:
        assert required in text

    assert "!.env.example" in text
    assert "!.env.production.example" in text


def test_application_services_use_least_privilege_runtime():
    text = PROD.read_text(encoding="utf-8")

    for service in APP_SERVICES:
        block = _service_block(text, service)

        assert "read_only: true" in block
        assert "cap_drop:" in block
        assert "- ALL" in block
        assert "no-new-privileges:true" in block
        assert "tmpfs:" in block
        assert "pids_limit: 256" in block
        assert "restart: unless-stopped" in block
        assert "mem_limit:" in block
        assert "cpus:" in block

    assert 'user: "1000:1000"' in _service_block(text, "dashboard")

    for service in APP_SERVICES:
        if service != "dashboard":
            assert 'user: "10001:10001"' in _service_block(text, service)


def test_data_tier_profiles_match_validated_boundaries():
    text = PROD.read_text(encoding="utf-8")

    postgres = _service_block(text, "postgres")
    assert 'user: "70:70"' in postgres
    assert "read_only: true" in postgres
    assert "cap_drop:" in postgres
    assert "/var/run/postgresql:rw,nosuid,nodev,size=8m" in postgres
    assert "mem_limit: 512m" in postgres
    assert "cpus: 1.00" in postgres

    migrate = _service_block(text, "postgres-migrate")
    assert 'user: "10001:10001"' in migrate
    assert "read_only: true" in migrate
    assert "pids_limit: 128" in migrate
    assert "restart: \"no\"" in migrate

    neo4j = _service_block(text, "neo4j")
    assert 'user: "7474:7474"' in neo4j
    assert "read_only: true" not in neo4j
    assert "size=256m" in neo4j
    assert "pids_limit: 512" in neo4j
    assert "mem_limit: 1536m" in neo4j
    assert "cpus: 2.00" in neo4j


def test_observability_services_use_validated_profiles():
    text = PROD.read_text(encoding="utf-8")

    expected = {
        "prometheus": ('user: "65534:65534"', "512m", "1.00"),
        "alertmanager": ('user: "65534:65534"', "256m", "0.25"),
        "grafana": ('user: "472:0"', "512m", "0.50"),
    }

    for service, (user, memory, cpus) in expected.items():
        block = _service_block(text, service)

        assert user in block
        assert "read_only: true" in block
        assert "cap_drop:" in block
        assert "no-new-privileges:true" in block
        assert "tmpfs:" in block
        assert "restart: unless-stopped" in block
        assert f"mem_limit: {memory}" in block
        assert f"cpus: {cpus}" in block

    assert "GF_PATHS_LOGS: /tmp/grafana-logs" in _service_block(text, "grafana")


def test_all_production_services_have_resource_limits():
    text = PROD.read_text(encoding="utf-8")

    assert text.count("\n    pids_limit:") == 17
    assert text.count("\n    mem_limit:") == 17
    assert text.count("\n    cpus:") == 17


def test_production_env_documents_all_tls_server_files_and_permissions():
    text = ENV_PROD.read_text(encoding="utf-8")

    services = [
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
        "prometheus",
        "alertmanager",
        "grafana",
    ]

    for service in services:
        assert f"{service}.crt / {service}.key" in text

    assert "Never make private keys world-readable" in text
    assert "UID/GID 10001:10001" in text
    assert "UID/GID 65534:65534" in text
    assert "UID/GID 472:0" in text
    assert "outside the source tree" in text


def test_production_preflight_covers_tls_identities_and_secret_safety():
    text = PREFLIGHT.read_text(encoding="utf-8")

    assert "TLS_IDENTITIES" in text
    assert '"prometheus": (65534, 65534)' in text
    assert '"alertmanager": (65534, 65534)' in text
    assert '"grafana": (472, 0)' in text
    assert '"api": (10001, 10001)' in text
    assert "TLS root must be outside the project source tree" in text
    assert "private key permissions are too broad" in text
    assert "PrivateKeyContentsPrinted=False" in text
    assert "PRODUCTION_PREFLIGHT_PASS" in text
    assert "PRODUCTION_PREFLIGHT_FAIL" in text

def test_production_override_resets_all_base_host_ports():
    text = PROD.read_text(encoding="utf-8")

    services_with_base_ports = [
        "postgres",
        "neo4j",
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
        "dashboard",
        "prometheus",
        "alertmanager",
        "grafana",
    ]

    for service in services_with_base_ports:
        block = _service_block(text, service)
        assert "ports: !reset []" in block

    assert text.count("ports: !reset []") == 16

def test_prometheus_read_only_secrets_are_file_backed_and_preflighted():
    compose = PROD.read_text(encoding="utf-8")
    env = ENV_PROD.read_text(encoding="utf-8")
    preflight = PREFLIGHT.read_text(encoding="utf-8")

    assert (
        'file: "${ABB_SECRET_ROOT_HOST_PATH:?'
        'ABB_SECRET_ROOT_HOST_PATH must be set for production}'
        '/prometheus_internal_service_token"'
        in compose
    )
    assert (
        'file: "${ABB_SECRET_ROOT_HOST_PATH:?'
        'ABB_SECRET_ROOT_HOST_PATH must be set for production}'
        '/prometheus_tenant_id"'
        in compose
    )

    assert "environment: ABB_INTERNAL_SERVICE_TOKEN_PROMETHEUS" not in compose
    assert "environment: ABB_TENANT_ID" not in compose

    assert "ABB_SECRET_ROOT_HOST_PATH=CHANGE_ME_SECRET_ROOT_PATH" in env
    assert "Never make these files world-readable" in env

    assert "PROMETHEUS_SECRET_FILES" in preflight
    assert "Secret root must be outside the project source tree" in preflight
    assert "does not match {env_name}" in preflight
    assert "Prometheus secret permissions are too broad" in preflight
    assert "FileBackedPrometheusSecrets=" in preflight
    assert "SecretContentsPrinted=False" in preflight

def test_prometheus_healthcheck_uses_promtool_with_ca_validation():
    compose = PROD.read_text(encoding="utf-8")
    block = _service_block(compose, "prometheus")

    expected_healthcheck = (
        'test: ["CMD", "promtool", "check", "ready", '
        '"--url=https://prometheus:9090", '
        '"--http.config.file=/etc/prometheus/promtool-health.yml"]'
    )

    assert expected_healthcheck in block
    assert "wget -q --ca-certificate" not in block

    assert (
        "./infrastructure/observability/promtool-health.yml:"
        "/etc/prometheus/promtool-health.yml:ro"
        in block
    )

    health_config = (
        ROOT
        / "infrastructure"
        / "observability"
        / "promtool-health.yml"
    ).read_text(encoding="utf-8")

    assert "tls_config:" in health_config
    assert "ca_file: /run/agentbb-tls/ca.pem" in health_config
    assert "server_name: prometheus" in health_config
    assert "insecure_skip_verify" not in health_config
