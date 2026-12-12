import json
import logging

from fastapi import FastAPI
from fastapi.testclient import TestClient

from packages.observability import install_observability


def _app() -> FastAPI:
    app = FastAPI()
    install_observability(app, service_name="test-service")

    @app.get("/work")
    def work():
        return {"status": "ok"}

    @app.get("/health/live")
    def health_live():
        return {"status": "ok"}

    return app


def _metrics_headers(
    *,
    token: str = "service_dev_prometheus",
    identity: str = "prometheus",
    tenant: str = "tenant_dev",
) -> dict[str, str]:
    return {
        "X-AgentBB-Service-Token": token,
        "X-AgentBB-Service-Identity": identity,
        "X-AgentBB-Tenant-Id": tenant,
    }


def test_metrics_rejects_missing_identity() -> None:
    client = TestClient(_app())
    assert client.get("/metrics").status_code == 403


def test_metrics_rejects_wrong_identity() -> None:
    client = TestClient(_app())
    response = client.get(
        "/metrics",
        headers=_metrics_headers(identity="dashboard"),
    )
    assert response.status_code == 403


def test_metrics_rejects_wrong_token() -> None:
    client = TestClient(_app())
    response = client.get(
        "/metrics",
        headers=_metrics_headers(token="wrong"),
    )
    assert response.status_code == 403


def test_metrics_rejects_wrong_tenant() -> None:
    client = TestClient(_app())
    response = client.get(
        "/metrics",
        headers=_metrics_headers(tenant="other-tenant"),
    )
    assert response.status_code == 403


def test_metrics_exposes_service_identity() -> None:
    client = TestClient(_app())
    response = client.get("/metrics", headers=_metrics_headers())

    assert response.status_code == 200
    assert 'agentbb_service_info{service="test-service"} 1.0' in response.text


def test_metrics_records_request_count_and_latency() -> None:
    client = TestClient(_app())

    assert client.get("/work").status_code == 200

    metrics = client.get("/metrics", headers=_metrics_headers())

    assert metrics.status_code == 200
    assert (
        'agentbb_http_requests_total{method="GET",service="test-service",status="200"} 1.0'
        in metrics.text
    )
    assert (
        'agentbb_http_request_duration_seconds_count{method="GET",service="test-service"} 1.0'
        in metrics.text
    )
    assert (
        'agentbb_http_inflight_requests{service="test-service"} 0.0'
        in metrics.text
    )


def test_structured_request_log_is_json_and_secret_safe(monkeypatch) -> None:
    app = FastAPI()
    install_observability(app, service_name="test-service")

    messages: list[str] = []
    logger = logging.getLogger("agentbb.request.test-service")
    monkeypatch.setattr(logger, "info", messages.append)

    @app.get("/items/{item_id}")
    def item(item_id: str):
        return {"item_id": item_id}

    client = TestClient(app)

    response = client.get(
        "/items/SECRET-RESOURCE-7281?token=SECRET-QUERY-TOKEN",
        headers={
            "Authorization": "Bearer SECRET-AUTH-TOKEN",
            "X-AgentBB-Service-Token": "SECRET-SERVICE-TOKEN",
            "X-AgentBB-Tenant-Id": "SECRET-TENANT",
            "X-Request-Id": "SECRET-REQUEST-ID",
        },
    )

    assert response.status_code == 200

    lines = [
        line
        for line in messages
        if '"event":"http_request"' in line
    ]

    assert len(lines) == 1

    payload = json.loads(lines[0])

    assert payload["service"] == "test-service"
    assert payload["method"] == "GET"
    assert payload["route"] == "/items/{item_id}"
    assert payload["status"] == 200
    assert isinstance(payload["duration_ms"], (int, float))
    assert payload["duration_ms"] >= 0
    assert payload["timestamp"].endswith("Z")

    serialized = lines[0]

    for secret in (
        "SECRET-RESOURCE-7281",
        "SECRET-QUERY-TOKEN",
        "SECRET-AUTH-TOKEN",
        "SECRET-SERVICE-TOKEN",
        "SECRET-TENANT",
        "SECRET-REQUEST-ID",
    ):
        assert secret not in serialized


def test_unmatched_route_log_uses_fixed_label(monkeypatch) -> None:
    app = _app()
    messages: list[str] = []
    logger = logging.getLogger("agentbb.request.test-service")
    monkeypatch.setattr(logger, "info", messages.append)
    client = TestClient(app)

    response = client.get("/does-not-exist/SECRET-RESOURCE")

    assert response.status_code == 404

    lines = [
        line
        for line in messages
        if '"event":"http_request"' in line
    ]

    assert len(lines) == 1

    payload = json.loads(lines[0])

    assert payload["route"] == "unmatched"
    assert payload["status"] == 404
    assert "SECRET-RESOURCE" not in lines[0]


def test_metrics_scrape_is_not_written_to_request_log(capfd) -> None:
    client = TestClient(_app())

    response = client.get(
        "/metrics",
        headers=_metrics_headers(),
    )

    assert response.status_code == 200

    captured = capfd.readouterr()

    assert '"event":"http_request"' not in captured.err

def test_health_requests_are_excluded_from_sli_metrics_and_logs(monkeypatch) -> None:
    app = _app()
    messages: list[str] = []
    logger = logging.getLogger("agentbb.request.test-service")
    monkeypatch.setattr(logger, "info", messages.append)

    client = TestClient(app)

    assert client.get("/health/live").status_code == 200

    metrics = client.get(
        "/metrics",
        headers=_metrics_headers(),
    )

    assert metrics.status_code == 200
    assert 'agentbb_http_requests_total{' not in metrics.text
    assert 'agentbb_http_request_duration_seconds_count{' not in metrics.text
    assert messages == []

