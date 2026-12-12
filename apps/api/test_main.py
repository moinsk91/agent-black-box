from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_normalizer", "X-AgentBB-Service-Identity": "normalizer", "X-AgentBB-Tenant-Id": "tenant_dev"})


def test_liveness() -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_root() -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["name"] == "Agent Black Box"

