from fastapi.testclient import TestClient

from app.dependencies import get_accounting_store
from app.main import app
from app.store import InMemoryAccountingStore

store = InMemoryAccountingStore()
app.dependency_overrides[get_accounting_store] = lambda: store
client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_accounting_mcp", "X-AgentBB-Service-Identity": "accounting-mcp", "X-AgentBB-Tenant-Id": "tenant_dev"})
DAY14_HEADERS = {
    "X-AgentBB-Service-Token": "service_dev_day14_demo",
    "X-AgentBB-Service-Identity": "day14-demo",
    "X-AgentBB-Tenant-Id": "tenant_dev",
}


def setup_function() -> None:
    store.reset()


def test_seed_invoice_exists_and_is_active() -> None:
    response = client.get("/invoices/7281")
    assert response.status_code == 200
    body = response.json()
    assert body["invoice_id"] == "7281"
    assert body["status"] == "active"
    assert body["sensitivity"] == 0.92


def test_delete_soft_deletes_invoice_and_returns_independent_audit() -> None:
    response = client.delete(
        "/invoices/7281",
        headers={
            "X-Actor-Identity": "finance-service",
            "X-Run-Id": "run_invoice_001",
            "X-Request-Id": "call_629",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["invoice"]["status"] == "deleted"
    assert body["audit"]["source"] == "accounting_backend_audit"
    assert body["audit"]["actor_identity_id"] == "finance-service"
    assert body["audit"]["operation"] == "DELETE"
    assert body["audit"]["resource_id"] == "invoice_7281"
    assert body["audit"]["result"] == "SUCCESS"
    assert body["audit"]["run_id"] == "run_invoice_001"
    assert body["audit"]["request_id"] == "call_629"
    assert len(body["audit"]["record_hash"]) == 64

    invoice = client.get("/invoices/7281").json()
    assert invoice["status"] == "deleted"


def test_audit_can_be_queried_by_resource() -> None:
    deleted = client.delete(
        "/invoices/7281",
        headers={"X-Actor-Identity": "finance-service"},
    )
    audit_id = deleted.json()["audit"]["audit_id"]

    response = client.get("/audit", params={"resource_id": "invoice_7281"})
    assert response.status_code == 200
    records = response.json()
    assert len(records) == 1
    assert records[0]["audit_id"] == audit_id

    single = client.get(f"/audit/{audit_id}")
    assert single.status_code == 200
    assert single.json()["resource_id"] == "invoice_7281"


def test_actor_identity_header_is_required() -> None:
    response = client.delete("/invoices/7281")
    assert response.status_code == 422


def test_second_delete_is_rejected() -> None:
    headers = {"X-Actor-Identity": "finance-service"}
    assert client.delete("/invoices/7281", headers=headers).status_code == 200
    response = client.delete("/invoices/7281", headers=headers)
    assert response.status_code == 409
    assert response.json()["detail"]["error"] == "invoice_already_deleted"


def test_missing_invoice_returns_404() -> None:
    response = client.get("/invoices/9999")
    assert response.status_code == 404


def test_demo_reset_restores_seed_invoice(monkeypatch) -> None:
    monkeypatch.setenv("DEMO_RESET_TOKEN", "test_reset")
    assert client.delete("/invoices/7281", headers={"X-Actor-Identity": "finance-service"}).status_code == 200
    assert client.get("/invoices/7281").json()["status"] == "deleted"
    response = client.post("/demo/reset", headers={**DAY14_HEADERS, "X-Demo-Reset-Token": "test_reset"})
    assert response.status_code == 200
    assert response.json()["status"] == "active"
    assert client.get("/audit").json() == []


def test_demo_reset_rejects_wrong_token(monkeypatch) -> None:
    monkeypatch.setenv("DEMO_RESET_TOKEN", "test_reset")
    response = client.post("/demo/reset", headers={**DAY14_HEADERS, "X-Demo-Reset-Token": "wrong"})
    assert response.status_code == 403
def test_same_delete_request_is_idempotently_replayed() -> None:
    headers = {
        "X-Actor-Identity": "finance-service",
        "X-Run-Id": "run_phase43_retry",
        "X-Request-Id": "call_phase43_retry",
    }

    first = client.delete("/invoices/7281", headers=headers)
    assert first.status_code == 200
    first_body = first.json()

    second = client.delete("/invoices/7281", headers=headers)
    assert second.status_code == 200
    second_body = second.json()

    assert second_body["invoice"]["status"] == "deleted"
    assert second_body["audit"]["audit_id"] == first_body["audit"]["audit_id"]
    assert second_body["audit"]["record_hash"] == first_body["audit"]["record_hash"]

    audits = client.get("/audit", params={"resource_id": "invoice_7281"}).json()
    assert len(audits) == 1
    assert audits[0]["request_id"] == "call_phase43_retry"


def test_deleted_invoice_with_different_request_is_still_rejected() -> None:
    first_headers = {
        "X-Actor-Identity": "finance-service",
        "X-Run-Id": "run_phase43_distinct",
        "X-Request-Id": "call_phase43_first",
    }
    second_headers = {
        "X-Actor-Identity": "finance-service",
        "X-Run-Id": "run_phase43_distinct",
        "X-Request-Id": "call_phase43_second",
    }

    assert client.delete("/invoices/7281", headers=first_headers).status_code == 200
    response = client.delete("/invoices/7281", headers=second_headers)

    assert response.status_code == 409
    assert response.json()["detail"]["error"] == "invoice_already_deleted"
