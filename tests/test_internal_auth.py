import pytest

from packages.internal_auth import (
    DEVELOPMENT_INTERNAL_SERVICE_TOKEN,
    get_internal_service_token,
    service_token_matches,
)


def test_development_default_token(monkeypatch):
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.delenv("ABB_INTERNAL_SERVICE_TOKEN", raising=False)
    assert get_internal_service_token() == DEVELOPMENT_INTERNAL_SERVICE_TOKEN


def test_constant_time_match_contract():
    assert service_token_matches("abc", "abc") is True
    assert service_token_matches("wrong", "abc") is False
    assert service_token_matches(None, "abc") is False


def test_production_rejects_weak_internal_token(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ABB_INTERNAL_SERVICE_TOKEN", "service_dev")
    with pytest.raises(RuntimeError):
        get_internal_service_token()


def test_production_accepts_strong_internal_token(monkeypatch):
    token = "prod-internal-service-token-123456789"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ABB_INTERNAL_SERVICE_TOKEN", token)
    assert get_internal_service_token() == token

def test_middleware_allows_public_health():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from packages.internal_auth import InternalServiceAuthMiddleware

    app = FastAPI()
    app.add_middleware(
        InternalServiceAuthMiddleware,
        expected_token="service_dev",
        protected_prefixes=("/v1/",),
    )

    @app.get("/health/live")
    def health():
        return {"status": "ok"}

    client = TestClient(app)
    assert client.get("/health/live").status_code == 200


def test_middleware_rejects_missing_token():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from packages.internal_auth import InternalServiceAuthMiddleware

    app = FastAPI()
    app.add_middleware(
        InternalServiceAuthMiddleware,
        expected_token="service_dev",
        protected_prefixes=("/v1/",),
    )

    @app.get("/v1/data")
    def data():
        return {"ok": True}

    client = TestClient(app)
    assert client.get("/v1/data").status_code == 401


def test_middleware_rejects_wrong_token():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from packages.internal_auth import InternalServiceAuthMiddleware

    app = FastAPI()
    app.add_middleware(
        InternalServiceAuthMiddleware,
        expected_token="service_dev",
        protected_prefixes=("/v1/",),
    )

    @app.get("/v1/data")
    def data():
        return {"ok": True}

    client = TestClient(app)
    response = client.get(
        "/v1/data",
        headers={"X-AgentBB-Service-Token": "wrong"},
    )
    assert response.status_code == 401


def test_middleware_accepts_correct_token():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from packages.internal_auth import InternalServiceAuthMiddleware

    app = FastAPI()
    app.add_middleware(
        InternalServiceAuthMiddleware,
        expected_token="service_dev",
        protected_prefixes=("/v1/",),
    )

    @app.get("/v1/data")
    def data():
        return {"ok": True}

    client = TestClient(app)
    response = client.get(
        "/v1/data",
        headers={"X-AgentBB-Service-Token": "service_dev"},
    )
    assert response.status_code == 200



def _p3_client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from packages.internal_auth import InternalServiceAuthMiddleware

    app = FastAPI()
    app.add_middleware(
        InternalServiceAuthMiddleware,
        expected_token="service_dev",
        protected_prefixes=("/v1/",),
        allowed_service_identities=("normalizer",),
        expected_tenant_id="tenant_dev",
    )

    @app.get("/health/live")
    def health():
        return {"status": "ok"}

    @app.get("/v1/data")
    def data():
        return {"ok": True}

    return TestClient(app)


def _p3_headers(
    *,
    identity: str = "normalizer",
    token: str = "service_dev_normalizer",
    tenant: str = "tenant_dev",
):
    return {
        "X-AgentBB-Service-Token": token,
        "X-AgentBB-Service-Identity": identity,
        "X-AgentBB-Tenant-Id": tenant,
    }


def test_p3_service_identity_and_tenant_boundary():
    response = _p3_client().get("/v1/data", headers=_p3_headers())
    assert response.status_code == 200


def test_p3_missing_service_identity_is_forbidden():
    response = _p3_client().get(
        "/v1/data",
        headers={
            "X-AgentBB-Service-Token": "service_dev_normalizer",
            "X-AgentBB-Tenant-Id": "tenant_dev",
        },
    )
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "service_identity_not_authorized"


def test_p3_wrong_service_identity_is_forbidden():
    response = _p3_client().get(
        "/v1/data",
        headers=_p3_headers(
            identity="swarm-engine",
            token="service_dev_swarm_engine",
        ),
    )
    assert response.status_code == 403


def test_p3_identity_cannot_use_another_services_token():
    response = _p3_client().get(
        "/v1/data",
        headers=_p3_headers(
            identity="normalizer",
            token="service_dev_swarm_engine",
        ),
    )
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "service_identity_not_authorized"


def test_p3_wrong_tenant_is_forbidden():
    response = _p3_client().get(
        "/v1/data",
        headers=_p3_headers(tenant="other_tenant"),
    )
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "tenant_boundary_violation"


def test_p3_health_remains_public():
    assert _p3_client().get("/health/live").status_code == 200


def test_p3_internal_request_headers_bind_identity_and_tenant(monkeypatch):
    from packages.internal_auth import internal_request_headers

    monkeypatch.setenv("ABB_TENANT_ID", "tenant_dev")
    headers = internal_request_headers(identity="normalizer")

    assert headers["X-AgentBB-Service-Identity"] == "normalizer"
    assert headers["X-AgentBB-Service-Token"] == "service_dev_normalizer"
    assert headers["X-AgentBB-Tenant-Id"] == "tenant_dev"



def test_p3_caller_policy_is_least_privilege():
    from packages.internal_auth import get_allowed_internal_callers, get_internal_route_policy

    assert get_allowed_internal_callers("normalizer") == frozenset({"collector"})
    assert get_allowed_internal_callers("swarm-engine") == frozenset({"dashboard", "api-operator"})
    assert get_allowed_internal_callers("accounting-mcp") == frozenset({"demo-finance"})
    assert get_allowed_internal_callers("demo-finance") == frozenset({"day14-demo"})

    # Verify api-operator never receives POST or DELETE authorization on any internal service
    for svc_name in ("api", "normalizer", "graph-builder", "detection-engine", "incident-engine", "swarm-engine", "accounting-backend", "accounting-mcp", "demo-finance"):
        for method, _pattern, callers in get_internal_route_policy(svc_name):
            if "api-operator" in callers:
                assert method == "GET", f"api-operator must be strictly read-only, found {method} on {svc_name}"


def test_p3_core_fanout_and_readers_are_explicitly_scoped():
    from packages.internal_auth import get_allowed_internal_callers

    assert get_allowed_internal_callers("api") == frozenset({
        "normalizer",
        "dashboard",
        "accounting-mcp",
    })

    assert get_allowed_internal_callers("graph-builder") == frozenset({
        "normalizer",
        "swarm-engine",
        "dashboard",
        "day14-demo",
        "api-operator",
    })

    assert get_allowed_internal_callers("detection-engine") == frozenset({
        "normalizer",
        "incident-engine",
        "accounting-mcp",
        "dashboard",
        "day14-demo",
        "api-operator",
    })

    assert get_allowed_internal_callers("incident-engine") == frozenset({
        "normalizer",
        "dashboard",
        "day14-demo",
        "api-operator",
    })


def test_p3_accounting_backend_callers_are_scoped():
    from packages.internal_auth import get_allowed_internal_callers

    assert get_allowed_internal_callers("accounting-backend") == frozenset({
        "accounting-mcp",
        "day14-demo",
    })


def test_p3_unknown_service_policy_fails_closed():
    import pytest
    from packages.internal_auth import get_allowed_internal_callers

    with pytest.raises(RuntimeError, match="no internal caller policy configured"):
        get_allowed_internal_callers("unknown-service")



# P3_ROUTE_METHOD_AUTHORIZATION_TESTS

def _route_policy_client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from packages.internal_auth import InternalServiceAuthMiddleware

    app = FastAPI()

    app.add_middleware(
        InternalServiceAuthMiddleware,
        protected_prefixes=("/v1/",),
        allowed_service_identities={"normalizer", "dashboard"},
        expected_tenant_id="tenant_dev",
        authorization_rules=(
            ("POST", r"/v1/events", {"normalizer"}),
            ("GET", r"/v1/events(?:/[^/]+)?", {"dashboard"}),
        ),
    )

    @app.get("/health/live")
    def health():
        return {"status": "ok"}

    @app.get("/v1/events")
    def list_events():
        return {"ok": True}

    @app.post("/v1/events")
    def post_event():
        return {"ok": True}

    @app.get("/v1/other")
    def other():
        return {"ok": True}

    return TestClient(app)


def _route_p3_headers(identity: str) -> dict[str, str]:
    safe = identity.replace("-", "_")
    return {
        "X-AgentBB-Service-Token": f"service_dev_{safe}",
        "X-AgentBB-Service-Identity": identity,
        "X-AgentBB-Tenant-Id": "tenant_dev",
    }


def test_route_policy_allows_matching_dashboard_get() -> None:
    client = _route_policy_client()
    response = client.get("/v1/events", headers=_route_p3_headers("dashboard"))
    assert response.status_code == 200


def test_route_policy_allows_matching_normalizer_post() -> None:
    client = _route_policy_client()
    response = client.post("/v1/events", headers=_route_p3_headers("normalizer"))
    assert response.status_code == 200


def test_route_policy_blocks_identity_on_wrong_method() -> None:
    client = _route_policy_client()
    response = client.get("/v1/events", headers=_route_p3_headers("normalizer"))
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "service_route_not_authorized"


def test_route_policy_fails_closed_for_unruled_path() -> None:
    client = _route_policy_client()
    response = client.get("/v1/other", headers=_route_p3_headers("dashboard"))
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "service_route_not_authorized"
