from __future__ import annotations

import hmac
import os
import re
from collections.abc import Iterable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from packages.runtime_security import require_production_secret

INTERNAL_SERVICE_TOKEN_ENV = "ABB_INTERNAL_SERVICE_TOKEN"
INTERNAL_SERVICE_TOKEN_HEADER = "X-AgentBB-Service-Token"
INTERNAL_SERVICE_IDENTITY_HEADER = "X-AgentBB-Service-Identity"
INTERNAL_TENANT_ID_HEADER = "X-AgentBB-Tenant-Id"

DEVELOPMENT_INTERNAL_SERVICE_TOKEN = "service_dev"
DEVELOPMENT_TENANT_ID = "tenant_dev"


# P3 least-privilege caller graph.
# These are transport identities, separate from business/audit identities
# such as finance-service.
INTERNAL_SERVICE_CALLER_POLICY: dict[str, frozenset[str]] = {
    "api": frozenset({"normalizer", "dashboard", "accounting-mcp"}),
    "normalizer": frozenset({"collector"}),
    "graph-builder": frozenset({"normalizer", "swarm-engine", "dashboard", "day14-demo", "api-operator"}),
    "detection-engine": frozenset({
        "normalizer",
        "incident-engine",
        "accounting-mcp",
        "dashboard",
        "day14-demo",
        "api-operator",
    }),
    "incident-engine": frozenset({"normalizer", "dashboard", "day14-demo", "api-operator"}),
    "swarm-engine": frozenset({"dashboard", "api-operator"}),
    "accounting-backend": frozenset({"accounting-mcp", "day14-demo"}),
    "accounting-mcp": frozenset({"demo-finance"}),
    "demo-finance": frozenset({"day14-demo"}),
}

# P3 route/method least-privilege policy.
# Patterns are matched against request.url.path with re.fullmatch().
INTERNAL_SERVICE_ROUTE_POLICY: dict[
    str,
    tuple[tuple[str, str, frozenset[str]], ...],
] = {
    "api": (
        ("POST", r"/v1/events", frozenset({"normalizer"})),
        ("GET", r"/v1/events(?:/[^/]+)?", frozenset({"dashboard"})),
        (
            "POST",
            r"/v1/defense/(?:evaluate|leases/[^/]+/consume|decisions/[^/]+/outcome)",
            frozenset({"accounting-mcp"}),
        ),
        (
            "GET",
            r"/v1/defense/dashboard-summary",
            frozenset({"dashboard"}),
        ),
    ),
    "normalizer": (
        (
            "POST",
            r"/v1/normalize/(?:source|canonical|preview)",
            frozenset({"collector"}),
        ),
    ),
    "graph-builder": (
        ("POST", r"/v1/events", frozenset({"normalizer"})),
        (
            "GET",
            r"/v1/runs/[^/]+/graph",
            frozenset({"swarm-engine", "dashboard", "api-operator"}),
        ),
        (
            "GET",
            r"/v1/runs/[^/]+/causal-path",
            frozenset({"dashboard", "day14-demo", "api-operator"}),
        ),
        (
            "GET",
            r"/v1/runs/[^/]+/authority-path",
            frozenset({"dashboard", "api-operator"}),
        ),
    ),
    "detection-engine": (
        ("POST", r"/v1/events", frozenset({"normalizer"})),
        (
            "GET",
            r"/v1/detections(?:/[^/]+)?",
            frozenset({"dashboard", "api-operator"}),
        ),
        (
            "GET",
            r"/v1/runs/[^/]+/detections",
            frozenset({
                "incident-engine",
                "accounting-mcp",
                "dashboard",
                "day14-demo",
                "api-operator",
            }),
        ),
    ),
    "incident-engine": (
        ("POST", r"/v1/events", frozenset({"normalizer"})),
        (
            "GET",
            r"/v1/incidents",
            frozenset({"dashboard", "api-operator"}),
        ),
        (
            "GET",
            r"/v1/runs/[^/]+/incidents",
            frozenset({"dashboard", "day14-demo", "api-operator"}),
        ),
        (
            "GET",
            r"/v1/incidents/[^/]+/explanation",
            frozenset({"dashboard", "day14-demo", "api-operator"}),
        ),
        (
            "GET",
            r"/v1/incidents/[^/]+",
            frozenset({"dashboard", "api-operator"}),
        ),
    ),
    "swarm-engine": (
        (
            "GET",
            (
                r"/v1/runs/[^/]+/"
                r"(?:swarm-assessment|target-convergence|knowledge-transfer|"
                r"collective-exploration|distributed-sensitive-transfer|"
                r"transfer-authorization|transfer-policy-evidence|"
                r"transfer-policy-violation|transfer-control-qualification|"
                r"distributed-exfiltration-qualification|"
                r"non-explicit-coordination-qualification|"
                r"emergent-swarm-behavior-qualification|"
                r"cross-signal-attack-qualification)"
            ),
            frozenset({"dashboard", "api-operator"}),
        ),
    ),
    "accounting-backend": (
        (
            "GET",
            r"/invoices",
            frozenset({"accounting-mcp"}),
        ),
        (
            "GET",
            r"/invoices/[^/]+",
            frozenset({"accounting-mcp", "day14-demo"}),
        ),
        (
            "DELETE",
            r"/invoices/[^/]+",
            frozenset({"accounting-mcp"}),
        ),
        (
            "GET",
            r"/audit(?:/[^/]+)?",
            frozenset({"accounting-mcp"}),
        ),
        (
            "POST",
            r"/demo/reset",
            frozenset({"day14-demo"}),
        ),
    ),
    "accounting-mcp": (
        (
            "GET",
            r"/tools",
            frozenset({"demo-finance"}),
        ),
        (
            "POST",
            r"/tools/call",
            frozenset({"demo-finance"}),
        ),
        (
            "POST",
            r"/mcp",
            frozenset({"demo-finance"}),
        ),
    ),
    "demo-finance": (
        (
            "POST",
            r"/runs(?:/pdf)?",
            frozenset({"day14-demo"}),
        ),
    ),
}


def get_internal_route_policy(
    service_name: str,
) -> tuple[tuple[str, str, frozenset[str]], ...]:
    try:
        return INTERNAL_SERVICE_ROUTE_POLICY[service_name]
    except KeyError as exc:
        raise RuntimeError(
            f"no internal route policy configured for service: {service_name}"
        ) from exc



def get_allowed_internal_callers(service_name: str) -> frozenset[str]:
    try:
        return INTERNAL_SERVICE_CALLER_POLICY[service_name]
    except KeyError as exc:
        raise RuntimeError(
            f"no internal caller policy configured for service: {service_name}"
        ) from exc


def get_internal_service_token() -> str:
    """P2 shared-token compatibility path."""
    token = os.getenv(
        INTERNAL_SERVICE_TOKEN_ENV,
        DEVELOPMENT_INTERNAL_SERVICE_TOKEN,
    ).strip()
    return require_production_secret(INTERNAL_SERVICE_TOKEN_ENV, token)


def _identity_token_env(identity: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", identity.strip()).strip("_").upper()
    if not normalized:
        raise RuntimeError("internal service identity must not be empty")
    return f"ABB_INTERNAL_SERVICE_TOKEN_{normalized}"


def _development_identity_token(identity: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9]+", "_", identity.strip()).strip("_").lower()
    if not safe:
        raise RuntimeError("internal service identity must not be empty")
    return f"service_dev_{safe}"


def get_internal_service_identity_token(identity: str) -> str:
    """Return the credential cryptographically bound to one declared service identity."""
    env_name = _identity_token_env(identity)
    token = os.getenv(env_name, _development_identity_token(identity)).strip()
    return require_production_secret(env_name, token)


def get_internal_tenant_id() -> str:
    tenant_id = os.getenv("ABB_TENANT_ID", DEVELOPMENT_TENANT_ID).strip()
    if not tenant_id:
        raise RuntimeError("ABB_TENANT_ID must not be empty")
    return tenant_id


def internal_transport_headers(*, identity: str, token: str) -> dict[str, str]:
    identity = identity.strip()
    if not identity:
        raise RuntimeError("internal service identity must not be empty")
    if not token:
        raise RuntimeError("internal service token must not be empty")
    return {
        INTERNAL_SERVICE_TOKEN_HEADER: token,
        INTERNAL_SERVICE_IDENTITY_HEADER: identity,
        INTERNAL_TENANT_ID_HEADER: get_internal_tenant_id(),
    }


def internal_request_headers(*, identity: str) -> dict[str, str]:
    return internal_transport_headers(
        identity=identity,
        token=get_internal_service_identity_token(identity),
    )


def service_token_matches(provided: str | None, expected: str) -> bool:
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


class InternalServiceAuthMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        *,
        protected_prefixes: Iterable[str],
        expected_token: str | None = None,
        allowed_service_identities: Iterable[str] | None = None,
        expected_tenant_id: str | None = None,
        authorization_rules: Iterable[
            tuple[str, str, Iterable[str]]
        ] | None = None,
    ) -> None:
        super().__init__(app)
        self._expected_token = expected_token
        self._protected_prefixes = tuple(protected_prefixes)

        if allowed_service_identities is None and expected_token is None:
            raise RuntimeError(
                "expected_token is required when P3 service identities are not configured"
            )
        self._expected_tenant_id = expected_tenant_id

        if allowed_service_identities is None:
            self._identity_tokens: dict[str, str] | None = None
        else:
            identities = tuple(allowed_service_identities)
            self._identity_tokens = {
                identity: get_internal_service_identity_token(identity)
                for identity in identities
            }

        if authorization_rules is not None and self._identity_tokens is None:
            raise RuntimeError(
                "authorization_rules require P3 service identities"
            )

        self._authorization_rules = (
            None
            if authorization_rules is None
            else tuple(
                (
                    method.upper(),
                    re.compile(path_pattern),
                    frozenset(identities),
                )
                for method, path_pattern, identities in authorization_rules
            )
        )

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        protected = any(
            path == prefix.rstrip("/") or path.startswith(prefix)
            for prefix in self._protected_prefixes
        )

        if not protected:
            return await call_next(request)

        provided_token = request.headers.get(INTERNAL_SERVICE_TOKEN_HEADER)

        # P2 compatibility mode: shared token only.
        if self._identity_tokens is None:
            if (
                self._expected_token is None
                or not service_token_matches(provided_token, self._expected_token)
            ):
                return JSONResponse(
                    status_code=401,
                    content={"detail": {"error": "invalid_internal_service_token"}},
                )
            return await call_next(request)

        # P3 mode: declared identity must be allow-listed AND its own token must match.
        identity = request.headers.get(INTERNAL_SERVICE_IDENTITY_HEADER)
        expected_identity_token = self._identity_tokens.get(identity or "")
        if (
            expected_identity_token is None
            or not service_token_matches(provided_token, expected_identity_token)
        ):
            return JSONResponse(
                status_code=403,
                content={"detail": {"error": "service_identity_not_authorized"}},
            )

        if self._expected_tenant_id is not None:
            tenant_id = request.headers.get(INTERNAL_TENANT_ID_HEADER)
            if not tenant_id or not hmac.compare_digest(
                tenant_id.encode("utf-8"),
                self._expected_tenant_id.encode("utf-8"),
            ):
                return JSONResponse(
                    status_code=403,
                    content={"detail": {"error": "tenant_boundary_violation"}},
                )

        if self._authorization_rules is not None:
            method = request.method.upper()
            route_authorized = any(
                rule_method == method
                and path_pattern.fullmatch(path) is not None
                and identity in allowed_identities
                for rule_method, path_pattern, allowed_identities
                in self._authorization_rules
            )

            if not route_authorized:
                return JSONResponse(
                    status_code=403,
                    content={"detail": {"error": "service_route_not_authorized"}},
                )

        return await call_next(request)
