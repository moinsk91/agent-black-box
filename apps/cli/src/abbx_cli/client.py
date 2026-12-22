# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Read-only HTTP client for Agent Black Box Operator API v1 (`/operator/v1/*`)
with backward-compatible fallback to v1.0.0 `/api/dashboard`.

Security & Contract summary:
- Prefers the dedicated authenticated Operator API (`/operator/v1/*`) introduced in v1.1.0,
  supporting cursor-based historical pagination without the legacy 200-event discovery cap.
- Performs capability discovery via `GET /operator/v1/capabilities`. If the connected gateway
  returns HTTP 404 (a v1.0.0 deployment), falls back transparently to `GET /api/dashboard` while
  raising `EXIT_CAPABILITY_UNSUPPORTED` (6) if v1.1.0-only capabilities (cursors, provenance, etc.)
  are requested.
- Never falls back on HTTP 401/403: authentication and scope failures fail closed immediately.
- Rejects `source == "demo"` or `dataState == "demo_fixture"` so synthetic fallback fixtures are
  never silently substituted when live backend services fail.
- Never issues mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`), never opens internal service
  ports remotely, never impersonates `X-AgentBB-Service-Identity`, and never connects to databases.
"""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Mapping
from typing import Any

import httpx

from abbx_cli import __version__
from abbx_cli.auth import AuthCredentials
from abbx_cli.config import CliConfig, validate_identifier
from abbx_cli.errors import (
    EXIT_AUTH_ERROR,
    EXIT_CAPABILITY_UNSUPPORTED,
    EXIT_NETWORK_OR_UPSTREAM,
    EXIT_NOT_FOUND,
    EXIT_USAGE_OR_VALIDATION,
    AbbxError,
)

OPERATOR_MAX_PAGE_LIMIT = 200
MAX_AUTO_PAGINATION_PAGES = 50

LOCAL_SERVICE_HEALTH_ENDPOINTS: tuple[tuple[str, int, str], ...] = (
    ("api", 8000, "/health"),
    ("collector", 8400, "/health/live"),
    ("normalizer", 8500, "/health/live"),
    ("graph-builder", 8600, "/health"),
    ("detection-engine", 8700, "/health"),
    ("incident-engine", 8800, "/health"),
    ("swarm-engine", 8900, "/health/live"),
)


def is_real_incident(payload: Mapping[str, Any]) -> bool:
    """Return True only when DashboardData holds a non-synthesized correlated incident."""
    if payload.get("isSynthesizedIncident") is True:
        return False
    inc = payload.get("incident")
    if not isinstance(inc, Mapping):
        return False
    if inc.get("isSynthesized") is True:
        return False
    inc_id = str(inc.get("incident_id") or "").strip()
    if not inc_id or inc_id.startswith("inc_none_"):
        return False
    return True


def summarize_canonical_event(ev: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a raw canonical SecurityEvent v0.1 dict into the CLI event record format."""
    execution = ev.get("execution") if isinstance(ev.get("execution"), Mapping) else {}
    actor_obj = ev.get("actor") if isinstance(ev.get("actor"), Mapping) else {}
    evidence = ev.get("evidence") if isinstance(ev.get("evidence"), Mapping) else {}
    trace = ev.get("trace") if isinstance(ev.get("trace"), Mapping) else {}
    norm = ev.get("normalization") if isinstance(ev.get("normalization"), Mapping) else {}
    tool = ev.get("tool") if isinstance(ev.get("tool"), Mapping) else {}
    action = ev.get("action") if isinstance(ev.get("action"), Mapping) else {}

    actor_str = (
        actor_obj.get("agent_instance_id")
        or actor_obj.get("agent_definition_id")
        or actor_obj.get("human_principal_id")
    )
    ev_type = str(ev.get("event_type") or "")
    summary_parts = [ev_type]
    if tool.get("tool_id"):
        summary_parts.append(f"tool={tool['tool_id']}")
    if action.get("verb") or action.get("resource_id"):
        verb = action.get("verb") or "access"
        res = action.get("resource_id") or action.get("resource_type") or ""
        summary_parts.append(f"{verb} {res}".strip())

    return {
        "event_id": str(ev.get("event_id") or ""),
        "run_id": str(execution.get("run_id") or ""),
        "timestamp": str(ev.get("timestamp") or ""),
        "event_type": ev_type,
        "actor": actor_str,
        "summary": " | ".join(p for p in summary_parts if p),
        "evidence_class": str(evidence.get("evidence_class") or ""),
        "integrity": str(evidence.get("integrity") or "unknown"),
        "confidence": evidence.get("confidence"),
        "evidence_source": evidence.get("source"),
        "trace_id": trace.get("trace_id"),
        "span_id": trace.get("span_id"),
        "source_format": norm.get("source_format"),
        "canonical_event": dict(ev),
    }


def _extract_upstream_error_detail(raw_body: bytes) -> tuple[str | None, str | None]:
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
        if isinstance(parsed, Mapping) and isinstance(parsed.get("error"), Mapping):
            err = parsed["error"]
            return (
                str(err.get("code")) if err.get("code") else None,
                str(err.get("message")) if err.get("message") else None,
            )
    except Exception:
        pass
    return None, None


class AbbxClient:
    """Bounded, read-only HTTPX client for Agent Black Box (`/operator/v1/*` + `/api/dashboard`)."""

    def __init__(
        self,
        config: CliConfig,
        auth: AuthCredentials | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._auth = auth or AuthCredentials()
        self._capabilities: dict[str, Any] | None = None
        self._operator_api_supported: bool | None = None
        verify_arg: bool | str = config.ca_bundle if config.ca_bundle else True
        self._client = httpx.Client(
            timeout=httpx.Timeout(config.timeout_seconds),
            verify=verify_arg,
            follow_redirects=False,
            transport=transport,
            headers={
                "Accept": "application/json",
                "User-Agent": f"abbx-cli/{__version__}",
            },
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> AbbxClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _get_json(self, url: str, *, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        clean_params = (
            {str(k): str(v) for k, v in params.items() if v is not None}
            if params
            else None
        )
        auth_headers = self._auth.build_headers(url)
        try:
            with self._client.stream("GET", url, params=clean_params, headers=auth_headers) as resp:
                status = resp.status_code
                if status in {301, 302, 303, 307, 308}:
                    raise AbbxError(
                        code="unexpected_redirect",
                        message=(
                            f"Gateway returned HTTP {status} redirect. Redirects are disabled to prevent "
                            "credential leakage or unauthenticated login redirects (e.g., Cloudflare Access login)."
                        ),
                        exit_code=EXIT_AUTH_ERROR,
                        hint=(
                            "Verify base_url and supply ABBX_OPERATOR_TOKEN, "
                            "ABBX_BEARER_TOKEN, or ABBX_CF_ACCESS_JWT."
                        ),
                    )

                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > self._config.max_response_bytes:
                        raise AbbxError(
                            code="response_too_large",
                            message=(
                                f"Gateway response exceeded {self._config.max_response_bytes} bytes safety limit."
                            ),
                            exit_code=EXIT_NETWORK_OR_UPSTREAM,
                        )
                    chunks.append(chunk)
                raw_body = b"".join(chunks)
                err_code, err_msg = _extract_upstream_error_detail(raw_body)

                if status == 401:
                    raise AbbxError(
                        code=err_code or "authentication_required",
                        message=err_msg or "Gateway rejected request with HTTP 401 Unauthorized.",
                        exit_code=EXIT_AUTH_ERROR,
                        hint="Set ABBX_OPERATOR_TOKEN (or ABBX_BEARER_TOKEN / ABBX_CF_ACCESS_JWT) in your environment.",
                    )
                if status == 403:
                    raise AbbxError(
                        code=err_code or "authorization_denied",
                        message=err_msg or "Gateway rejected request with HTTP 403 Forbidden.",
                        exit_code=EXIT_AUTH_ERROR,
                        hint="Verify your operator read token scopes or Cloudflare Access policy.",
                    )
                if status == 404:
                    raise AbbxError(
                        code=err_code or "endpoint_not_found",
                        message=err_msg or f"Resource or endpoint not found (HTTP 404): {url}",
                        exit_code=EXIT_NOT_FOUND,
                    )
                if status == 429:
                    retry_after = resp.headers.get("Retry-After")
                    raise AbbxError(
                        code="rate_limited",
                        message="Gateway rate limit exceeded (HTTP 429).",
                        exit_code=EXIT_NETWORK_OR_UPSTREAM,
                        hint=f"Retry after {retry_after}s." if retry_after else "Reduce request frequency.",
                    )
                if status == 400:
                    preview = err_msg or raw_body[:200].decode("utf-8", "replace")
                    raise AbbxError(
                        code=err_code or "bad_request",
                        message=f"Gateway rejected query parameters (HTTP 400): {preview}",
                        exit_code=EXIT_USAGE_OR_VALIDATION,
                    )
                if status >= 500:
                    raise AbbxError(
                        code=err_code or "upstream_server_error",
                        message=err_msg or f"Gateway returned HTTP {status}.",
                        exit_code=EXIT_NETWORK_OR_UPSTREAM,
                    )
                if status != 200:
                    raise AbbxError(
                        code="unexpected_http_status",
                        message=f"Unexpected HTTP status {status} from gateway.",
                        exit_code=EXIT_NETWORK_OR_UPSTREAM,
                    )
        except AbbxError:
            raise
        except httpx.TimeoutException as exc:
            raise AbbxError(
                code="request_timeout",
                message=f"Timed out after {self._config.timeout_seconds}s connecting to {self._config.base_url}.",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
                hint="Verify the Agent Black Box stack is running (`docker compose ps`) or increase --timeout.",
            ) from exc
        except httpx.ConnectError as exc:
            raise AbbxError(
                code="connection_failed",
                message=f"Failed to connect to Agent Black Box gateway at {self._config.base_url}.",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
                hint="Ensure the dashboard/API gateway is running on the configured host and port.",
            ) from exc
        except httpx.HTTPError as exc:
            raise AbbxError(
                code="http_transport_error",
                message=f"HTTP transport error talking to {self._config.base_url}: {exc.__class__.__name__}",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
            ) from exc

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AbbxError(
                code="malformed_json_response",
                message="Gateway returned a non-JSON or malformed JSON response.",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
                hint="Confirm base_url points to Agent Black Box and is not intercepted by an HTML login page.",
            ) from exc

        if not isinstance(parsed, dict):
            raise AbbxError(
                code="invalid_response_schema",
                message="Expected JSON object from gateway endpoint.",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
            )
        return parsed

    def discover_capabilities(self) -> dict[str, Any] | None:
        """Probe `/operator/v1/capabilities`. Return None only if gateway is legacy v1.0.0 (HTTP 404)."""
        if self._operator_api_supported is not None:
            return self._capabilities

        url = f"{self._config.base_url}/operator/v1/capabilities"
        try:
            caps = self._get_json(url)
        except AbbxError as exc:
            if exc.exit_code == EXIT_NOT_FOUND:
                self._operator_api_supported = False
                self._capabilities = None
                return None
            raise

        if caps.get("api_version") != "operator.v1":
            self._operator_api_supported = False
            self._capabilities = None
            return None

        self._operator_api_supported = True
        self._capabilities = caps
        return caps

    def supports_operator_api(self) -> bool:
        return self.discover_capabilities() is not None

    def require_operator_api(self, feature_name: str) -> dict[str, Any]:
        caps = self.discover_capabilities()
        if caps is None:
            raise AbbxError(
                code="capability_unsupported",
                message=(
                    f"{feature_name} requires the Agent Black Box v1.1.0 Operator API (/operator/v1/*), "
                    "which was not found on the connected v1.0.0 gateway."
                ),
                exit_code=EXIT_CAPABILITY_UNSUPPORTED,
                hint="Upgrade the Agent Black Box backend/gateway to v1.1.0 or omit v1.1.0-only flags.",
            )
        return caps

    def supports_runtime_defense_api(self) -> bool:
        caps = self.discover_capabilities()
        if caps is None:
            return False
        endpoints = caps.get("supported_endpoints")
        return isinstance(endpoints, list) and "/operator/v1/defense/status" in endpoints

    def require_runtime_defense_api(self, feature_name: str) -> dict[str, Any]:
        caps = self.require_operator_api(feature_name)
        if not self.supports_runtime_defense_api():
            raise AbbxError(
                code="runtime_defense_api_unsupported",
                message=(
                    f"{feature_name} requires Agent Black Box v1.2.0 Runtime Defense Operator API "
                    "(/operator/v1/defense/*), which is not available on the connected gateway."
                ),
                exit_code=EXIT_CAPABILITY_UNSUPPORTED,
                hint="Upgrade the Agent Black Box API gateway to v1.2.0 to inspect runtime defense records.",
            )
        return caps

    def get_defense_status(self) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx defense status")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/status")

    def get_defense_modes(self) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx defense status")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/modes")

    def list_defense_policies(self, *, policy_id: str | None = None) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx defense policies")
        params: dict[str, Any] = {}
        if policy_id:
            params["policy_id"] = validate_identifier(policy_id, field_name="policy_id")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/policies", params=params)

    def list_defense_decisions(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        mode: str | None = None,
        decision: str | None = None,
        simulated_only: bool | None = None,
        enforced: bool | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor: str | None = None,
        all_pages: bool = False,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        self.require_runtime_defense_api("abbx defense decisions")
        params: dict[str, Any] = {}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        if agent_id:
            params["agent_id"] = validate_identifier(agent_id, field_name="agent_id")
        if mode:
            params["mode"] = mode.strip().upper()
        if decision:
            params["decision"] = decision.strip().upper()
        if simulated_only is not None:
            params["simulated_only"] = "true" if simulated_only else "false"
        if enforced is not None:
            params["enforced"] = "true" if enforced else "false"
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        return self._operator_paginated_get(
            "/operator/v1/defense/decisions",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def get_defense_decision(self, decision_id: str) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx defense inspect")
        did = validate_identifier(decision_id, field_name="decision_id")
        encoded = urllib.parse.quote(did, safe="")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/decisions/{encoded}")

    def get_defense_decision_evidence(self, decision_id: str) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx defense inspect")
        did = validate_identifier(decision_id, field_name="decision_id")
        encoded = urllib.parse.quote(did, safe="")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/decisions/{encoded}/evidence")

    def get_defense_metrics(self) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx defense metrics")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/metrics")

    def list_approvals(
        self,
        *,
        status: str | None = None,
        run_id: str | None = None,
        cursor: str | None = None,
        all_pages: bool = False,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        self.require_runtime_defense_api("abbx approvals list")
        params: dict[str, Any] = {}
        if status:
            params["status"] = status.strip().upper()
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        return self._operator_paginated_get(
            "/operator/v1/approvals",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def get_approval(self, approval_id: str) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx approvals inspect")
        aid = validate_identifier(approval_id, field_name="approval_id")
        encoded = urllib.parse.quote(aid, safe="")
        return self._get_json(f"{self._config.base_url}/operator/v1/approvals/{encoded}")

    def list_containment(
        self,
        *,
        run_id: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        status: str | None = None,
        cursor: str | None = None,
        all_pages: bool = False,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        self.require_runtime_defense_api("abbx containment list")
        params: dict[str, Any] = {}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        if target_type:
            params["target_type"] = target_type.strip().upper()
        if target_id:
            params["target_id"] = validate_identifier(target_id, field_name="target_id")
        if status:
            params["status"] = status.strip().upper()
        return self._operator_paginated_get(
            "/operator/v1/containment",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def get_containment(self, containment_id: str) -> dict[str, Any]:
        self.require_runtime_defense_api("abbx containment inspect")
        cid = validate_identifier(containment_id, field_name="containment_id")
        encoded = urllib.parse.quote(cid, safe="")
        return self._get_json(f"{self._config.base_url}/operator/v1/containment/{encoded}")

    def supports_v130_gateway_api(self) -> bool:
        caps = self.discover_capabilities()
        if caps is None:
            return False
        endpoints = caps.get("supported_endpoints")
        return isinstance(endpoints, list) and "/operator/v1/defense/gateway/health" in endpoints

    def require_v130_gateway_api(self, feature_name: str) -> dict[str, Any]:
        caps = self.require_operator_api(feature_name)
        if not self.supports_v130_gateway_api():
            raise AbbxError(
                code="v130_gateway_api_unsupported",
                message=(
                    f"{feature_name} requires Agent Black Box v1.3.0 Generic MCP Runtime Defense "
                    "Operator API endpoints, which are not available on the connected gateway."
                ),
                exit_code=EXIT_CAPABILITY_UNSUPPORTED,
                hint="Upgrade the Agent Black Box API gateway to v1.3.0.",
            )
        return caps

    def list_mcp_servers(self) -> dict[str, Any]:
        self.require_v130_gateway_api("abbx defense servers")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/mcp-servers")

    def list_mcp_tools(self, *, server_id: str | None = None) -> dict[str, Any]:
        self.require_v130_gateway_api("abbx defense tools")
        params: dict[str, Any] = {}
        if server_id:
            params["server_id"] = validate_identifier(server_id, field_name="server_id")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/mcp-tools", params=params)

    def get_gateway_and_sdk_status(self) -> dict[str, Any]:
        self.require_v130_gateway_api("abbx defense gateway")
        gw = self._get_json(f"{self._config.base_url}/operator/v1/defense/gateway/health")
        sdks = self._get_json(f"{self._config.base_url}/operator/v1/defense/sdk-status")
        return {"gateway": gw, "sdks": sdks}

    def list_execution_journal(
        self,
        *,
        state: str | None = None,
        run_id: str | None = None,
        cursor: str | None = None,
        all_pages: bool = False,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        self.require_v130_gateway_api("abbx defense journal")
        params: dict[str, Any] = {}
        if state:
            params["state"] = state.strip().upper()
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        return self._operator_paginated_get(
            "/operator/v1/defense/journal",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def list_unknown_execution_outcomes(
        self,
        *,
        run_id: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        self.require_v130_gateway_api("abbx defense unknown-outcomes")
        params: dict[str, Any] = {"limit": max(1, min(200, limit))}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        return self._get_json(
            f"{self._config.base_url}/operator/v1/defense/journal/unknown-outcomes",
            params=params,
        )

    def get_defense_adapters_status(self, *, run_id: str | None = None) -> dict[str, Any]:
        self.require_v130_gateway_api("abbx defense adapters")
        idp = self._get_json(f"{self._config.base_url}/operator/v1/defense/identity-providers")
        params: dict[str, Any] = {}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        cnt = self._get_json(
            f"{self._config.base_url}/operator/v1/defense/containment-adapters",
            params=params,
        )
        return {"identity": idp, "containment_adapters": cnt}

    def get_defense_pool_metrics(self) -> dict[str, Any]:
        self.require_v130_gateway_api("abbx defense pool")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/pool-metrics")

    def list_shadow_evaluations(self) -> dict[str, Any]:
        self.require_v130_gateway_api("abbx defense shadow-reports")
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/shadow-evaluations")

    def get_swarm_defense_endpoint(self, suffix: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        params = {"tenant_id": tenant_id} if tenant_id else None
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/swarm/{suffix}", params=params)

    def get_ops_defense_endpoint(self, suffix: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        params = {"tenant_id": tenant_id} if tenant_id else None
        return self._get_json(f"{self._config.base_url}/operator/v1/defense/ops/{suffix}", params=params)

    def _operator_paginated_get(
        self,
        path: str,
        *,
        params: dict[str, Any],
        limit: int,
        cursor: str | None = None,
        all_pages: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if limit < 1 or limit > 500:
            raise AbbxError(
                code="invalid_pagination",
                message="--limit must be between 1 and 500.",
                exit_code=EXIT_USAGE_OR_VALIDATION,
            )
        url = f"{self._config.base_url}{path}"
        collected: list[dict[str, Any]] = []
        active_cursor = cursor
        pages_fetched = 0
        last_page_meta: dict[str, Any] = {}

        while True:
            remaining = limit - len(collected) if not all_pages else OPERATOR_MAX_PAGE_LIMIT
            req_limit = min(OPERATOR_MAX_PAGE_LIMIT, max(1, remaining))
            q = dict(params)
            q["limit"] = req_limit
            if active_cursor:
                q["cursor"] = active_cursor

            payload = self._get_json(url, params=q)
            raw_items = payload.get("items")
            batch = (
                [dict(item) for item in raw_items if isinstance(item, Mapping)]
                if isinstance(raw_items, list)
                else []
            )
            collected.extend(batch)
            pages_fetched += 1

            page_meta = payload.get("page") if isinstance(payload.get("page"), Mapping) else {}
            last_page_meta = dict(page_meta)
            next_cursor = page_meta.get("next_cursor")
            has_more = bool(page_meta.get("has_more")) and isinstance(next_cursor, str) and bool(next_cursor)

            if all_pages:
                if not has_more or pages_fetched >= MAX_AUTO_PAGINATION_PAGES:
                    break
                active_cursor = str(next_cursor)
            else:
                if len(collected) >= limit or not has_more:
                    break
                active_cursor = str(next_cursor)

        if not all_pages and len(collected) > limit:
            collected = collected[:limit]

        return collected, {
            "limit": limit,
            "returned": len(collected),
            "next_cursor": last_page_meta.get("next_cursor"),
            "has_more": bool(last_page_meta.get("has_more")),
            "pages_fetched": pages_fetched,
            "api_version": "operator.v1",
        }

    def list_operator_runs(
        self,
        *,
        agent_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor: str | None = None,
        limit: int = 50,
        all_pages: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        params: dict[str, Any] = {}
        if agent_id:
            params["agent_id"] = validate_identifier(agent_id, field_name="agent_id")
        if since:
            params["since"] = since.strip()
        if until:
            params["until"] = until.strip()
        return self._operator_paginated_get(
            "/operator/v1/runs",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def list_operator_agents(
        self,
        *,
        run_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor: str | None = None,
        limit: int = 50,
        all_pages: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        params: dict[str, Any] = {}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        if since:
            params["since"] = since.strip()
        if until:
            params["until"] = until.strip()
        return self._operator_paginated_get(
            "/operator/v1/agents",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def list_operator_events(
        self,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        event_type: str | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor: str | None = None,
        limit: int = 100,
        all_pages: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        params: dict[str, Any] = {}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        if agent_id:
            params["agent_id"] = validate_identifier(agent_id, field_name="agent_id")
        if event_type:
            params["event_type"] = validate_identifier(event_type, field_name="event_type")
        if since:
            params["since"] = since.strip()
        if until:
            params["until"] = until.strip()
        raw_items, meta = self._operator_paginated_get(
            "/operator/v1/events",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )
        return [summarize_canonical_event(item) for item in raw_items], meta

    def get_operator_event(self, event_id: str) -> dict[str, Any]:
        validated = validate_identifier(event_id, field_name="event_id")
        url = f"{self._config.base_url}/operator/v1/events/{urllib.parse.quote(validated, safe='')}"
        payload = self._get_json(url)
        item = payload.get("item")
        if not isinstance(item, Mapping):
            raise AbbxError(
                code="invalid_response_schema",
                message="Operator API event lookup did not return an 'item' object.",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
            )
        summary = summarize_canonical_event(item)
        summary["contract_source"] = "/operator/v1/events/{event_id}"
        return summary

    def list_operator_detections(
        self,
        *,
        run_id: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor: str | None = None,
        limit: int = 100,
        all_pages: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        params: dict[str, Any] = {}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        if severity:
            params["severity"] = severity.strip().upper()
        if rule_id:
            params["rule_id"] = validate_identifier(rule_id, field_name="rule_id")
        if since:
            params["since"] = since.strip()
        if until:
            params["until"] = until.strip()
        return self._operator_paginated_get(
            "/operator/v1/detections",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def list_operator_incidents(
        self,
        *,
        run_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        since: str | None = None,
        until: str | None = None,
        cursor: str | None = None,
        limit: int = 50,
        all_pages: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        params: dict[str, Any] = {}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        if severity:
            params["severity"] = severity.strip().upper()
        if status:
            params["status"] = status.strip().upper()
        if since:
            params["since"] = since.strip()
        if until:
            params["until"] = until.strip()
        return self._operator_paginated_get(
            "/operator/v1/incidents",
            params=params,
            limit=limit,
            cursor=cursor,
            all_pages=all_pages,
        )

    def get_operator_incident(
        self,
        incident_id: str,
        *,
        include_explanation: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        validated = validate_identifier(incident_id, field_name="incident_id")
        url = f"{self._config.base_url}/operator/v1/incidents/{urllib.parse.quote(validated, safe='')}"
        payload = self._get_json(
            url,
            params={"include_explanation": "true" if include_explanation else "false"},
        )
        item = payload.get("item")
        if not isinstance(item, Mapping):
            raise AbbxError(
                code="invalid_response_schema",
                message="Operator API incident lookup did not return an 'item' object.",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
            )
        exp = payload.get("explanation")
        return dict(item), (dict(exp) if isinstance(exp, Mapping) else None)

    def get_operator_causal_graph(
        self,
        run_id: str,
        *,
        resource_id: str | None = None,
    ) -> dict[str, Any]:
        validated_run = validate_identifier(run_id, field_name="run_id")
        params: dict[str, Any] = {}
        if resource_id:
            params["resource_id"] = validate_identifier(resource_id, field_name="resource_id")
        url = f"{self._config.base_url}/operator/v1/runs/{urllib.parse.quote(validated_run, safe='')}/causal-graph"
        return self._get_json(url, params=params)

    def get_operator_authority_graph(self, run_id: str) -> dict[str, Any]:
        validated_run = validate_identifier(run_id, field_name="run_id")
        url = f"{self._config.base_url}/operator/v1/runs/{urllib.parse.quote(validated_run, safe='')}/authority-graph"
        return self._get_json(url)

    def get_operator_swarm(self, run_id: str) -> dict[str, Any]:
        validated_run = validate_identifier(run_id, field_name="run_id")
        url = f"{self._config.base_url}/operator/v1/runs/{urllib.parse.quote(validated_run, safe='')}/swarm"
        return self._get_json(url)

    def get_operator_provenance(self, run_id: str) -> dict[str, Any]:
        self.require_operator_api("Evidence provenance ledger inspection (`abbx provenance inspect`)")
        validated_run = validate_identifier(run_id, field_name="run_id")
        url = f"{self._config.base_url}/operator/v1/runs/{urllib.parse.quote(validated_run, safe='')}/provenance"
        return self._get_json(url)

    def fetch_dashboard_data(
        self,
        *,
        run_id: str | None = None,
        resource_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch live `DashboardData` from `GET /api/dashboard` and reject synthetic demo fallback."""
        params: dict[str, str] = {"prefer_live_empty": "true"}
        if run_id:
            params["run_id"] = validate_identifier(run_id, field_name="run_id")
        if resource_id:
            params["resource_id"] = validate_identifier(resource_id, field_name="resource_id")

        url = f"{self._config.base_url}/api/dashboard"
        payload = self._get_json(url, params=params)

        source = str(payload.get("source") or "").lower()
        data_state = str(payload.get("dataState") or "").lower()

        if source == "demo" or data_state == "demo_fixture":
            raise AbbxError(
                code="demo_fallback_rejected",
                message=(
                    "Gateway returned offline synthetic demo fixture data instead of live telemetry. "
                    "ABBX CLI refuses to silently substitute synthetic fixtures when live backend services fail."
                ),
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
                hint="Ensure api, graph-builder, detection-engine, and incident-engine are healthy.",
            )

        if data_state == "backend_unavailable":
            msg = str(payload.get("dataStateMessage") or "Upstream Agent Black Box backend services are unavailable.")
            raise AbbxError(
                code="backend_unavailable",
                message=msg,
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
                hint="Check container health with `docker compose ps` or `abbx doctor`.",
            )

        if "runId" not in payload or "graph" not in payload or "detections" not in payload:
            raise AbbxError(
                code="invalid_dashboard_contract",
                message="Gateway response is missing required DashboardData fields (runId, graph, detections).",
                exit_code=EXIT_NETWORK_OR_UPSTREAM,
            )

        return payload

    def discover_runs(self) -> tuple[list[dict[str, Any]], str | None, dict[str, Any]]:
        """Return `(available_runs, discovery_notice, initial_payload)` from live gateway."""
        payload = self.fetch_dashboard_data(
            run_id=self._config.default_run_id,
            resource_id=self._config.default_resource_id,
        )
        raw_runs = payload.get("availableRuns")
        runs: list[dict[str, Any]] = []
        if isinstance(raw_runs, list):
            for entry in raw_runs:
                if isinstance(entry, dict) and entry.get("runId"):
                    runs.append(entry)
        notice = str(payload.get("discoveryWindowNotice") or "") or None
        return runs, notice, payload

    def iter_target_run_payloads(
        self,
        *,
        run_id: str | None = None,
        resource_id: str | None = None,
        max_runs: int | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch DashboardData for a single `--run-id` or across bounded discovered `availableRuns`."""
        if run_id:
            return [self.fetch_dashboard_data(run_id=run_id, resource_id=resource_id)]

        runs, _notice, initial = self.discover_runs()
        cap = max_runs if max_runs is not None else self._config.max_discovered_runs
        if not runs:
            if initial.get("dataState") not in {"no_events", "backend_unavailable"}:
                return [initial]
            return []

        payloads: list[dict[str, Any]] = []
        initial_run_id = str(initial.get("runId") or "")
        for entry in runs[:cap]:
            rid = str(entry.get("runId") or "").strip()
            if not rid:
                continue
            res_list = entry.get("resourceIds")
            first_res = (
                resource_id if resource_id else (str(res_list[0]) if isinstance(res_list, list) and res_list else None)
            )
            if rid == initial_run_id and (not first_res or first_res == initial.get("requestedResourceId")):
                payloads.append(initial)
            else:
                payloads.append(self.fetch_dashboard_data(run_id=rid, resource_id=first_res))
        return payloads

    def probe_health_summary(self, *, probe_local_ports: bool = False) -> dict[str, Any]:
        """Probe Operator API `/operator/v1/health` (or legacy `/api/dashboard` on v1.0.0)."""
        summary: dict[str, Any] = {
            "gateway_url": self._config.base_url,
            "gateway_reachable": False,
            "api_contract": "legacy_dashboard_v1.0",
            "platform_version": None,
            "data_state": None,
            "discovered_runs_count": 0,
            "containment_mode": None,
            "granted_scopes": [],
            "operator_components": {},
            "local_services": {},
        }

        if self.supports_operator_api():
            op_health = self._get_json(f"{self._config.base_url}/operator/v1/health")
            runs_page, _meta = self.list_operator_runs(limit=50)
            summary["gateway_reachable"] = True
            summary["api_contract"] = str(op_health.get("api_version") or "operator.v1")
            summary["platform_version"] = op_health.get("platform_version")
            summary["data_state"] = str(op_health.get("status") or "ok")
            summary["discovered_runs_count"] = len(runs_page)
            summary["containment_mode"] = op_health.get("containment_default_mode")
            summary["granted_scopes"] = list(op_health.get("granted_scopes") or [])
            if isinstance(op_health.get("components"), Mapping):
                summary["operator_components"] = dict(op_health["components"])
        else:
            payload = self.fetch_dashboard_data(
                run_id=self._config.default_run_id,
                resource_id=self._config.default_resource_id,
            )
            summary["gateway_reachable"] = True
            summary["data_state"] = payload.get("dataState")
            avail = payload.get("availableRuns")
            summary["discovered_runs_count"] = len(avail) if isinstance(avail, list) else 0
            containment = payload.get("containment")
            if isinstance(containment, Mapping):
                summary["containment_mode"] = containment.get("mode")

        if probe_local_ports and self._config.is_loopback:
            parsed = urllib.parse.urlsplit(self._config.base_url)
            host = parsed.hostname or "127.0.0.1"
            svc_results: dict[str, dict[str, Any]] = {}
            for svc_name, port, path in LOCAL_SERVICE_HEALTH_ENDPOINTS:
                svc_url = f"http://{host}:{port}{path}"
                try:
                    resp = self._client.get(svc_url, timeout=2.5)
                    svc_results[svc_name] = {
                        "port": port,
                        "http_status": resp.status_code,
                        "healthy": resp.status_code == 200,
                    }
                except httpx.HTTPError as exc:
                    svc_results[svc_name] = {
                        "port": port,
                        "http_status": None,
                        "healthy": False,
                        "error": exc.__class__.__name__,
                    }
            summary["local_services"] = svc_results

        return summary

    # --- v1.4.0 Read-Only Enterprise & Distributed Operator API Methods (Batch 25) ---

    def _operator_defense_get(self, subpath: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self._config.base_url}/operator/v1/defense/{subpath.lstrip('/')}"
        return self._get_json(url, params=params)

    def list_defense_tenants(self) -> dict[str, Any]:
        return self._operator_defense_get("tenants")

    def list_identity_providers(self) -> dict[str, Any]:
        return self._operator_defense_get("identity-providers")

    def list_identity_operations(self, *, tenant_id: str | None = None) -> dict[str, Any]:
        params = {"tenant_id": tenant_id} if tenant_id else None
        return self._operator_defense_get("identity-operations", params=params)

    def list_managed_workloads(self, *, tenant_id: str | None = None) -> dict[str, Any]:
        params = {"tenant_id": tenant_id} if tenant_id else None
        return self._operator_defense_get("workloads", params=params)

    def get_network_containment(self) -> dict[str, Any]:
        return self._operator_defense_get("network-containment")

    def get_distributed_cache_health(self) -> dict[str, Any]:
        return self._operator_defense_get("distributed-cache")

    def get_shared_rate_limits(self) -> dict[str, Any]:
        return self._operator_defense_get("shared-rate-limits")

    def get_distributed_containment(self) -> dict[str, Any]:
        return self._operator_defense_get("distributed-containment")
