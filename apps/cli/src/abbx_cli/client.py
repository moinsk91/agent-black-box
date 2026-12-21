# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Read-only HTTP client aligned strictly to verified Agent Black Box v1.0.0 API contracts.

Contract summary:
- Primary operator read-only endpoint: `GET /api/dashboard` (`apps/dashboard/app/api/dashboard/route.ts`),
  returning `DashboardData` for a run (`?run_id=<id>&resource_id=<res>&prefer_live_empty=true`).
- Rejects `source == "demo"` or `dataState == "demo_fixture"` so synthetic fallback fixtures are
  never silently substituted when live backend services fail.
- Never issues mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`), never opens internal service ports
  remotely, never impersonates `X-AgentBB-Service-Identity`, and never connects directly to databases.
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
    EXIT_NETWORK_OR_UPSTREAM,
    EXIT_NOT_FOUND,
    EXIT_USAGE_OR_VALIDATION,
    AbbxError,
)

# Optional unauthenticated loopback health probes for `abbx status` / `abbx doctor`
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


class AbbxClient:
    """Bounded, read-only HTTPX client for Agent Black Box."""

    def __init__(
        self,
        config: CliConfig,
        auth: AuthCredentials | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._auth = auth or AuthCredentials()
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

    def _get_json(self, url: str, *, params: Mapping[str, str] | None = None) -> dict[str, Any]:
        auth_headers = self._auth.build_headers(url)
        try:
            with self._client.stream("GET", url, params=params, headers=auth_headers) as resp:
                status = resp.status_code
                if status in {301, 302, 303, 307, 308}:
                    raise AbbxError(
                        code="unexpected_redirect",
                        message=(
                            f"Gateway returned HTTP {status} redirect. Redirects are disabled to prevent "
                            "credential leakage or unauthenticated login redirects (e.g., Cloudflare Access login)."
                        ),
                        exit_code=EXIT_AUTH_ERROR,
                        hint="Verify base_url and supply a valid ABBX_BEARER_TOKEN or ABBX_CF_ACCESS_JWT.",
                    )
                if status == 401:
                    raise AbbxError(
                        code="authentication_required",
                        message="Gateway rejected request with HTTP 401 Unauthorized.",
                        exit_code=EXIT_AUTH_ERROR,
                        hint="Set ABBX_BEARER_TOKEN or ABBX_CF_ACCESS_JWT in your environment.",
                    )
                if status == 403:
                    raise AbbxError(
                        code="authorization_denied",
                        message="Gateway rejected request with HTTP 403 Forbidden.",
                        exit_code=EXIT_AUTH_ERROR,
                        hint="Verify your operator token or Cloudflare Access application policy.",
                    )
                if status == 404:
                    raise AbbxError(
                        code="endpoint_not_found",
                        message=f"Endpoint not found (HTTP 404): {url}",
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

                if status == 400:
                    preview = raw_body[:200].decode("utf-8", "replace")
                    raise AbbxError(
                        code="bad_request",
                        message=f"Gateway rejected query parameters (HTTP 400): {preview}",
                        exit_code=EXIT_USAGE_OR_VALIDATION,
                    )
                if status >= 500:
                    raise AbbxError(
                        code="upstream_server_error",
                        message=f"Gateway returned HTTP {status}.",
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
                hint="Ensure the dashboard/ingress gateway is running on the configured host and port.",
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
            # If initial run actually has live data even with empty catalog, return it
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
        """Probe gateway `/api/dashboard` (and optional loopback service `/health` endpoints)."""
        summary: dict[str, Any] = {
            "gateway_url": self._config.base_url,
            "gateway_reachable": False,
            "data_state": None,
            "discovered_runs_count": 0,
            "containment_mode": None,
            "local_services": {},
        }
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
