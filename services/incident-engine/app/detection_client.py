from __future__ import annotations

from typing import Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.internal_auth import internal_transport_headers
from packages.security_models import Detection


class DetectionProvider(Protocol):
    async def for_run(self, run_id: str) -> list[Detection]: ...


class HttpDetectionProvider:
    def __init__(self, base_url: str, timeout_seconds: float = 5.0, *, token: str = "service_dev") -> None:
        self._url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._token = token

    async def for_run(self, run_id: str) -> list[Detection]:
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            response = await client.get(
                f"{self._url}/v1/runs/{run_id}/detections",
                headers=internal_transport_headers(identity="incident-engine", token=self._token),
            )
            response.raise_for_status()
            payload = response.json()
        return [Detection.model_validate(item) for item in payload.get("detections", [])]
