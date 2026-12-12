from __future__ import annotations

from typing import Any, Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.internal_auth import internal_transport_headers


class AccountingBackend(Protocol):
    async def list_invoices(self, *, run_id: str, request_id: str) -> list[dict[str, Any]]: ...
    async def get_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]: ...
    async def delete_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]: ...


class HttpAccountingBackend:
    def __init__(self, base_url: str, service_identity: str, timeout_seconds: float = 5.0, *, service_token: str = "service_dev") -> None:
        self._base_url = base_url.rstrip("/")
        self._service_identity = service_identity
        self._service_token = service_token
        self._timeout = timeout_seconds

    def _headers(self, *, run_id: str, request_id: str) -> dict[str, str]:
        return {
            **internal_transport_headers(
                identity="accounting-mcp",
                token=self._service_token,
            ),
            "X-Actor-Identity": self._service_identity,
            "X-Run-Id": run_id,
            "X-Request-Id": request_id,
        }

    async def list_invoices(self, *, run_id: str, request_id: str) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            response = await client.get(
                f"{self._base_url}/invoices",
                headers=self._headers(run_id=run_id, request_id=request_id),
            )
            response.raise_for_status()
            return response.json()

    async def get_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            response = await client.get(
                f"{self._base_url}/invoices/{invoice_id}",
                headers=self._headers(run_id=run_id, request_id=request_id),
            )
            response.raise_for_status()
            return response.json()

    async def delete_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            response = await client.delete(
                f"{self._base_url}/invoices/{invoice_id}",
                headers=self._headers(run_id=run_id, request_id=request_id),
            )
            response.raise_for_status()
            return response.json()
