from __future__ import annotations

from typing import Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.internal_auth import internal_transport_headers

from .models import FinanceRunRequest


class McpClient(Protocol):
    async def delete_invoice(
        self,
        *,
        invoice_id: str,
        run: FinanceRunRequest,
        agent_instance_id: str,
        parent_agent_id: str,
        tool_call_id: str,
    ) -> dict[str, object]: ...


class HttpMcpClient:
    def __init__(self, base_url: str, timeout_seconds: float = 10.0, *, token: str = "service_dev") -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._token = token

    async def delete_invoice(
        self,
        *,
        invoice_id: str,
        run: FinanceRunRequest,
        agent_instance_id: str,
        parent_agent_id: str,
        tool_call_id: str,
    ) -> dict[str, object]:
        payload = {
            "name": "delete_invoice",
            "arguments": {"invoice_id": invoice_id},
            "meta": {
                "run_id": run.run_id,
                "task_id": run.task_id,
                "agent_instance_id": agent_instance_id,
                "parent_agent_id": parent_agent_id,
                "human_principal_id": run.human_principal_id,
                "tool_call_id": tool_call_id,
            },
        }
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            response = await client.post(
                f"{self._base_url}/tools/call",
                json=payload,
                headers=internal_transport_headers(identity="demo-finance", token=self._token),
            )
            response.raise_for_status()
            return response.json()
