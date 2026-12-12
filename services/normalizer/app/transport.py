from __future__ import annotations

from typing import Iterable, Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.internal_auth import internal_transport_headers
from packages.schemas import SecurityEvent


class EventTransport(Protocol):
    async def deliver(self, event: SecurityEvent) -> None: ...


class HttpEventTransport:
    def __init__(self, base_url: str, *, token: str, timeout_seconds: float = 5.0) -> None:
        self._url = f"{base_url.rstrip('/')}/v1/events"
        self._token = token
        self._timeout = timeout_seconds

    async def deliver(self, event: SecurityEvent) -> None:
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            response = await client.post(
                self._url,
                json=event.model_dump(mode="json"),
                headers=internal_transport_headers(identity="normalizer", token=self._token),
            )
            # Both canonical storage and graph projection are idempotent boundaries.
            if response.status_code == 409:
                return
            response.raise_for_status()


class CompositeEventTransport:
    """Deliver canonical events to durable storage and graph projection.

    Delivery is intentionally sequential. The API is called first so PostgreSQL
    remains the durable canonical source of truth. If graph projection fails,
    the collector retries the event; API duplicates are harmless and graph
    projection is idempotent.
    """

    def __init__(self, transports: Iterable[EventTransport]) -> None:
        self._transports = tuple(transports)

    async def deliver(self, event: SecurityEvent) -> None:
        for transport in self._transports:
            await transport.deliver(event)


# Backward-compatible alias used by earlier docs/tests.
ApiEventTransport = HttpEventTransport
