from __future__ import annotations

import asyncio

from dataclasses import dataclass
from typing import Protocol

import httpx

from packages.runtime_security import internal_httpx_verify

from packages.internal_auth import internal_transport_headers
from packages.schemas import SecurityEvent
from packages.source_events import SourceEventEnvelope

from .spool import SqliteSpool


class DeliveryTransport(Protocol):
    async def deliver(self, event: SecurityEvent | SourceEventEnvelope) -> None: ...


class HttpDeliveryTransport:
    def __init__(self, api_url: str, *, token: str, timeout_seconds: float = 5.0) -> None:
        self._base_url = api_url.rstrip("/")
        self._token = token
        self._timeout = timeout_seconds

    async def deliver(self, event: SecurityEvent | SourceEventEnvelope) -> None:
        endpoint = "/v1/normalize/source" if isinstance(event, SourceEventEnvelope) else "/v1/normalize/canonical"
        async with httpx.AsyncClient(timeout=self._timeout, verify=internal_httpx_verify()) as client:
            response = await client.post(
                f"{self._base_url}{endpoint}",
                json=event.model_dump(mode="json"),
                headers=internal_transport_headers(identity="collector", token=self._token),
            )
            # The durable API has its own idempotency boundary. If it already has
            # the event, collector delivery is complete.
            if response.status_code == 409:
                return
            response.raise_for_status()


@dataclass(frozen=True)
class FlushResult:
    attempted: int
    delivered: int
    failed: int


class CollectorForwarder:
    def __init__(self, spool: SqliteSpool, transport: DeliveryTransport, *, max_attempts: int = 5) -> None:
        self._spool = spool
        self._transport = transport
        self._max_attempts = max_attempts
        # One collector instance delivers telemetry in-order instead of
        # creating a burst of concurrent normalizer fan-out requests.
        self._delivery_lock = asyncio.Lock()

    async def flush_event(self, event_id: str) -> bool:
        async with self._delivery_lock:
            # Re-read after acquiring the lock because another queued flush may
            # already have delivered this idempotent event.
            record = self._spool.get(event_id)
            if record is None:
                return False
            if record.status == "delivered":
                return True
            if record.status == "dead_letter":
                return False
            try:
                await self._transport.deliver(record.item())
            except Exception as exc:
                self._spool.mark_failure(
                    event_id,
                    f"{exc.__class__.__name__}: {exc}",
                    max_attempts=self._max_attempts,
                )
                return False
            self._spool.mark_delivered(event_id)
            return True

    async def flush_pending(self, *, limit: int = 100) -> FlushResult:
        records = self._spool.pending(limit=limit)
        delivered = 0
        failed = 0
        for record in records:
            if await self.flush_event(record.event_id):
                delivered += 1
            else:
                failed += 1
        return FlushResult(attempted=len(records), delivered=delivered, failed=failed)
