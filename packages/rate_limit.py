from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response


class ProcessLocalRateLimitMiddleware(BaseHTTPMiddleware):
    """
    Bounded single-process candidate only.

    This is NOT a production-grade shared/edge limiter and MUST NOT be used
    to close the external-exposure F04 gate in a multi-replica deployment.

    Intended purpose:
    - local/staging validation of 429 semantics;
    - no third-party dependency;
    - protect selected API prefixes;
    - bounded memory via idle bucket eviction.
    """

    def __init__(
        self,
        app,
        *,
        protected_prefixes: tuple[str, ...] = ("/v1/",),
        max_requests: int = 60,
        window_seconds: int = 60,
        max_buckets: int = 4096,
    ) -> None:
        super().__init__(app)

        if max_requests <= 0:
            raise ValueError("max_requests must be positive")

        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

        if max_buckets <= 0:
            raise ValueError("max_buckets must be positive")

        self._protected_prefixes = protected_prefixes
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._max_buckets = max_buckets
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    def _is_protected(self, path: str) -> bool:
        return any(path.startswith(prefix) for prefix in self._protected_prefixes)

    @staticmethod
    def _request_key(request: Request) -> str:
        service_identity = request.headers.get(
            "X-AgentBB-Service-Identity",
            "",
        ).strip()

        if service_identity:
            return f"service:{service_identity}"

        client_host = (
            request.client.host
            if request.client is not None
            else "unknown"
        )

        return f"client:{client_host}"

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if not self._is_protected(request.url.path):
            return await call_next(request)

        now = time.monotonic()
        cutoff = now - self._window_seconds
        key = self._request_key(request)

        async with self._lock:
            bucket = self._buckets[key]

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                retry_after = max(
                    1,
                    int(self._window_seconds - (now - bucket[0])),
                )

                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": {
                            "error": "rate_limit_exceeded",
                        }
                    },
                    headers={
                        "Retry-After": str(retry_after),
                        "RateLimit-Limit": str(self._max_requests),
                        "RateLimit-Remaining": "0",
                    },
                )

            bucket.append(now)

            if len(self._buckets) > self._max_buckets:
                empty_keys = [
                    bucket_key
                    for bucket_key, values in self._buckets.items()
                    if not values or values[-1] <= cutoff
                ]

                for bucket_key in empty_keys[:256]:
                    self._buckets.pop(bucket_key, None)

        response = await call_next(request)

        response.headers.setdefault(
            "RateLimit-Limit",
            str(self._max_requests),
        )

        response.headers.setdefault(
            "RateLimit-Remaining",
            str(max(0, self._max_requests - len(bucket))),
        )

        return response