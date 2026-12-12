from __future__ import annotations

import hashlib
import hmac
import os
import time
from contextlib import asynccontextmanager
from typing import Literal

import psycopg
from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field


class RateLimitCheck(BaseModel):
    scope: Literal["collector", "dashboard"]
    key: str = Field(min_length=1, max_length=512)


class RateLimitDecision(BaseModel):
    allowed: bool
    limit: int
    remaining: int
    retry_after: int
    window_seconds: int


def _positive_int(name: str, default: int) -> int:
    raw = os.getenv(name, str(default)).strip()

    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(
            f"{name} must be an integer"
        ) from exc

    if value <= 0:
        raise RuntimeError(
            f"{name} must be positive"
        )

    return value


def _connect():
    return psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "postgres"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        dbname=os.getenv("POSTGRES_DB", "agent_black_box"),
        user=os.getenv("POSTGRES_USER", "agentbb"),
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=3,
    )


def _verify_schema() -> None:
    with _connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT to_regclass('public.edge_rate_limit_buckets')"
            )
            row = cursor.fetchone()

    if row is None or row[0] is None:
        raise RuntimeError("edge_rate_limit_schema_missing")



def _expected_token(identity: str) -> str:
    mapping = {
        "collector": "ABB_INTERNAL_SERVICE_TOKEN_COLLECTOR",
        "dashboard": "ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD",
    }

    env_name = mapping.get(identity)

    if env_name is None:
        return ""

    return os.getenv(env_name, "").strip()


def _authorize(
    identity: str | None,
    token: str | None,
    scope: str,
) -> None:
    caller = (identity or "").strip()
    presented = (token or "").strip()
    expected = _expected_token(caller)

    if (
        not caller
        or not presented
        or not expected
        or not hmac.compare_digest(presented, expected)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "rate_limit_service_auth_failed"},
        )

    if caller != scope:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "rate_limit_scope_mismatch"},
        )


def _scope_limit(scope: str) -> int:
    if scope == "collector":
        return _positive_int(
            "ABB_RATE_LIMIT_COLLECTOR_MAX_REQUESTS",
            60,
        )

    return _positive_int(
        "ABB_RATE_LIMIT_DASHBOARD_MAX_REQUESTS",
        120,
    )


def _check(
    *,
    scope: str,
    key: str,
) -> RateLimitDecision:
    limit = _scope_limit(scope)
    window_seconds = _positive_int(
        "ABB_RATE_LIMIT_WINDOW_SECONDS",
        60,
    )

    now = int(time.time())
    window_start = (now // window_seconds) * window_seconds

    bucket_hash = hashlib.sha256(
        (scope + "\0" + key).encode("utf-8")
    ).hexdigest()

    with _connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO edge_rate_limit_buckets (
                    scope,
                    bucket_hash,
                    window_start,
                    request_count,
                    updated_at
                )
                VALUES (%s, %s, %s, 1, NOW())
                ON CONFLICT (scope, bucket_hash)
                DO UPDATE SET
                    window_start =
                        CASE
                            WHEN edge_rate_limit_buckets.window_start
                                 = EXCLUDED.window_start
                            THEN edge_rate_limit_buckets.window_start
                            ELSE EXCLUDED.window_start
                        END,
                    request_count =
                        CASE
                            WHEN edge_rate_limit_buckets.window_start
                                 = EXCLUDED.window_start
                            THEN edge_rate_limit_buckets.request_count + 1
                            ELSE 1
                        END,
                    updated_at = NOW()
                RETURNING request_count
                """,
                (scope, bucket_hash, window_start),
            )

            row = cursor.fetchone()

            if row is None:
                raise RuntimeError("rate_limit_counter_missing")

            count = int(row[0])

            cursor.execute(
                """
                DELETE FROM edge_rate_limit_buckets
                WHERE window_start < %s
                """,
                (window_start - 86400,),
            )

    allowed = count <= limit
    remaining = max(0, limit - count)

    retry_after = max(
        1,
        window_start + window_seconds - now,
    )

    return RateLimitDecision(
        allowed=allowed,
        limit=limit,
        remaining=remaining,
        retry_after=retry_after,
        window_seconds=window_seconds,
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    _verify_schema()
    yield


app = FastAPI(
    title="Agent Black Box Shared Rate Limit Service",
    version="1.0.0",
    description="Shared PostgreSQL-backed rate limiting for edge-facing services.",
    lifespan=lifespan,
)


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health")
def health() -> dict[str, str]:
    try:
        with _connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                row = cursor.fetchone()

        if row is None or int(row[0]) != 1:
            raise RuntimeError("database_health_failed")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "rate_limit_store_unavailable"},
        ) from exc

    return {
        "status": "ok",
        "store": "postgres",
    }


@app.post(
    "/v1/check",
    response_model=RateLimitDecision,
)
def check_rate_limit(
    payload: RateLimitCheck,
    x_agentbb_service_identity: str | None = Header(
        default=None,
        alias="X-AgentBB-Service-Identity",
    ),
    x_agentbb_service_token: str | None = Header(
        default=None,
        alias="X-AgentBB-Service-Token",
    ),
) -> RateLimitDecision:
    _authorize(
        x_agentbb_service_identity,
        x_agentbb_service_token,
        payload.scope,
    )

    try:
        return _check(
            scope=payload.scope,
            key=payload.key,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "rate_limit_store_unavailable"},
        ) from exc
