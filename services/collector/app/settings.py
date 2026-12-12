from __future__ import annotations

import os
from dataclasses import dataclass

from packages.runtime_security import (
    require_production_ca_file,
    require_production_https_url,
    require_production_secret,
)


@dataclass(frozen=True)
class CollectorSettings:
    upstream_api_url: str = os.getenv("ABB_NORMALIZER_URL", os.getenv("ABB_API_URL", "http://normalizer:8500"))
    shared_token: str = os.getenv("COLLECTOR_SHARED_TOKEN", "collector_dev")
    spool_path: str = os.getenv("COLLECTOR_SPOOL_PATH", "/data/collector.db")
    max_body_bytes: int = int(os.getenv("COLLECTOR_MAX_BODY_BYTES", "1048576"))
    max_batch_events: int = int(os.getenv("COLLECTOR_MAX_BATCH_EVENTS", "100"))
    max_pending_events: int = int(os.getenv("COLLECTOR_MAX_PENDING_EVENTS", "10000"))
    max_delivery_attempts: int = int(os.getenv("COLLECTOR_MAX_DELIVERY_ATTEMPTS", "5"))
    delivery_timeout_seconds: float = float(os.getenv("COLLECTOR_DELIVERY_TIMEOUT_SECONDS", "5"))
    retry_interval_seconds: float = float(os.getenv("COLLECTOR_RETRY_INTERVAL_SECONDS", "1"))
    retry_batch_size: int = int(os.getenv("COLLECTOR_RETRY_BATCH_SIZE", "100"))
    enable_otel_ingest: bool = (
        os.getenv("ABB_COLLECTOR_ENABLE_OTEL_INGEST", "false").strip().lower() == "true"
    )
    max_otel_spans_per_request: int = int(
        os.getenv("COLLECTOR_MAX_OTEL_SPANS_PER_REQUEST", "64")
    )

    def __post_init__(self) -> None:
        require_production_secret("COLLECTOR_SHARED_TOKEN", self.shared_token)
        require_production_ca_file(
            "ABB_INTERNAL_CA_FILE",
            os.getenv("ABB_INTERNAL_CA_FILE"),
        )
        require_production_https_url(
            "ABB_NORMALIZER_URL",
            self.upstream_api_url,
        )
