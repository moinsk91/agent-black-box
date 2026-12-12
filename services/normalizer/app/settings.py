from __future__ import annotations

import os
from dataclasses import dataclass

from packages.runtime_security import (
    require_production_ca_file,
    require_production_https_url,
)


@dataclass(frozen=True)
class NormalizerSettings:
    api_url: str = os.getenv("ABB_API_URL", "http://api:8000")
    graph_builder_url: str = os.getenv("ABB_GRAPH_BUILDER_URL", "http://graph-builder:8600")
    detection_engine_url: str = os.getenv("ABB_DETECTION_ENGINE_URL", "http://detection-engine:8700")
    incident_engine_url: str = os.getenv("ABB_INCIDENT_ENGINE_URL", "http://incident-engine:8800")
    timeout_seconds: float = float(os.getenv("NORMALIZER_DELIVERY_TIMEOUT_SECONDS", "5"))
    enable_otel_preview: bool = (
        os.getenv("ABB_NORMALIZER_ENABLE_OTEL_PREVIEW", "false").strip().lower() == "true"
    )
    enable_otel_ingest: bool = (
        os.getenv("ABB_NORMALIZER_ENABLE_OTEL_INGEST", "false").strip().lower() == "true"
    )


    def __post_init__(self) -> None:
        require_production_ca_file(
            "ABB_INTERNAL_CA_FILE",
            os.getenv("ABB_INTERNAL_CA_FILE"),
        )
        require_production_https_url("ABB_API_URL", self.api_url)
        require_production_https_url(
            "ABB_GRAPH_BUILDER_URL",
            self.graph_builder_url,
        )
        require_production_https_url(
            "ABB_DETECTION_ENGINE_URL",
            self.detection_engine_url,
        )
        require_production_https_url(
            "ABB_INCIDENT_ENGINE_URL",
            self.incident_engine_url,
        )
