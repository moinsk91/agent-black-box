from __future__ import annotations

import os
from dataclasses import dataclass

from packages.runtime_security import (
    require_production_ca_file,
    require_production_https_url,
)


@dataclass(frozen=True)
class IncidentSettings:
    db_path: str = os.getenv("INCIDENT_DB_PATH", "/data/incidents.db")
    detection_engine_url: str = os.getenv("ABB_DETECTION_ENGINE_URL", "http://detection-engine:8700")
    request_timeout_seconds: float = float(os.getenv("INCIDENT_REQUEST_TIMEOUT_SECONDS", "5"))

    def __post_init__(self) -> None:
        require_production_ca_file(
            "ABB_INTERNAL_CA_FILE",
            os.getenv("ABB_INTERNAL_CA_FILE"),
        )
        require_production_https_url(
            "ABB_DETECTION_ENGINE_URL",
            self.detection_engine_url,
        )
