from __future__ import annotations

import os
from dataclasses import dataclass

from packages.runtime_security import (
    require_production_ca_file,
    require_production_https_url,
)


@dataclass(frozen=True)
class SwarmSettings:
    graph_builder_url: str = os.getenv("ABB_GRAPH_BUILDER_URL", "http://graph-builder:8600")
    request_timeout_seconds: float = float(os.getenv("SWARM_REQUEST_TIMEOUT_SECONDS", "5"))

    def __post_init__(self) -> None:
        require_production_ca_file(
            "ABB_INTERNAL_CA_FILE",
            os.getenv("ABB_INTERNAL_CA_FILE"),
        )
        require_production_https_url(
            "ABB_GRAPH_BUILDER_URL",
            self.graph_builder_url,
        )
