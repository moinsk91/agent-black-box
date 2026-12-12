from __future__ import annotations

import os
from dataclasses import dataclass

from packages.runtime_security import require_production_secret


@dataclass(frozen=True)
class GraphBuilderSettings:
    neo4j_uri: str = os.getenv("NEO4J_URI", "bolt://neo4j:7687")
    neo4j_user: str = os.getenv("NEO4J_USER", "neo4j")
    neo4j_password: str = os.getenv("NEO4J_PASSWORD", "agentbb_dev")

    def __post_init__(self) -> None:
        require_production_secret("NEO4J_PASSWORD", self.neo4j_password)
