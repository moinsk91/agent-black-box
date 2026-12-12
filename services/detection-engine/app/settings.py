from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionSettings:
    db_path: str = os.getenv("DETECTION_DB_PATH", "/data/detections.db")
