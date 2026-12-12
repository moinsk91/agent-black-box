from __future__ import annotations

from functools import lru_cache

from .settings import DetectionSettings
from .store import DetectionStore


@lru_cache
def get_settings() -> DetectionSettings:
    return DetectionSettings()


@lru_cache
def get_store() -> DetectionStore:
    return DetectionStore(get_settings().db_path)
