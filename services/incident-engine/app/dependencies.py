from __future__ import annotations

from functools import lru_cache

from packages.internal_auth import get_internal_service_identity_token

from .detection_client import DetectionProvider, HttpDetectionProvider
from .settings import IncidentSettings
from .store import IncidentStore


@lru_cache
def get_settings() -> IncidentSettings:
    return IncidentSettings()


@lru_cache
def get_store() -> IncidentStore:
    return IncidentStore(get_settings().db_path)


@lru_cache
def get_detection_provider() -> DetectionProvider:
    settings = get_settings()
    return HttpDetectionProvider(
        settings.detection_engine_url,
        settings.request_timeout_seconds,
        token=get_internal_service_identity_token("incident-engine"),
    )
