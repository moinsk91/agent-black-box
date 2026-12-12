from __future__ import annotations

from functools import lru_cache

from packages.internal_auth import get_internal_service_identity_token

from .settings import NormalizerSettings
from .transport import CompositeEventTransport, EventTransport, HttpEventTransport


@lru_cache
def get_settings() -> NormalizerSettings:
    return NormalizerSettings()


@lru_cache
def get_transport() -> EventTransport:
    settings = get_settings()
    token = get_internal_service_identity_token("normalizer")
    return CompositeEventTransport(
        (
            HttpEventTransport(settings.api_url, token=token, timeout_seconds=settings.timeout_seconds),
            HttpEventTransport(settings.graph_builder_url, token=token, timeout_seconds=settings.timeout_seconds),
            HttpEventTransport(settings.detection_engine_url, token=token, timeout_seconds=settings.timeout_seconds),
            HttpEventTransport(settings.incident_engine_url, token=token, timeout_seconds=settings.timeout_seconds),
        )
    )
