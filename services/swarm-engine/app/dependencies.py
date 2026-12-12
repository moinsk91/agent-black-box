from __future__ import annotations

from functools import lru_cache

from packages.internal_auth import get_internal_service_identity_token

from .graph_client import GraphProvider, HttpGraphProvider
from .settings import SwarmSettings


@lru_cache
def get_settings() -> SwarmSettings:
    return SwarmSettings()


@lru_cache
def get_graph_provider() -> GraphProvider:
    settings = get_settings()
    return HttpGraphProvider(
        settings.graph_builder_url,
        settings.request_timeout_seconds,
        token=get_internal_service_identity_token("swarm-engine"),
    )
