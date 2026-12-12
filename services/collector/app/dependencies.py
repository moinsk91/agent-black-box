from __future__ import annotations

from functools import lru_cache
import os

from packages.cloudflare_access import CloudflareAccessConfig, CloudflareAccessVerifier
from packages.internal_auth import get_internal_service_identity_token

from .forwarder import CollectorForwarder, HttpDeliveryTransport
from .settings import CollectorSettings
from .spool import SqliteSpool


@lru_cache
def get_settings() -> CollectorSettings:
    return CollectorSettings()


@lru_cache
def get_access_verifier() -> CloudflareAccessVerifier:
    return CloudflareAccessVerifier(CloudflareAccessConfig.from_env())


def get_operator_bearer_token() -> str:
    return os.getenv("ABB_STAGING_OPERATOR_TOKEN", "").strip()



@lru_cache
def get_spool() -> SqliteSpool:
    settings = get_settings()
    return SqliteSpool(settings.spool_path, max_pending_events=settings.max_pending_events)


@lru_cache
def get_forwarder() -> CollectorForwarder:
    settings = get_settings()
    return CollectorForwarder(
        get_spool(),
        HttpDeliveryTransport(
            settings.upstream_api_url,
            token=get_internal_service_identity_token("collector"),
            timeout_seconds=settings.delivery_timeout_seconds,
        ),
        max_attempts=settings.max_delivery_attempts,
    )
