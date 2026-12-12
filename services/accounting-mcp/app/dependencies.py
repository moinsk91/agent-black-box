from __future__ import annotations

import os
from functools import lru_cache

from packages.schemas import AuthorityContext
from packages.internal_auth import get_internal_service_identity_token
from packages.runtime_security import (
    require_production_ca_file,
    require_production_https_url,
    require_production_secret,
)

from .clients import HttpAccountingBackend
from .containment import HttpDetectionSignalProvider
from .service import AccountingToolService
from .telemetry import HttpEventSink


@lru_cache
def get_tool_service() -> AccountingToolService:
    backend_url = os.getenv("ACCOUNTING_BACKEND_URL", "http://accounting-backend:8100")
    collector_url = os.getenv("ABB_COLLECTOR_URL", os.getenv("ABB_API_URL", "http://collector:8400"))
    collector_token = os.getenv("ABB_COLLECTOR_TOKEN", "collector_dev")
    require_production_secret("ABB_COLLECTOR_TOKEN", collector_token)
    require_production_ca_file(
        "ABB_INTERNAL_CA_FILE",
        os.getenv("ABB_INTERNAL_CA_FILE"),
    )
    require_production_https_url(
        "ACCOUNTING_BACKEND_URL",
        backend_url,
    )
    require_production_https_url(
        "ABB_COLLECTOR_URL",
        collector_url,
    )
    identity = os.getenv("MCP_SERVICE_IDENTITY", "finance-service")
    internal_token = get_internal_service_identity_token("accounting-mcp")
    server_id = os.getenv("MCP_SERVER_ID", "mcp_accounting")
    containment_mode = os.getenv("MCP_CONTAINMENT_MODE", "disabled").strip().lower()
    signal_enabled = os.getenv("MCP_CONTAINMENT_SIGNAL_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}
    signal_fail_closed = os.getenv("MCP_CONTAINMENT_SIGNAL_FAIL_CLOSED", "false").strip().lower() in {"1", "true", "yes", "on"}
    signal_wait_timeout = float(os.getenv("MCP_CONTAINMENT_SIGNAL_WAIT_SECONDS", "0.75"))
    signal_poll_interval = float(os.getenv("MCP_CONTAINMENT_SIGNAL_POLL_SECONDS", "0.05"))
    detection_engine_url = os.getenv("ABB_DETECTION_ENGINE_URL", "http://detection-engine:8700")
    require_production_https_url(
        "ABB_DETECTION_ENGINE_URL",
        detection_engine_url,
    )
    grant_id = os.getenv("MCP_AUTHORITY_GRANT_ID", "grant_finance_service")
    issuer_id = os.getenv("MCP_AUTHORITY_ISSUER_ID", "accounting-platform")
    capability_ids = [v.strip() for v in os.getenv("MCP_AUTHORITY_CAPABILITIES", "invoice.list,invoice.read,invoice.delete").split(",") if v.strip()]
    allowed_actions = [v.strip() for v in os.getenv("MCP_AUTHORITY_ALLOWED_ACTIONS", "list,read,delete").split(",") if v.strip()]
    resource_scopes = [v.strip() for v in os.getenv("MCP_AUTHORITY_RESOURCE_SCOPES", "invoice").split(",") if v.strip()]
    authority = AuthorityContext(
        grant_id=grant_id,
        issuer_id=issuer_id,
        subject_identity_id=identity,
        capability_ids=capability_ids,
        allowed_actions=allowed_actions,
        resource_scopes=resource_scopes,
    )
    signal_provider = (
        HttpDetectionSignalProvider(
            detection_engine_url,
            wait_timeout_seconds=signal_wait_timeout,
            poll_interval_seconds=signal_poll_interval,
            token=internal_token,
        )
        if signal_enabled
        else None
    )

    return AccountingToolService(
        HttpAccountingBackend(backend_url, identity, service_token=internal_token),
        HttpEventSink(collector_url, token=collector_token),
        service_identity=identity,
        mcp_server_id=server_id,
        authority=authority,
        containment_mode=containment_mode,
        containment_signal_provider=signal_provider,
        containment_signal_fail_closed=signal_fail_closed,
    )

