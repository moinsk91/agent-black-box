from __future__ import annotations

import os

from packages.internal_auth import get_internal_service_identity_token
from packages.runtime_security import (
    require_production_ca_file,
    require_production_https_url,
    require_production_secret,
)

from .clients import HttpMcpClient
from .telemetry import HttpEventSink
from .workflow import FinanceWorkflow


def get_workflow() -> FinanceWorkflow:
    collector_url = os.getenv("ABB_COLLECTOR_URL", os.getenv("ABB_API_URL", "http://collector:8400"))
    collector_token = os.getenv("ABB_COLLECTOR_TOKEN", "collector_dev")
    require_production_secret("ABB_COLLECTOR_TOKEN", collector_token)
    mcp_url = os.getenv("ACCOUNTING_MCP_URL", "http://accounting-mcp:8200")
    require_production_ca_file(
        "ABB_INTERNAL_CA_FILE",
        os.getenv("ABB_INTERNAL_CA_FILE"),
    )
    require_production_https_url(
        "ABB_COLLECTOR_URL",
        collector_url,
    )
    require_production_https_url(
        "ACCOUNTING_MCP_URL",
        mcp_url,
    )
    return FinanceWorkflow(
        HttpEventSink(collector_url, token=collector_token),
        HttpMcpClient(mcp_url, token=get_internal_service_identity_token("demo-finance")),
    )
