# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX Generic MCP Security Gateway (v1.3.0 — Batch 5).

Cooperative Policy Enforcement Point (PEP) for Model Context Protocol (MCP) servers
supporting stdio and Streamable HTTP JSON-RPC 2.0 transports (`2025-03-26` and `2024-11-05`).
Default mode is `OBSERVE`. Production active enforcement remains strictly disabled.
"""

from .gateway import (
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    CallableToolMcpBackend,
    GenericMcpSecurityGateway,
    HttpUpstreamMcpBackend,
    McpCallerSecurityContext,
    SubprocessStdioUpstreamMcpBackend,
    UpstreamMcpBackend,
     UpstreamMcpTimeoutOrCrashError,
)
from .http_app import create_mcp_gateway_http_app
from .stdio_runner import process_stdio_jsonrpc_lines

__all__ = [
    "CallableToolMcpBackend",
    "GenericMcpSecurityGateway",
    "HttpUpstreamMcpBackend",
    "McpCallerSecurityContext",
    "SUPPORTED_MCP_PROTOCOL_VERSIONS",
    "SubprocessStdioUpstreamMcpBackend",
    "UpstreamMcpBackend",
    "UpstreamMcpTimeoutOrCrashError",
    "create_mcp_gateway_http_app",
    "process_stdio_jsonrpc_lines",
]
