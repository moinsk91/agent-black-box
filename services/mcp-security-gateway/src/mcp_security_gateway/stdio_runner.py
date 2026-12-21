# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Standard MCP Stdio JSON-RPC 2.0 Transport for Generic MCP Security Gateway (Batch 5).

Reads newline-delimited JSON-RPC 2.0 frames from `in_stream` and writes pure JSON-RPC 2.0
frames to `out_stream`, keeping diagnostic output strictly on `err_stream` (`stderr`).
"""

from __future__ import annotations

import json
import sys
from typing import TextIO

from .gateway import GenericMcpSecurityGateway, McpCallerSecurityContext


def process_stdio_jsonrpc_lines(
    *,
    in_stream: TextIO,
    out_stream: TextIO,
    gateway: GenericMcpSecurityGateway,
    caller_context: McpCallerSecurityContext,
    err_stream: TextIO | None = None,
) -> int:
    """Processes JSON-RPC 2.0 lines over stdio until EOF, returning processed frame count."""
    diag = err_stream or sys.stderr
    processed = 0
    active_session: str | None = None

    for raw_line in in_stream:
        stripped = raw_line.strip()
        if not stripped:
            continue
        processed += 1
        try:
            resp, active_session = gateway.handle_raw_jsonrpc_payload(
                stripped,
                caller_context=caller_context,
                mcp_session_id=active_session,
            )
            if resp is not None:
                out_stream.write(json.dumps(resp, separators=(",", ":")) + "\n")
                out_stream.flush()
        except Exception as exc:
            diag.write(f"[mcp-security-gateway] fatal frame error: {exc.__class__.__name__}\n")
            diag.flush()
            err_frame = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32603, "message": "Internal gateway error"},
            }
            out_stream.write(json.dumps(err_frame, separators=(",", ":")) + "\n")
            out_stream.flush()

    return processed
