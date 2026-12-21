# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Minimal working cooperative Python MCP server example protected by `abbx-runtime-defense`."""

from __future__ import annotations

from abbx_runtime_defense import (
    ProtectedMcpToolAdapter,
    RuntimeDefenseClient,
    SdkDefenseConfig,
)


def create_demo_protected_tools(gateway_url: str, service_token: str) -> tuple[RuntimeDefenseClient, dict[str, object]]:
    cfg = SdkDefenseConfig(
        gateway_url=gateway_url,
        service_token=service_token,
        server_id="mcp_python_example",
        service_identity_id="doc-service",
        default_mode="SHADOW",
    )
    client = RuntimeDefenseClient(cfg)
    adapter = ProtectedMcpToolAdapter(client)
    store: dict[str, dict[str, str]] = {"doc_101": {"title": "Quarterly Summary", "status": "published"}}

    @adapter.register_and_wrap(
        tool_id="read_document",
        operation="read",
        resource_scope="doc",
        classification="READ_ONLY",
        required_capabilities=["docs.read"],
        input_schema={
            "type": "object",
            "required": ["doc_id"],
            "properties": {"doc_id": {"type": "string"}},
            "additionalProperties": False,
        },
    )
    def read_document(arguments: dict[str, str], *, downstream_idempotency_key: str) -> dict[str, object]:
        return {"doc": store.get(arguments["doc_id"]), "idempotency_key": downstream_idempotency_key}

    return client, {"read_document": read_document, "store": store}
