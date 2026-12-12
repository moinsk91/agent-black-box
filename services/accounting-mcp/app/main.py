from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, status
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)

from .dependencies import get_tool_service
from .models import JsonRpcRequest, JsonRpcResponse, ToolCallRequest, ToolResult
from .service import AccountingToolService, ToolValidationError, UpstreamToolError

app = FastAPI(
    title="Agent Black Box Demo Accounting MCP",
    version="0.5.0",
    description=(
        "Minimal MCP-style JSON-RPC tool gateway used by the Agent Black Box prototype. "
        "It records tool/identity/state telemetry before the full MCP SDK integration phase."
    ),
)

install_observability(app, service_name="accounting-mcp")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=('/tools', '/mcp'),
    allowed_service_identities=get_allowed_internal_callers("accounting-mcp"),
    authorization_rules=get_internal_route_policy("accounting-mcp"),
    expected_tenant_id=get_internal_tenant_id(),
)



@app.get("/")
def root() -> dict[str, str]:
    return {"name": "Demo Accounting MCP", "version": "0.5.0", "docs": "/docs"}


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/tools")
def list_tools(service: AccountingToolService = Depends(get_tool_service)) -> list[dict[str, object]]:
    return service.list_tools()


@app.post("/tools/call", response_model=ToolResult)
async def call_tool(
    request: ToolCallRequest,
    service: AccountingToolService = Depends(get_tool_service),
) -> ToolResult:
    try:
        return await service.call_tool(request)
    except ToolValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except UpstreamToolError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="accounting_backend_error") from exc


@app.post("/mcp", response_model=JsonRpcResponse)
async def mcp_json_rpc(
    request: JsonRpcRequest,
    service: AccountingToolService = Depends(get_tool_service),
) -> JsonRpcResponse:
    """Small JSON-RPC surface for the prototype's MCP-shaped tool flow.

    This deliberately implements only tools/list and tools/call. It is not a
    claim of complete MCP protocol conformance; the official SDK can replace
    this adapter without changing the Agent Black Box event contract.
    """
    if request.method == "tools/list":
        return JsonRpcResponse(id=request.id, result={"tools": service.list_tools()})

    try:
        tool_request = ToolCallRequest.model_validate(request.params)
        result = await service.call_tool(tool_request)
        return JsonRpcResponse(id=request.id, result=result.model_dump(mode="json"))
    except ToolValidationError as exc:
        return JsonRpcResponse(
            id=request.id,
            error={"code": -32602, "message": "Invalid params", "data": str(exc)},
        )
    except UpstreamToolError:
        return JsonRpcResponse(
            id=request.id,
            error={"code": -32000, "message": "Accounting backend error"},
        )
