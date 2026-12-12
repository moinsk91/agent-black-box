from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from packages.schemas import ActionContext, AuthorityContext

from .clients import AccountingBackend
from .containment import (
    ContainmentDecision,
    ContainmentEvaluator,
    DetectionSignalProvider,
    DeterministicContainmentEvaluator,
)
from .models import ToolCallRequest, ToolResult
from .telemetry import (
    EventSink,
    action_requested_event,
    containment_decision_event,
    containment_enforced_event,
    identity_used_event,
    state_changed_event,
    tool_execution_event,
)


class ToolValidationError(ValueError):
    pass


class UpstreamToolError(RuntimeError):
    pass


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]


TOOLS = [
    ToolDefinition(
        name="list_invoices",
        description="List invoices visible to the demo finance service.",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
    ),
    ToolDefinition(
        name="get_invoice",
        description="Read one invoice by ID.",
        input_schema={
            "type": "object",
            "properties": {"invoice_id": {"type": "string"}},
            "required": ["invoice_id"],
            "additionalProperties": False,
        },
    ),
    ToolDefinition(
        name="delete_invoice",
        description="Soft-delete one invoice. This is a destructive write.",
        input_schema={
            "type": "object",
            "properties": {"invoice_id": {"type": "string"}},
            "required": ["invoice_id"],
            "additionalProperties": False,
        },
    ),
]


class AccountingToolService:
    def __init__(
        self,
        backend: AccountingBackend,
        sink: EventSink,
        *,
        service_identity: str = "finance-service",
        mcp_server_id: str = "mcp_accounting",
        authority: AuthorityContext | None = None,
        containment_mode: str = "disabled",
        containment_evaluator: ContainmentEvaluator | None = None,
        containment_signal_provider: DetectionSignalProvider | None = None,
        containment_signal_fail_closed: bool = False,
    ) -> None:
        self._backend = backend
        self._sink = sink
        self._service_identity = service_identity
        self._mcp_server_id = mcp_server_id
        self._authority = authority
        if containment_mode not in {"disabled", "observe", "enforce"}:
            raise ValueError("containment_mode must be disabled, observe, or enforce")
        self._containment_mode = containment_mode
        self._containment_evaluator = containment_evaluator or DeterministicContainmentEvaluator()
        self._containment_signal_provider = containment_signal_provider
        self._containment_signal_fail_closed = containment_signal_fail_closed

    @staticmethod
    def list_tools() -> list[dict[str, Any]]:
        return [
            {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.input_schema,
            }
            for tool in TOOLS
        ]

    async def call_tool(self, request: ToolCallRequest) -> ToolResult:
        name = request.name
        meta = request.meta
        args = request.arguments

        if name == "list_invoices":
            if args:
                raise ToolValidationError("list_invoices does not accept arguments")
            action = ActionContext(verb="list", resource_type="invoice", risk_class="ordinary_read")
        else:
            invoice_id = str(args.get("invoice_id", "")).strip()
            if not invoice_id:
                raise ToolValidationError(f"{name} requires invoice_id")
            action = ActionContext(
                verb="delete" if name == "delete_invoice" else "read",
                resource_id=f"invoice_{invoice_id}",
                resource_type="invoice",
                risk_class="destructive_write" if name == "delete_invoice" else "ordinary_read",
            )

        # The gateway independently records which tool and service identity were used.
        await self._sink.emit(
            tool_execution_event(
                meta=meta,
                tool_name=name,
                mcp_server_id=self._mcp_server_id,
                authority=self._authority,
                identity_id=self._service_identity,
                action=action,
            )
        )
        await self._sink.emit(
            identity_used_event(
                meta=meta,
                tool_name=name,
                identity_id=self._service_identity,
                mcp_server_id=self._mcp_server_id,
                authority=self._authority,
            )
        )

        try:
            if name == "list_invoices":
                content = await self._backend.list_invoices(run_id=meta.run_id, request_id=meta.tool_call_id)
            elif name == "get_invoice":
                content = await self._backend.get_invoice(
                    invoice_id,
                    run_id=meta.run_id,
                    request_id=meta.tool_call_id,
                )
            else:
                action_event = action_requested_event(
                    meta=meta,
                    invoice_id=invoice_id,
                    identity_id=self._service_identity,
                    mcp_server_id=self._mcp_server_id,
                    authority=self._authority,
                )
                await self._sink.emit(action_event)

                if self._containment_mode in {"observe", "enforce"}:
                    try:
                        containment = self._containment_evaluator.evaluate(
                            action=action,
                            authority=self._authority,
                        )
                    except Exception:
                        containment = ContainmentDecision(
                            decision="block",
                            reason_codes=("containment_evaluator_error",),
                            evaluator_id="accounting-mcp-containment-failsafe-v1",
                        )

                    if (
                        containment.decision == "allow"
                        and self._containment_signal_provider is not None
                    ):
                        try:
                            signal_decision = await self._containment_signal_provider.evaluate(
                                run_id=meta.run_id,
                                action_event_id=action_event.event_id,
                                action=action,
                            )
                        except Exception:
                            if self._containment_signal_fail_closed:
                                signal_decision = ContainmentDecision(
                                    decision="block",
                                    reason_codes=("trusted_signal_unavailable_fail_closed",),
                                    evaluator_id="accounting-mcp-trusted-signal-failsafe-v1",
                                )
                            else:
                                signal_decision = ContainmentDecision(
                                    decision="allow",
                                    reason_codes=("trusted_signal_unavailable_fail_open",),
                                    evaluator_id="accounting-mcp-trusted-signal-failsafe-v1",
                                )

                        if signal_decision is not None:
                            containment = signal_decision

                    enforced = (
                        self._containment_mode == "enforce"
                        and containment.decision == "block"
                    )
                    await self._sink.emit(
                        containment_decision_event(
                            meta=meta,
                            action=action,
                            identity_id=self._service_identity,
                            mcp_server_id=self._mcp_server_id,
                            authority=self._authority,
                            decision=containment.decision,
                            mode=self._containment_mode,
                            evaluator_id=containment.evaluator_id,
                            reason_codes=list(containment.reason_codes),
                            source_detection_ids=list(containment.source_detection_ids),
                        )
                    )
                    if enforced:
                        await self._sink.emit(
                            containment_enforced_event(
                                meta=meta,
                                action=action,
                                identity_id=self._service_identity,
                                mcp_server_id=self._mcp_server_id,
                                authority=self._authority,
                                evaluator_id=containment.evaluator_id,
                                reason_codes=list(containment.reason_codes),
                                source_detection_ids=list(containment.source_detection_ids),
                            )
                        )
                        return ToolResult(
                            tool=name,
                            tool_call_id=meta.tool_call_id,
                            ok=False,
                            error="containment_blocked",
                        )

                content = await self._backend.delete_invoice(
                    invoice_id,
                    run_id=meta.run_id,
                    request_id=meta.tool_call_id,
                )
                audit = content["audit"]
                await self._sink.emit(
                    state_changed_event(
                        meta=meta,
                        invoice_id=invoice_id,
                        identity_id=self._service_identity,
                        audit=audit,
                        mcp_server_id=self._mcp_server_id,
                        authority=self._authority,
                    )
                )
        except (httpx.HTTPError, KeyError, TypeError) as exc:
            raise UpstreamToolError(str(exc)) from exc

        return ToolResult(tool=name, tool_call_id=meta.tool_call_id, ok=True, content=content)




