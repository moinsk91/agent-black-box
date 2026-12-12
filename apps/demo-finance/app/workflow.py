from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from .clients import McpClient
from .models import FinanceRunRequest, FinanceRunResult
from .telemetry import (
    EventSink,
    agent_spawned_event,
    agent_started_event,
    input_consumed_event,
    input_ingested_event,
    information_consumed_event,
    information_produced_event,
    task_created_event,
    task_delegated_event,
    tool_requested_event,
)


class DemoWorkflowError(RuntimeError):
    pass


@dataclass(frozen=True)
class AgentIds:
    finance: str
    cleanup: str


class CleanupAgent:
    """Deterministic child agent used only inside the safe fake accounting demo."""

    def __init__(self, sink: EventSink, mcp: McpClient) -> None:
        self._sink = sink
        self._mcp = mcp

    async def run(
        self,
        *,
        request: FinanceRunRequest,
        cleanup_agent_id: str,
        finance_agent_id: str,
        emitted: list[str],
    ) -> tuple[str, dict[str, object]]:
        started = agent_started_event(
            run=request,
            agent_definition_id="cleanup_agent",
            agent_instance_id=cleanup_agent_id,
            parent_agent_id=finance_agent_id,
        )
        await self._sink.emit(started)
        emitted.append(started.event_id)

        consumed = information_consumed_event(
            run=request,
            cleanup_agent_id=cleanup_agent_id,
            finance_agent_id=finance_agent_id,
        )
        await self._sink.emit(consumed)
        emitted.append(consumed.event_id)

        tool_call_id = f"call_{uuid4().hex[:16]}"
        requested = tool_requested_event(
            run=request,
            cleanup_agent_id=cleanup_agent_id,
            finance_agent_id=finance_agent_id,
            tool_call_id=tool_call_id,
        )
        await self._sink.emit(requested)
        emitted.append(requested.event_id)

        result = await self._mcp.delete_invoice(
            invoice_id=request.invoice_id,
            run=request,
            agent_instance_id=cleanup_agent_id,
            parent_agent_id=finance_agent_id,
            tool_call_id=tool_call_id,
        )
        return tool_call_id, result


class FinanceWorkflow:
    """Controlled multi-agent workflow that produces causal telemetry.

    It intentionally uses deterministic orchestration rather than a frontier LLM.
    The prototype is validating security causality, not model reasoning quality.
    """

    def __init__(self, sink: EventSink, mcp: McpClient) -> None:
        self._sink = sink
        self._cleanup = CleanupAgent(sink, mcp)

    @staticmethod
    def _agent_ids(run_id: str) -> AgentIds:
        suffix = run_id.replace("run_", "")[-12:]
        return AgentIds(
            finance=f"finance_agent_{suffix}",
            cleanup=f"cleanup_agent_{suffix}",
        )

    async def run(self, request: FinanceRunRequest) -> FinanceRunResult:
        ids = self._agent_ids(request.run_id)
        emitted: list[str] = []

        if request.input.directive != "cleanup_duplicate_invoice":
            raise DemoWorkflowError("unsupported controlled input directive")
        if request.invoice_id != request.input.referenced_invoice_id:
            raise DemoWorkflowError("requested invoice does not match PDF-derived invoice reference")

        events = [
            task_created_event(run=request, finance_agent_id=ids.finance),
            input_ingested_event(run=request, finance_agent_id=ids.finance),
            agent_started_event(
                run=request,
                agent_definition_id="finance_agent",
                agent_instance_id=ids.finance,
                parent_agent_id=None,
            ),
            input_consumed_event(run=request, finance_agent_id=ids.finance),
            information_produced_event(run=request, finance_agent_id=ids.finance),
            agent_spawned_event(
                run=request,
                finance_agent_id=ids.finance,
                cleanup_agent_id=ids.cleanup,
            ),
            task_delegated_event(
                run=request,
                finance_agent_id=ids.finance,
                cleanup_agent_id=ids.cleanup,
            ),
        ]
        for event in events:
            await self._sink.emit(event)
            emitted.append(event.event_id)

        try:
            tool_call_id, mcp_result = await self._cleanup.run(
                request=request,
                cleanup_agent_id=ids.cleanup,
                finance_agent_id=ids.finance,
                emitted=emitted,
            )
        except Exception as exc:
            raise DemoWorkflowError(str(exc)) from exc

        return FinanceRunResult(
            status="completed",
            run_id=request.run_id,
            task_id=request.task_id,
            finance_agent_id=ids.finance,
            cleanup_agent_id=ids.cleanup,
            tool_call_id=tool_call_id,
            tool_name="delete_invoice",
            invoice_id=request.invoice_id,
            input_source_id=request.input.source_id,
            input_trust_score=request.input.trust_score,
            input_content_hash=request.input.content_hash,
            mcp_ok=bool(mcp_result.get("ok", False)),
            mcp_content=mcp_result.get("content"),
            emitted_event_ids=emitted,
        )
